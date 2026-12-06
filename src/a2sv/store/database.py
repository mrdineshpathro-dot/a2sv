from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import sqlite3
import time
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken
from pydantic import BaseModel, Field

from a2sv.models import EndpointResult, Finding, ScanReport, Severity, Status, utcnow

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    scan_id TEXT PRIMARY KEY,
    profile TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    aggressive INTEGER NOT NULL DEFAULT 0,
    summary_json TEXT NOT NULL,
    report_blob BLOB NOT NULL,
    encrypted INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS findings (
    scan_id TEXT NOT NULL,
    target_key TEXT NOT NULL,
    plugin_id TEXT NOT NULL,
    status TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    cvss31_score REAL,
    summary TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_target ON findings(target_key, plugin_id);
CREATE TABLE IF NOT EXISTS certificates (
    target_key TEXT NOT NULL,
    spki_sha256 TEXT NOT NULL,
    sha256_fingerprint TEXT NOT NULL,
    subject TEXT NOT NULL,
    issuer TEXT NOT NULL,
    not_after TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    PRIMARY KEY (target_key, sha256_fingerprint)
);
CREATE TABLE IF NOT EXISTS alert_dedupe (
    dedupe_key TEXT PRIMARY KEY,
    last_sent REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    details_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS schedules (
    schedule_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    targets_json TEXT NOT NULL,
    config_json TEXT NOT NULL,
    interval_seconds INTEGER NOT NULL,
    next_run REAL NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1
);
"""


def _load_or_create_key(key_path: Path) -> bytes:
    env_key = os.environ.get("A2SV_STORE_KEY")
    if env_key:
        raw = env_key.encode()
        try:
            Fernet(raw)
            return raw
        except Exception:
            return base64.urlsafe_b64encode(hashlib.sha256(raw).digest())
    if key_path.exists():
        return key_path.read_bytes().strip()
    key_path.parent.mkdir(parents=True, exist_ok=True)
    key = Fernet.generate_key()
    key_path.write_bytes(key)
    try:
        key_path.chmod(0o600)
    except OSError:
        pass
    return key


class ScanStore:
    def __init__(self, path: str | Path = ".a2sv/a2sv.db", encrypt: bool = False, key_path: str | Path | None = None) -> None:
        self.path = Path(path)
        if str(self.path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(_SCHEMA)
        self.conn.commit()
        self.fernet: Fernet | None = None
        if encrypt:
            kp = Path(key_path) if key_path else self.path.parent / "store.key"
            self.fernet = Fernet(_load_or_create_key(kp))

    def close(self) -> None:
        self.conn.close()

    def _encode(self, payload: dict[str, Any]) -> tuple[bytes, int]:
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        if self.fernet:
            return self.fernet.encrypt(raw), 1
        return raw, 0

    def _decode(self, blob: bytes, encrypted: int) -> dict[str, Any]:
        raw = blob
        if encrypted:
            if not self.fernet:
                kp = self.path.parent / "store.key"
                self.fernet = Fernet(_load_or_create_key(kp))
            try:
                raw = self.fernet.decrypt(blob)
            except InvalidToken as exc:
                raise ValueError("Cannot decrypt stored scan report: invalid A2SV store key") from exc
        return json.loads(raw.decode("utf-8"))

    def _enc_str(self, value: str) -> str:
        """Encrypt index-table text fields at rest when encryption is enabled ('f:' prefix = Fernet)."""
        if self.fernet and not value.startswith("f:"):
            return "f:" + self.fernet.encrypt(value.encode("utf-8")).decode("ascii")
        return value

    def _dec_str(self, value: str | None) -> str:
        if value and value.startswith("f:"):
            if not self.fernet:
                kp = self.path.parent / "store.key"
                self.fernet = Fernet(_load_or_create_key(kp))
            try:
                return self.fernet.decrypt(value[2:].encode("ascii")).decode("utf-8")
            except InvalidToken as exc:
                raise ValueError("Cannot decrypt stored field: invalid A2SV store key") from exc
        return value or ""

    def save_report(self, report: ScanReport) -> None:
        blob, enc = self._encode(report.model_dump(mode="json"))
        now_iso = utcnow().isoformat()
        with self.conn:
            self.conn.execute(
                "INSERT OR REPLACE INTO scans VALUES (?,?,?,?,?,?,?,?)",
                (
                    report.scan_id, report.profile, report.started_at.isoformat(),
                    report.finished_at.isoformat() if report.finished_at else None,
                    int(report.aggressive), json.dumps(report.summary.model_dump(mode="json")), blob, enc,
                ),
            )
            self.conn.execute("DELETE FROM findings WHERE scan_id = ?", (report.scan_id,))
            for r in report.results:
                for f in r.findings:
                    self.conn.execute(
                        "INSERT INTO findings VALUES (?,?,?,?,?,?,?,?,?)",
                        (
                            report.scan_id, self._enc_str(r.target.key), f.plugin_id, f.status.value, f.severity.value,
                            f.title, f.cvss31_score, self._enc_str(f.summary), now_iso,
                        ),
                    )
                for c in r.certificates:
                    self.conn.execute(
                        """INSERT INTO certificates VALUES (?,?,?,?,?,?,?,?)
                           ON CONFLICT(target_key, sha256_fingerprint) DO UPDATE SET last_seen=excluded.last_seen""",
                        (
                            self._enc_str(r.target.key), c.spki_sha256, c.sha256_fingerprint,
                            self._enc_str(c.subject), self._enc_str(c.issuer),
                            c.not_after.isoformat() if c.not_after else None, now_iso, now_iso,
                        ),
                    )

    async def save_report_async(self, report: ScanReport) -> None:
        await asyncio.to_thread(self.save_report, report)

    def get_report(self, scan_id: str) -> ScanReport | None:
        row = self.conn.execute("SELECT report_blob, encrypted FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
        if not row:
            return None
        return ScanReport.model_validate(self._decode(row["report_blob"], row["encrypted"]))

    def latest_report(self) -> ScanReport | None:
        row = self.conn.execute(
            "SELECT report_blob, encrypted FROM scans ORDER BY started_at DESC LIMIT 1"
        ).fetchone()
        if not row:
            return None
        return ScanReport.model_validate(self._decode(row["report_blob"], row["encrypted"]))

    def list_scans(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT scan_id, profile, started_at, finished_at, summary_json FROM scans ORDER BY started_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
        out = []
        for r in rows:
            summary = json.loads(r["summary_json"])
            out.append({
                "scan_id": r["scan_id"], "profile": r["profile"], "started_at": r["started_at"],
                "finished_at": r["finished_at"], "summary": summary,
            })
        return out

    def baseline_spkis(self) -> dict[str, str]:
        rows = self.conn.execute(
            """SELECT target_key, spki_sha256, last_seen FROM certificates
               ORDER BY last_seen DESC"""
        ).fetchall()
        seen: dict[str, str] = {}
        for r in rows:
            seen.setdefault(self._dec_str(r["target_key"]), r["spki_sha256"])
        return seen

    def inventory(self) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """SELECT target_key, spki_sha256, subject, issuer, not_after, last_seen
               FROM certificates ORDER BY not_after ASC"""
        ).fetchall()
        return [
            {
                **dict(r),
                "target_key": self._dec_str(r["target_key"]),
                "subject": self._dec_str(r["subject"]),
                "issuer": self._dec_str(r["issuer"]),
            }
            for r in rows
        ]

    def should_alert(self, dedupe_key: str, cooldown_seconds: int) -> bool:
        now = time.time()
        row = self.conn.execute("SELECT last_sent FROM alert_dedupe WHERE dedupe_key = ?", (dedupe_key,)).fetchone()
        if row and now - float(row["last_sent"]) < cooldown_seconds:
            return False
        with self.conn:
            self.conn.execute(
                "INSERT OR REPLACE INTO alert_dedupe VALUES (?,?)", (dedupe_key, now)
            )
        return True

    def audit(self, actor: str, action: str, details: dict[str, Any] | None = None) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT INTO audit_log (ts, actor, action, details_json) VALUES (?,?,?,?)",
                (utcnow().isoformat(), actor, action, self._enc_str(json.dumps(details or {}))),
            )

    def list_audit(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT id, ts, actor, action, details_json FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [{**dict(r), "details": json.loads(self._dec_str(r["details_json"]))} for r in rows]

    def upsert_schedule(
        self, schedule_id: str, name: str, targets: list[str], config: dict[str, Any], interval_seconds: int, next_run: float | None = None
    ) -> None:
        nr = next_run if next_run is not None else time.time()
        with self.conn:
            self.conn.execute(
                "INSERT OR REPLACE INTO schedules VALUES (?,?,?,?,?,?,1)",
                (schedule_id, name, self._enc_str(json.dumps(targets)), self._enc_str(json.dumps(config)), interval_seconds, nr),
            )

    def due_schedules(self, now: float | None = None) -> list[dict[str, Any]]:
        ts = now if now is not None else time.time()
        rows = self.conn.execute(
            "SELECT * FROM schedules WHERE enabled = 1 AND next_run <= ? ORDER BY next_run ASC", (ts,)
        ).fetchall()
        return [
            {
                **dict(r),
                "targets": json.loads(self._dec_str(r["targets_json"])),
                "config": json.loads(self._dec_str(r["config_json"])),
            }
            for r in rows
        ]

    def touch_schedule(self, schedule_id: str, interval_seconds: int) -> None:
        with self.conn:
            self.conn.execute(
                "UPDATE schedules SET next_run = ? WHERE schedule_id = ?",
                (time.time() + interval_seconds, schedule_id),
            )


class IssueChange(BaseModel):
    target: str
    plugin_id: str
    title: str
    severity: str
    previous_severity: str | None = None
    cves: list[str] = Field(default_factory=list)
    summary: str = ""


class DiffResult(BaseModel):
    baseline_scan_id: str | None = None
    current_scan_id: str
    new_issues: list[IssueChange] = Field(default_factory=list)
    fixed_issues: list[IssueChange] = Field(default_factory=list)
    unchanged_issues: list[IssueChange] = Field(default_factory=list)
    escalated_issues: list[IssueChange] = Field(default_factory=list)
    new_targets: list[str] = Field(default_factory=list)
    removed_targets: list[str] = Field(default_factory=list)
    grade_changes: list[dict[str, str]] = Field(default_factory=list)
    expiring_soon: list[dict[str, Any]] = Field(default_factory=list)

    @property
    def has_regressions(self) -> bool:
        return bool(self.new_issues or self.escalated_issues)


def _issue_map(results: list[EndpointResult]) -> dict[tuple[str, str], Finding]:
    out: dict[tuple[str, str], Finding] = {}
    for r in results:
        for f in r.findings:
            if f.status == Status.VULNERABLE and f.severity != Severity.NONE:
                out[(r.target.key, f.plugin_id)] = f
    return out


def _to_change(target: str, f: Finding, prev: Finding | None = None) -> IssueChange:
    return IssueChange(
        target=target, plugin_id=f.plugin_id, title=f.title, severity=f.severity.value,
        previous_severity=prev.severity.value if prev else None, cves=f.cves, summary=f.summary,
    )


def diff_reports(baseline: ScanReport | None, current: ScanReport) -> DiffResult:
    diff = DiffResult(
        baseline_scan_id=baseline.scan_id if baseline else None,
        current_scan_id=current.scan_id,
    )
    base_map = _issue_map(baseline.results) if baseline else {}
    cur_map = _issue_map(current.results)
    base_targets = {r.target.key: r for r in baseline.results} if baseline else {}
    cur_targets = {r.target.key: r for r in current.results}

    for key, f in cur_map.items():
        target, _ = key
        if key not in base_map:
            diff.new_issues.append(_to_change(target, f))
        else:
            prev = base_map[key]
            if f.severity.rank > prev.severity.rank:
                diff.escalated_issues.append(_to_change(target, f, prev))
            else:
                diff.unchanged_issues.append(_to_change(target, f, prev))
    for key, f in base_map.items():
        if key not in cur_map:
            diff.fixed_issues.append(_to_change(key[0], f))
    diff.new_targets = sorted(set(cur_targets) - set(base_targets)) if baseline else []
    diff.removed_targets = sorted(set(base_targets) - set(cur_targets)) if baseline else []
    for tkey, cur_r in cur_targets.items():
        base_r = base_targets.get(tkey)
        if base_r and base_r.grade != cur_r.grade:
            diff.grade_changes.append({"target": tkey, "from": base_r.grade, "to": cur_r.grade})
        base_days = base_r.leaf_certificate.days_to_expiry if base_r and base_r.leaf_certificate else None
        cur_leaf = cur_r.leaf_certificate
        if cur_leaf and cur_leaf.days_to_expiry is not None and cur_leaf.days_to_expiry <= 30:
            if base_days is None or base_days > 30:
                diff.expiring_soon.append({
                    "target": tkey, "subject": cur_leaf.subject,
                    "days_to_expiry": cur_leaf.days_to_expiry,
                    "not_after": cur_leaf.not_after.isoformat() if cur_leaf.not_after else None,
                })
    return diff
