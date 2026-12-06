from __future__ import annotations

import json
import math
from functools import lru_cache
from pathlib import Path
from typing import Any

from a2sv.data import load_json
from a2sv.models import Finding, Severity


@lru_cache(maxsize=512)
def cvss31_score(vector: str) -> float | None:
    try:
        from cvss import CVSS3

        return float(CVSS3(vector).scores()[0])
    except Exception:
        return _fallback_cvss31(vector)


@lru_cache(maxsize=512)
def cvss40_score(vector: str) -> float | None:
    try:
        from cvss import CVSS4

        return float(CVSS4(vector).base_score)
    except Exception:
        return None


def _fallback_cvss31(vector: str) -> float | None:
    """Pure-Python CVSS v3.1 base score fallback if optional `cvss` package is unavailable."""
    if not vector.startswith("CVSS:3."):
        return None
    parts = dict(p.split(":", 1) for p in vector.split("/")[1:] if ":" in p)
    weights_av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
    weights_ac = {"L": 0.77, "H": 0.44}
    weights_ui = {"N": 0.85, "R": 0.62}
    weights_cia = {"H": 0.56, "L": 0.22, "N": 0.0}
    scope_changed = parts.get("S") == "C"
    pr_map = {"N": 0.85, "L": 0.68 if scope_changed else 0.62, "H": 0.5 if scope_changed else 0.27}
    try:
        iss = 1 - ((1 - weights_cia[parts["C"]]) * (1 - weights_cia[parts["I"]]) * (1 - weights_cia[parts["A"]]))
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15) if scope_changed else 6.42 * iss
        exploit = 8.22 * weights_av[parts["AV"]] * weights_ac[parts["AC"]] * pr_map[parts["PR"]] * weights_ui[parts["UI"]]
        if impact <= 0:
            return 0.0
        raw = min(1.08 * (impact + exploit), 10.0) if scope_changed else min(impact + exploit, 10.0)
        return math.ceil(raw * 10.0) / 10.0
    except KeyError:
        return None


class CVECatalog:
    def __init__(self, custom_feed: str | Path | None = None) -> None:
        self._data: dict[str, dict[str, Any]] = dict(load_json("cve_catalog.json"))
        if custom_feed:
            self.merge_file(custom_feed)

    def merge_file(self, path: str | Path) -> None:
        p = Path(path)
        if not p.exists():
            return
        text = p.read_text(encoding="utf-8")
        stripped = text.lstrip()
        if p.suffix.lower() == ".csv" or stripped.startswith(("#model_version", "cve,")):
            import csv
            import io

            rows = [line for line in text.splitlines() if line.strip() and not line.startswith("#")]
            for row in csv.DictReader(io.StringIO("\n".join(rows))):
                cve = (row.get("cve") or "").strip().upper()
                if not cve.startswith("CVE-"):
                    continue
                patch: dict[str, Any] = {}
                if row.get("epss"):
                    patch["epss"] = float(row["epss"])
                if row.get("percentile"):
                    patch["epss_percentile"] = float(row["percentile"])
                self._data[cve] = {**self._data.get(cve, {}), **patch}
            return
        loaded = json.loads(text)
        if isinstance(loaded, dict):
            for k, v in loaded.items():
                if isinstance(v, dict):
                    self._data[k.upper()] = {**self._data.get(k.upper(), {}), **v}

    def get(self, cve: str) -> dict[str, Any]:
        return self._data.get(cve.upper(), {})

    def enrich(self, finding: Finding) -> Finding:
        best_31: tuple[float, str] | None = None
        best_40: tuple[float, str] | None = None
        epss_vals: list[float] = []
        kev = False
        for cve in finding.cves:
            entry = self.get(cve)
            v31 = finding.cvss31_vector or entry.get("cvss31")
            v40 = finding.cvss40_vector or entry.get("cvss40")
            if v31:
                s = cvss31_score(v31)
                if s is not None and (best_31 is None or s > best_31[0]):
                    best_31 = (s, v31)
            if v40:
                s = cvss40_score(v40)
                if s is not None and (best_40 is None or s > best_40[0]):
                    best_40 = (s, v40)
            if entry.get("epss") is not None:
                epss_vals.append(float(entry["epss"]))
            kev = kev or bool(entry.get("kev"))
        if best_31:
            finding.cvss31_score, finding.cvss31_vector = best_31
        if best_40:
            finding.cvss40_score, finding.cvss40_vector = best_40
        if epss_vals:
            finding.epss = max(epss_vals)
        finding.kev = kev or finding.kev
        if finding.cvss31_vector is None:
            # Map non-CVE posture findings to an appropriate severity-preserving vector.
            fallback_vec = _POSTURE_VECTORS.get(finding.severity)
            if fallback_vec:
                finding.cvss31_vector = fallback_vec
                finding.cvss31_score = cvss31_score(fallback_vec)
        if finding.status.value == "vulnerable":
            if finding.severity in (Severity.NONE, Severity.INFO) and finding.cvss31_score:
                finding.severity = Severity.from_score(finding.cvss31_score)
        return finding

    def to_dict(self) -> dict[str, dict[str, Any]]:
        return dict(self._data)


_POSTURE_VECTORS = {
    Severity.CRITICAL: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    Severity.HIGH: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    Severity.MEDIUM: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
    Severity.LOW: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
}


def risk_score_for_findings(findings: list[Finding], internet_facing: bool = True) -> float:
    """Weighted 0-100 risk score combining CVSS, KEV/EPSS, and confidence."""
    issues = [f for f in findings if f.status.value == "vulnerable" and f.severity != Severity.NONE]
    if not issues:
        return 0.0
    weights = {Severity.CRITICAL: 45.0, Severity.HIGH: 28.0, Severity.MEDIUM: 14.0, Severity.LOW: 6.0, Severity.INFO: 1.5}
    issues_sorted = sorted(issues, key=lambda f: (f.severity.rank, f.cvss31_score or 0.0), reverse=True)
    total = 0.0
    for idx, f in enumerate(issues_sorted):
        base = weights.get(f.severity, 1.0) * (0.65 ** idx) * max(0.2, f.confidence)
        boost = 1.0
        if f.kev:
            boost += 0.25
        if f.epss and f.epss >= 0.5:
            boost += 0.10
        total += base * boost
    if not internet_facing:
        total *= 0.8
    return round(min(100.0, total), 1)
