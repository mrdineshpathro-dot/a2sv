from __future__ import annotations

import csv
import io
import json
import re
import xml.etree.ElementTree as ET
from typing import Any

from a2sv.models import Finding, ScanReport, Severity, Status


def to_json(report: ScanReport, pretty: bool = True) -> str:
    return report.model_dump_json(indent=2 if pretty else None)


def to_ndjson(report: ScanReport) -> str:
    lines = [
        json.dumps(
            {
                "type": "scan_meta", "schema_version": report.schema_version, "scan_id": report.scan_id,
                "tool_version": report.tool_version, "profile": report.profile,
                "started_at": report.started_at.isoformat(),
                "finished_at": report.finished_at.isoformat() if report.finished_at else None,
                "summary": report.summary.model_dump(mode="json"),
            },
            separators=(",", ":"),
        )
    ]
    for r in report.results:
        lines.append(json.dumps({"type": "endpoint", "result": r.model_dump(mode="json")}, separators=(",", ":")))
    return "\n".join(lines) + "\n"


def to_csv(report: ScanReport) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "target", "host", "port", "starttls", "reachable", "grade", "risk_score",
        "plugin_id", "title", "status", "severity", "cves", "cvss31_score", "cvss40_score",
        "kev", "epss", "confidence", "summary", "remediation",
    ])
    for r in report.results:
        if not r.findings:
            writer.writerow([
                r.target.key, r.target.host, r.target.port, r.target.starttls or "", r.reachable,
                r.grade, r.risk_score, "", "", "error" if r.error else "none", "none", "", "", "",
                "", "", "", r.error or "No checks executed", "",
            ])
        for f in r.findings:
            writer.writerow([
                r.target.key, r.target.host, r.target.port, r.target.starttls or "", r.reachable,
                r.grade, r.risk_score, f.plugin_id, f.title, f.status.value, f.severity.value,
                ";".join(f.cves), f.cvss31_score if f.cvss31_score is not None else "",
                f.cvss40_score if f.cvss40_score is not None else "", f.kev,
                f.epss if f.epss is not None else "", f.confidence, f.summary,
                " | ".join(f.remediation),
            ])
    return buf.getvalue()


def to_xml(report: ScanReport) -> str:
    root = ET.Element("a2sv", version=report.tool_version, scan_id=report.scan_id, profile=report.profile)
    s = ET.SubElement(root, "summary")
    for k, v in report.summary.model_dump(mode="json").items():
        el = ET.SubElement(s, k)
        el.text = json.dumps(v) if isinstance(v, (dict, list)) else str(v)
    targets_el = ET.SubElement(root, "targets")
    for r in report.results:
        t = ET.SubElement(
            targets_el, "target",
            key=r.target.key, reachable=str(r.reachable).lower(), grade=r.grade, risk_score=str(r.risk_score),
        )
        if r.error:
            ET.SubElement(t, "error").text = r.error
        tls_el = ET.SubElement(t, "tls")
        tls_el.text = json.dumps(r.tls.model_dump(mode="json"))
        for f in r.findings:
            fe = ET.SubElement(
                t, "finding",
                id=f.plugin_id, status=f.status.value, severity=f.severity.value,
                cves=",".join(f.cves), score=str(f.cvss31_score or ""),
            )
            ET.SubElement(fe, "title").text = f.title
            ET.SubElement(fe, "summary").text = f.summary
            ET.SubElement(fe, "evidence").text = json.dumps(f.evidence, default=str)
            for rem in f.remediation:
                ET.SubElement(fe, "remediation").text = rem
    ET.indent(root)
    return ET.tostring(root, encoding="unicode", xml_declaration=True)


def to_junit(report: ScanReport, fail_on: Severity = Severity.MEDIUM) -> str:
    suite = ET.Element("testsuite", name="a2sv", tests=str(len(report.results)))
    failures = 0
    errors = 0
    for r in report.results:
        tc = ET.SubElement(suite, "testcase", classname="a2sv.tls", name=r.target.key, time=f"{r.duration_ms / 1000:.3f}")
        if not r.reachable:
            errors += 1
            ET.SubElement(tc, "error", message=r.error or "Unreachable").text = r.error or "Endpoint unreachable"
            continue
        bad = [f for f in r.issues if f.severity.rank >= fail_on.rank]
        if bad:
            failures += 1
            msg = "; ".join(f"[{f.severity.value.upper()}] {f.title}: {f.summary}" for f in bad)
            ET.SubElement(tc, "failure", message=f"{len(bad)} finding(s) >= {fail_on.value}").text = msg
        ET.SubElement(tc, "system-out").text = f"Grade: {r.grade} (score {r.grade_score}), Risk: {r.risk_score}"
    suite.set("failures", str(failures))
    suite.set("errors", str(errors))
    ET.indent(suite)
    return ET.tostring(suite, encoding="unicode", xml_declaration=True)


_SARIF_LEVEL = {
    Severity.CRITICAL: "error", Severity.HIGH: "error",
    Severity.MEDIUM: "warning", Severity.LOW: "note", Severity.INFO: "note", Severity.NONE: "none",
}
_CWE_RE = re.compile(r"CWE-(\d+)")


def to_sarif(report: ScanReport) -> str:
    rules: list[dict[str, Any]] = []
    rule_index: dict[str, int] = {}
    results: list[dict[str, Any]] = []

    def ensure_rule(f: Finding) -> int:
        if f.plugin_id in rule_index:
            return rule_index[f.plugin_id]
        props: dict[str, Any] = {"tags": ["security", "tls", *f.tags], "security-severity": f"{f.cvss31_score or 0.0:.1f}"}
        if f.cves:
            props["cves"] = f.cves
        if f.cwe:
            m = _CWE_RE.search(f.cwe)
            if m:
                props["cwe"] = f.cwe
        rule = {
            "id": f.plugin_id,
            "name": f.title.replace(" ", ""),
            "shortDescription": {"text": f.title},
            "fullDescription": {"text": f.details or f.title},
            "help": {
                "text": "\n".join(f.remediation) or f.title,
                "markdown": "\n".join(f"- {x}" for x in f.remediation) or f.title,
            },
            "defaultConfiguration": {"level": _SARIF_LEVEL.get(f.severity, "warning")},
            "properties": props,
        }
        if f.references:
            rule["helpUri"] = f.references[0]
        rule_index[f.plugin_id] = len(rules)
        rules.append(rule)
        return rule_index[f.plugin_id]

    for r in report.results:
        loc_uri = f"https://{r.target.host}:{r.target.port}/"
        for f in r.findings:
            if f.status not in (Status.VULNERABLE, Status.ERROR):
                continue
            if f.status == Status.VULNERABLE and f.severity == Severity.NONE:
                continue
            idx = ensure_rule(f)
            res: dict[str, Any] = {
                "ruleId": f.plugin_id,
                "ruleIndex": idx,
                "level": "error" if f.status == Status.ERROR else _SARIF_LEVEL.get(f.severity, "warning"),
                "message": {"text": f"{r.target.key}: {f.summary or f.title}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": loc_uri},
                            "region": {"startLine": 1},
                        },
                        "logicalLocations": [
                            {"name": r.target.key, "fullyQualifiedName": f"{r.target.host}:{r.target.port}", "kind": "endpoint"}
                        ],
                    }
                ],
                "properties": {
                    "target": r.target.key,
                    "port": r.target.port,
                    "protocol": r.target.starttls or "tls",
                    "grade": r.grade,
                    "confidence": f.confidence,
                    "kev": f.kev,
                    "evidence": json.loads(json.dumps(f.evidence, default=str)),
                },
            }
            if f.cwe:
                m = _CWE_RE.search(f.cwe)
                if m:
                    res["taxa"] = [
                        {
                            "id": m.group(1),
                            "toolComponent": {
                                "name": "CWE",
                                "guid": "A7D7B2D8-7B93-4B91-9B8F-2E9C8F6E2A1D",
                            },
                        }
                    ]
            results.append(res)

    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "A2SV",
                        "fullName": "Auto Scanning to SSL/TLS Vulnerability",
                        "version": report.tool_version,
                        "informationUri": "https://github.com/mrdineshpathro-dot/a2sv",
                        "rules": rules,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": not report.errors,
                        "startTimeUtc": report.started_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "endTimeUtc": (report.finished_at or report.started_at).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    }
                ],
                "results": results,
                "taxonomies": [
                    {
                        "name": "CWE",
                        "guid": "A7D7B2D8-7B93-4B91-9B8F-2E9C8F6E2A1D",
                        "organization": "MITRE",
                        "informationUri": "https://cwe.mitre.org/",
                    }
                ],
            }
        ],
    }
    return json.dumps(doc, indent=2)


def to_markdown(report: ScanReport) -> str:
    s = report.summary
    lines = [
        "# 🔐 A2SV TLS/SSL Security Report",
        "",
        f"- **Scan ID:** `{report.scan_id}`",
        f"- **Profile:** `{report.profile}` | **Version:** `{report.tool_version}`",
        f"- **Started:** {report.started_at.isoformat()} | **Duration:** {report.duration_ms / 1000:.2f}s",
        f"- **Targets:** {s.total_targets} ({s.reachable_targets} reachable) | **Avg risk:** {s.average_risk_score}/100",
        "",
        "## 📊 Findings by Severity",
        "",
        "| Critical | High | Medium | Low | Info |",
        "|---:|---:|---:|---:|---:|",
        f"| {s.vulnerabilities.get('critical', 0)} | {s.vulnerabilities.get('high', 0)} | {s.vulnerabilities.get('medium', 0)} | {s.vulnerabilities.get('low', 0)} | {s.vulnerabilities.get('info', 0)} |",
        "",
        "## 🖥️ Endpoint Results",
        "",
        "| Target | Reachable | Grade | Risk | Protocols | Issues |",
        "|---|---|---|---:|---|---:|",
    ]
    for r in report.results:
        emoji = {"A+": "🟢", "A": "🟢", "A-": "🟢", "B": "🟡", "C": "🟠", "D": "🔴", "E": "🔴", "F": "🔴", "T": "⚠️", "M": "⚠️"}.get(r.grade, "⚪")
        lines.append(
            f"| `{r.target.key}` | {'✅' if r.reachable else '❌'} | {emoji} **{r.grade}** | {r.risk_score} | "
            f"{', '.join(r.tls.supported_protocols) or '-'} | {len(r.issues)} |"
        )
    lines.extend(["", "## 🚨 Detailed Findings", ""])
    for r in report.results:
        if not r.issues and not r.error:
            continue
        lines.append(f"### `{r.target.key}` — Grade {r.grade}")
        if r.error:
            lines.append(f"- ❌ **Error:** {r.error}")
        for f in r.issues:
            badge = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "ℹ️"}.get(f.severity.value, "⚪")
            cves = f" ({', '.join(f.cves)})" if f.cves else ""
            kev = " 🚨 **[CISA KEV]**" if f.kev else ""
            lines.append(f"- {badge} **{f.severity.value.upper()}** — **{f.title}**{cves}{kev}: {f.summary}")
            for rem in f.remediation[:2]:
                lines.append(f"  - 🛠️ {rem}")
        lines.append("")
    return "\n".join(lines)
