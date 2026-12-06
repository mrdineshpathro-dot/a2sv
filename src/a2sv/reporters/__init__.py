from __future__ import annotations

from pathlib import Path

from a2sv.models import ScanReport
from a2sv.reporters.cbom import to_cbom
from a2sv.reporters.formats import to_csv, to_json, to_junit, to_markdown, to_ndjson, to_sarif, to_xml
from a2sv.reporters.html_report import to_html
from a2sv.reporters.pdf_report import to_pdf

SUPPORTED_FORMATS = ("console", "json", "ndjson", "jsonl", "csv", "xml", "junit", "sarif", "md", "markdown", "html", "pdf", "cbom")

_EXT_MAP = {
    ".json": "json", ".ndjson": "ndjson", ".jsonl": "ndjson", ".csv": "csv",
    ".sarif": "sarif", ".html": "html", ".htm": "html", ".pdf": "pdf",
    ".md": "markdown", ".cbom.json": "cbom", ".junit.xml": "junit", ".xml": "xml",
}


def infer_format(path: str | Path | None, default: str = "console") -> str:
    if not path:
        return default
    name = str(path).lower()
    for suffix in (".cbom.json", ".junit.xml"):
        if name.endswith(suffix):
            return _EXT_MAP[suffix]
    return _EXT_MAP.get(Path(name).suffix, default)


def render_report(report: ScanReport, fmt: str) -> str | bytes:
    fmt = fmt.lower()
    if fmt == "console":
        import io

        from rich.console import Console

        from a2sv.reporters.console import render_endpoint, render_summary

        buf = io.StringIO()
        con = Console(file=buf, force_terminal=False, color_system=None, width=120)
        for r in report.results:
            render_endpoint(con, r, verbose=True)
        render_summary(con, report)
        return buf.getvalue()
    if fmt == "json":
        return to_json(report)
    if fmt in ("ndjson", "jsonl"):
        return to_ndjson(report)
    if fmt == "csv":
        return to_csv(report)
    if fmt == "xml":
        return to_xml(report)
    if fmt == "junit":
        return to_junit(report)
    if fmt == "sarif":
        return to_sarif(report)
    if fmt in ("md", "markdown"):
        return to_markdown(report)
    if fmt == "html":
        return to_html(report)
    if fmt == "pdf":
        return to_pdf(report)
    if fmt == "cbom":
        return to_cbom(report)
    raise ValueError(f"Unsupported report format '{fmt}'. Choose from: {', '.join(SUPPORTED_FORMATS)}")


def write_report(report: ScanReport, destination: str | Path | None = None, fmt: str | None = None) -> str | bytes | None:
    chosen = (fmt or infer_format(destination, "json")).lower()
    if destination in (None, "", "-"):
        data = render_report(report, "json" if chosen == "console" else chosen)
        return data
    path = Path(destination)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = render_report(report, chosen)
    if isinstance(data, bytes):
        path.write_bytes(data)
    else:
        path.write_text(data, encoding="utf-8")
    return None
