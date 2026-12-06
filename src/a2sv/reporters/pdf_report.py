from __future__ import annotations

import textwrap

from a2sv.models import ScanReport

_SEV_RGB = {
    "critical": (0.75, 0.10, 0.15),
    "high": (0.88, 0.35, 0.08),
    "medium": (0.82, 0.62, 0.05),
    "low": (0.15, 0.45, 0.85),
    "info": (0.35, 0.42, 0.50),
    "none": (0.15, 0.60, 0.30),
}


def _esc(text: str) -> str:
    clean = (
        text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        .encode("cp1252", "replace").decode("cp1252")
    )
    return clean


class _PDFCanvas:
    W = 595.0
    H = 842.0
    MARGIN = 42.0
    BOTTOM = 52.0

    def __init__(self) -> None:
        self.pages: list[list[str]] = []
        self.ops: list[str] = []
        self.y = self.H - self.MARGIN
        self.page_title = "A2SV Security Report"
        self.new_page()

    def new_page(self) -> None:
        if self.ops:
            self._footer()
            self.pages.append(self.ops)
        self.ops = []
        self.y = self.H - self.MARGIN
        # Header bar
        self.rect(0, self.H - 58, self.W, 58, (0.08, 0.12, 0.22))
        self.text(self.MARGIN, self.H - 36, self.page_title, size=15, bold=True, color=(1, 1, 1))
        self.y = self.H - 82

    def _footer(self) -> None:
        page_no = len(self.pages) + 1
        self.line(self.MARGIN, 40, self.W - self.MARGIN, 40, (0.82, 0.85, 0.90))
        self.text(self.MARGIN, 27, "A2SV v2.0 - Authorized TLS/PKI Security Audit", size=8, color=(0.4, 0.4, 0.45))
        self.text(self.W - self.MARGIN - 55, 27, f"Page {page_no}", size=8, color=(0.4, 0.4, 0.45))

    def ensure(self, needed: float) -> None:
        if self.y - needed < self.BOTTOM:
            self.new_page()

    def text(self, x: float, y: float, s: str, size: float = 10, bold: bool = False, mono: bool = False, color=(0.1, 0.1, 0.12)) -> None:
        font = "/F3" if mono else ("/F2" if bold else "/F1")
        r, g, b = color
        self.ops.append(f"BT {font} {size} Tf {r:.3f} {g:.3f} {b:.3f} rg {x:.2f} {y:.2f} Td ({_esc(s)}) Tj ET")

    def rect(self, x: float, y: float, w: float, h: float, color: tuple[float, float, float]) -> None:
        r, g, b = color
        self.ops.append(f"{r:.3f} {g:.3f} {b:.3f} rg {x:.2f} {y:.2f} {w:.2f} {h:.2f} re f")

    def line(self, x1: float, y1: float, x2: float, y2: float, color=(0.8, 0.8, 0.8)) -> None:
        r, g, b = color
        self.ops.append(f"{r:.3f} {g:.3f} {b:.3f} RG 0.6 w {x1:.2f} {y1:.2f} m {x2:.2f} {y2:.2f} l S")

    def paragraph(self, s: str, size: float = 9.5, bold: bool = False, mono: bool = False, color=(0.1, 0.1, 0.12), indent: float = 0.0, spacing: float = 4.0) -> None:
        usable = self.W - 2 * self.MARGIN - indent
        char_w = size * (0.60 if mono else (0.54 if bold else 0.50))
        cols = max(20, int(usable / char_w))
        lines = []
        for para in (s or "").splitlines() or [""]:
            lines.extend(textwrap.wrap(para, width=cols) or [""])
        line_h = size * 1.35
        for ln in lines:
            self.ensure(line_h + 2)
            self.y -= line_h
            self.text(self.MARGIN + indent, self.y, ln, size=size, bold=bold, mono=mono, color=color)
        self.y -= spacing

    def heading(self, s: str, size: float = 13) -> None:
        self.ensure(34)
        self.y -= 8
        self.paragraph(s, size=size, bold=True, color=(0.08, 0.12, 0.22), spacing=3)
        self.line(self.MARGIN, self.y + 2, self.W - self.MARGIN, self.y + 2, (0.25, 0.45, 0.80))
        self.y -= 4

    def build(self) -> bytes:
        self._footer()
        self.pages.append(self.ops)
        objects: list[bytes] = []
        # 1 Catalog, 2 Pages, 3 F1, 4 F2, 5 F3
        objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
        objects.append(b"")  # placeholder for Pages
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")

        page_ids: list[int] = []
        for ops in self.pages:
            stream = ("\n".join(ops) + "\n").encode("cp1252", "replace")
            page_obj_id = len(objects) + 1
            content_obj_id = page_obj_id + 1
            page_ids.append(page_obj_id)
            page_dict = (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {self.W:.0f} {self.H:.0f}] "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents {content_obj_id} 0 R >>"
            ).encode()
            objects.append(page_dict)
            objects.append(f"<< /Length {len(stream)} >>\nstream\n".encode() + stream + b"endstream")
        kids = " ".join(f"{pid} 0 R" for pid in page_ids)
        objects[1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode()

        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = [0]
        for idx, body in enumerate(objects, start=1):
            offsets.append(len(out))
            out.extend(f"{idx} 0 obj\n".encode() + body + b"\nendobj\n")
        xref_pos = len(out)
        out.extend(f"xref\n0 {len(objects) + 1}\n".encode())
        out.extend(b"0000000000 65535 f \n")
        for off in offsets[1:]:
            out.extend(f"{off:010d} 00000 n \n".encode())
        out.extend(
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode()
        )
        return bytes(out)


def to_pdf(report: ScanReport) -> bytes:
    c = _PDFCanvas()
    s = report.summary
    c.paragraph("Executive TLS / SSL & PKI Security Summary", size=18, bold=True, color=(0.08, 0.12, 0.22))
    c.paragraph(f"Scan ID: {report.scan_id}   |   Profile: {report.profile}   |   Engine: A2SV v{report.tool_version}", size=9, color=(0.3, 0.3, 0.35))
    c.paragraph(f"Started: {report.started_at.strftime('%Y-%m-%d %H:%M:%S UTC')}   |   Duration: {report.duration_ms / 1000:.2f}s", size=9, color=(0.3, 0.3, 0.35))

    # KPI cards
    cards = [
        ("TARGETS", str(s.total_targets), (0.15, 0.35, 0.75)),
        ("CRITICAL", str(s.vulnerabilities.get("critical", 0)), _SEV_RGB["critical"]),
        ("HIGH", str(s.vulnerabilities.get("high", 0)), _SEV_RGB["high"]),
        ("MEDIUM", str(s.vulnerabilities.get("medium", 0)), _SEV_RGB["medium"]),
        ("AVG RISK", f"{s.average_risk_score:.0f}", (0.2, 0.2, 0.25)),
    ]
    c.ensure(64)
    card_w = (c.W - 2 * c.MARGIN - 4 * 8) / 5
    for i, (label, val, col) in enumerate(cards):
        x = c.MARGIN + i * (card_w + 8)
        top = c.y - 2
        c.rect(x, top - 50, card_w, 50, (0.95, 0.96, 0.98))
        c.rect(x, top - 4, card_w, 4, col)
        c.text(x + 8, top - 22, label, size=7.5, bold=True, color=(0.35, 0.38, 0.45))
        c.text(x + 8, top - 42, val, size=17, bold=True, color=col)
    c.y -= 64

    c.heading("Compliance Posture")
    any_comp = False
    for r in report.results:
        for fw, comp in r.compliance.items():
            any_comp = True
            state = "PASS" if comp.passed else "FAIL"
            col = (0.1, 0.55, 0.25) if comp.passed else (0.78, 0.12, 0.15)
            failed = ", ".join(x.control for x in comp.failed_controls) or "All controls satisfied"
            c.paragraph(f"[{state}] {r.target.key} - {fw}: {failed}", size=8.5, bold=not comp.passed, color=col if not comp.passed else (0.15, 0.15, 0.18), spacing=2)
    if not any_comp:
        c.paragraph("No compliance frameworks evaluated.", size=9)

    c.heading("Endpoint Overview")
    for r in report.results:
        c.ensure(26)
        c.rect(c.MARGIN, c.y - 18, c.W - 2 * c.MARGIN, 20, (0.94, 0.95, 0.97))
        gcol = (0.1, 0.55, 0.25) if r.grade.startswith("A") else ((0.85, 0.55, 0.05) if r.grade in ("B", "C") else (0.78, 0.12, 0.15))
        c.text(c.MARGIN + 6, c.y - 13, r.target.key, size=9, bold=True)
        c.text(c.MARGIN + 235, c.y - 13, f"Grade: {r.grade}", size=9, bold=True, color=gcol)
        c.text(c.MARGIN + 305, c.y - 13, f"Risk: {r.risk_score:.1f}", size=9)
        c.text(c.MARGIN + 385, c.y - 13, f"Issues: {len(r.issues)}", size=9)
        c.y -= 23

    c.heading("Detailed Vulnerability Findings")
    found_any = False
    for r in report.results:
        if r.error:
            c.paragraph(f"{r.target.key}: ERROR - {r.error}", size=9, bold=True, color=(0.75, 0.1, 0.15))
        if not r.issues:
            continue
        found_any = True
        c.paragraph(r.target.key, size=11, bold=True, color=(0.08, 0.12, 0.22), spacing=2)
        for f in r.issues:
            col = _SEV_RGB.get(f.severity.value, (0.3, 0.3, 0.3))
            c.ensure(40)
            c.rect(c.MARGIN, c.y - 12, 3, 14, col)
            cves = f" [{', '.join(f.cves)}]" if f.cves else ""
            kev = " [CISA KEV]" if f.kev else ""
            c.paragraph(
                f"{f.severity.value.upper()} ({f.cvss31_score if f.cvss31_score is not None else '-'}) - {f.title}{cves}{kev}",
                size=9.5, bold=True, color=col, indent=8, spacing=1,
            )
            c.paragraph(f.summary, size=8.8, indent=8, spacing=2)
            if f.remediation:
                c.paragraph("Fix: " + f.remediation[0], size=8.3, color=(0.25, 0.28, 0.32), indent=12, spacing=6)
            else:
                c.y -= 4
    if not found_any:
        c.paragraph("No vulnerabilities detected at or above INFO severity on reachable endpoints.", size=10, color=(0.1, 0.55, 0.25))
    return c.build()
