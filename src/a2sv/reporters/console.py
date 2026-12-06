from __future__ import annotations

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table
from rich.text import Text

from a2sv import __version__
from a2sv.models import EndpointResult, ScanReport, Severity, Status
from a2sv.store.database import DiffResult

SEV_STYLE = {
    Severity.CRITICAL: "bold white on red3",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "bold cyan",
    Severity.INFO: "dim cyan",
    Severity.NONE: "green",
}
GRADE_STYLE = {
    "A+": "bold green", "A": "bold green", "A-": "green",
    "B": "bold yellow", "C": "yellow", "D": "bold red",
    "E": "bold red", "F": "bold white on red3", "T": "bold yellow", "M": "bold red",
}

BANNER = rf"""
   ___   ____  ____ _   __
  /   | |___ \/ ___/| | / /   [bold cyan]Auto Scanning to SSL/TLS Vulnerability[/bold cyan]
 / /| | __/ /\__ \ | |/ /    [dim]v{__version__} · TLS · PKI · PQC · Compliance[/dim]
/ ___ |/ __/___/ / |___/
/_/  |_/____/____/  [_]     [yellow]Authorized use only — scan systems you own or may test[/yellow]
""".rstrip()


def make_console(quiet: bool = False, no_color: bool = False) -> Console:
    import os
    import sys

    return Console(
        stderr=True,
        quiet=quiet,
        no_color=no_color or bool(os.environ.get("NO_COLOR")) or not sys.stderr.isatty(),
    )


def render_banner(console: Console) -> None:
    console.print(BANNER, highlight=False)


def make_progress(console: Console) -> Progress:
    return Progress(
        SpinnerColumn(style="cyan"),
        TextColumn("[bold cyan]{task.fields[target]}"),
        BarColumn(bar_width=28, complete_style="cyan", finished_style="green"),
        MofNCompleteColumn(),
        TextColumn("•"),
        TimeElapsedColumn(),
        console=console,
        transient=False,
    )


def _status_label(status: Status) -> Text:
    if status == Status.VULNERABLE:
        return Text("VULN", style="bold red")
    if status == Status.NOT_VULNERABLE:
        return Text("OK", style="green")
    if status == Status.INCONCLUSIVE:
        return Text("?", style="yellow")
    if status == Status.ERROR:
        return Text("ERR", style="bold magenta")
    return Text("SKIP", style="dim")


def render_endpoint(console: Console, r: EndpointResult, verbose: bool = False) -> None:
    title = Text()
    title.append(f" {r.target.key} ", style="bold white")
    title.append(f"  Grade {r.grade} ", style=GRADE_STYLE.get(r.grade, "white"))
    title.append(f" Risk {r.risk_score:.1f}/100 ", style="dim")
    if not r.reachable:
        console.print(Panel(f"[red]{r.error or 'Endpoint unreachable'}[/red]", title=title, border_style="red"))
        return

    tls_line = (
        f"[dim]Protocols:[/dim] {', '.join(r.tls.supported_protocols) or '-'}   "
        f"[dim]Negotiated:[/dim] {r.tls.negotiated_protocol or '-'} / {r.tls.cipher_iana or r.tls.negotiated_cipher or '-'}"
    )
    cert_line = ""
    if r.leaf_certificate:
        c = r.leaf_certificate
        days = c.days_to_expiry
        day_style = "red" if (days is not None and days < 0) else ("yellow" if (days is not None and days <= 30) else "green")
        cert_line = (
            f"[dim]Cert:[/dim] {c.common_name or c.subject[:48]} ({c.key_type} {c.key_size}, {c.signature_hash}) — "
            f"expires in [{day_style}]{days}d[/{day_style}]"
        )

    table = Table(box=box.SIMPLE_HEAVY, show_header=True, header_style="bold dim", expand=True, pad_edge=False)
    table.add_column("Sev", width=9)
    table.add_column("Finding", width=30, overflow="fold")
    table.add_column("CVSS", width=6, justify="right")
    table.add_column("Result", overflow="fold")

    shown = [f for f in r.findings if verbose or f.status in (Status.VULNERABLE, Status.ERROR, Status.INCONCLUSIVE)]
    if not verbose:
        shown = [f for f in shown if not (f.status == Status.VULNERABLE and f.severity == Severity.INFO)] or [
            f for f in r.findings if f.status == Status.VULNERABLE and f.severity == Severity.INFO
        ][:2]
    for f in shown:
        if f.status == Status.NOT_VULNERABLE:
            sev_txt = Text("PASS", style="green")
        else:
            sev_txt = Text(f.severity.value.upper(), style=SEV_STYLE.get(f.severity, "white"))
        name = f.title
        if f.kev:
            name += " 🚨KEV"
        if f.cves:
            name += f"\n[dim]{', '.join(f.cves[:2])}[/dim]"
        score = f"{f.cvss31_score:.1f}" if f.cvss31_score is not None else "-"
        summary = f.summary
        if f.status == Status.VULNERABLE and f.remediation and verbose:
            summary += f"\n[green]↳ Fix:[/green] {f.remediation[0]}"
        table.add_row(sev_txt, name, score, summary)

    comp_parts = []
    for fw, comp in r.compliance.items():
        mark = "[green]✔[/green]" if comp.passed else "[red]✘[/red]"
        comp_parts.append(f"{mark} {fw}")
    comp_line = "[dim]Compliance:[/dim] " + "  ".join(comp_parts) if comp_parts else ""

    console.print(Panel(tls_line + (f"\n{cert_line}" if cert_line else "") + (f"\n{comp_line}" if comp_line else ""), title=title, border_style="blue", padding=(0, 1)))
    if shown:
        console.print(table)
    elif not verbose:
        console.print("[green]  ✔ All selected checks passed with no findings.[/green]")


def render_summary(console: Console, report: ScanReport) -> None:
    s = report.summary
    t = Table(title="📊 A2SV Scan Summary", box=box.ROUNDED, title_style="bold cyan")
    t.add_column("Metric", style="bold")
    t.add_column("Value", justify="right")
    t.add_row("Targets", f"{s.total_targets} ({s.reachable_targets} reachable, {s.unreachable_targets} unreachable)")
    t.add_row("Duration", f"{report.duration_ms / 1000:.2f}s")
    t.add_row("Targets w/ issues", str(s.targets_with_issues))
    t.add_row("Critical / High", f"[bold red]{s.vulnerabilities.get('critical', 0)}[/bold red] / [red]{s.vulnerabilities.get('high', 0)}[/red]")
    t.add_row("Medium / Low / Info", f"[yellow]{s.vulnerabilities.get('medium', 0)}[/yellow] / [cyan]{s.vulnerabilities.get('low', 0)}[/cyan] / [dim]{s.vulnerabilities.get('info', 0)}[/dim]")
    t.add_row("Inconclusive / Errors", f"{s.inconclusive_checks} / {s.error_checks}")
    t.add_row("Certs expired / ≤30d", f"{s.expired_certificates} / {s.expiring_within_30d}")
    t.add_row("Grades", ", ".join(f"{g}:{n}" for g, n in sorted(s.grade_distribution.items())))
    t.add_row("Avg risk score", f"{s.average_risk_score:.1f} / 100")
    console.print(t)
    for err in report.errors:
        console.print(f"[yellow]⚠ {err}[/yellow]")


def render_diff(console: Console, diff: DiffResult) -> None:
    t = Table(title="🔁 Baseline Diff", box=box.ROUNDED, title_style="bold cyan")
    t.add_column("Change", width=12)
    t.add_column("Target", width=28)
    t.add_column("Finding", width=30)
    t.add_column("Severity")
    for f in diff.new_issues:
        t.add_row("[bold red]NEW[/bold red]", f.target, f.title, f.severity.upper())
    for f in diff.escalated_issues:
        t.add_row("[red]ESCALATED[/red]", f.target, f.title, f"{f.previous_severity} → {f.severity.upper()}")
    for f in diff.fixed_issues:
        t.add_row("[green]FIXED[/green]", f.target, f.title, f.severity.upper())
    for gc in diff.grade_changes:
        t.add_row("[yellow]GRADE[/yellow]", gc["target"], "Letter grade changed", f"{gc['from']} → {gc['to']}")
    for ex in diff.expiring_soon:
        t.add_row("[yellow]EXPIRING[/yellow]", ex["target"], "Certificate ≤30d", f"{ex['days_to_expiry']}d")
    if t.row_count == 0:
        console.print("[green]✔ No new, escalated, or fixed issues compared to baseline.[/green]")
    else:
        console.print(t)
    console.print(
        f"[dim]New: {len(diff.new_issues)} · Escalated: {len(diff.escalated_issues)} · "
        f"Fixed: {len(diff.fixed_issues)} · Unchanged: {len(diff.unchanged_issues)}[/dim]"
    )
