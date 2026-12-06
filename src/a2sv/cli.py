from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Optional

import typer

from a2sv import __version__
from a2sv.config import PROFILE_DEFINITIONS, build_config
from a2sv.engine.resolver import expand_inputs, parse_port_spec
from a2sv.engine.scanner import Scanner
from a2sv.engine.scope import ScopeGuard
from a2sv.models import ScanReport, Severity, Transport
from a2sv.plugins import all_plugins
from a2sv.reporters import SUPPORTED_FORMATS, infer_format, render_report, write_report
from a2sv.reporters.console import (
    make_console,
    make_progress,
    render_banner,
    render_diff,
    render_endpoint,
    render_summary,
)
from a2sv.store.database import ScanStore, diff_reports

app = typer.Typer(
    name="a2sv",
    help="🔐 A2SV — Auto Scanning to SSL/TLS Vulnerability (v2.0): async TLS, PKI, PQC & compliance platform.",
    add_completion=True,
    no_args_is_help=False,
    rich_markup_mode="rich",
    context_settings={"help_option_names": ["-h", "--help"]},
)

_SUBCOMMANDS = {
    "scan", "diff", "plugins", "profiles", "serve", "agent", "schedule",
    "self-update", "update-db", "remediate", "cbom", "inventory", "history",
}


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"A2SV v{__version__}")
        raise typer.Exit(0)


def _parse_severity(value: str | None) -> Severity | None:
    if not value or value.lower() in ("none", "off", "false", "never"):
        return None
    try:
        return Severity(value.lower())
    except ValueError:
        valid = ", ".join(s.value for s in Severity)
        raise typer.BadParameter(f"Invalid severity '{value}'. Choose from: {valid}") from None


def _load_report(path: str | Path) -> ScanReport:
    p = Path(path)
    if not p.exists():
        raise typer.BadParameter(f"Report file not found: {p}")
    return ScanReport.model_validate_json(p.read_text(encoding="utf-8"))


@app.command("scan", context_settings={"allow_extra_args": False, "help_option_names": ["-h", "--help"]})
def scan_cmd(
    targets: list[str] = typer.Argument(None, help="Targets: host, URL, host:port, [ipv6]:port, CIDR, or sni@ip:port"),
    target: Optional[list[str]] = typer.Option(None, "-t", "--target", help="Target URL/IP/hostname (repeatable, v1.x compatible)"),
    targetfile: Optional[list[str]] = typer.Option(None, "-tf", "--targetfile", help="File with targets (.txt/.csv/.json/.xml Nmap) or '-' for stdin"),
    nmap_xml: Optional[list[str]] = typer.Option(None, "--nmap-xml", help="Import open TLS/STARTTLS ports from Nmap XML"),
    k8s_file: Optional[list[str]] = typer.Option(None, "--from-k8s-file", help="Import Ingress/Gateway/Route YAML manifests"),
    aws_region: Optional[str] = typer.Option(None, "--from-aws", help="Discover AWS ALB/NLB/CloudFront TLS listeners in region"),
    aws_profile: Optional[str] = typer.Option(None, "--aws-profile", help="AWS named profile"),
    ct_domain: Optional[list[str]] = typer.Option(None, "--ct-enum", help="Enumerate subdomains via crt.sh for domain"),
    shodan_query: Optional[str] = typer.Option(None, "--shodan-query", help="Shodan search query (needs SHODAN_API_KEY)"),
    port: Optional[str] = typer.Option(None, "-p", "--port", help="Custom port / default 443 (v1.x compatible)"),
    ports: Optional[str] = typer.Option(None, "--ports", help="Comma/range port list, e.g. 443,8443,993,995,25,587"),
    starttls: Optional[str] = typer.Option(None, "--starttls", help="Force STARTTLS protocol: smtp|imap|pop3|ftp|ldap|xmpp|postgres|mysql|nntp|sieve|rdp"),
    transport: str = typer.Option("tcp", "--transport", help="Transport protocol: tcp or udp (DTLS/QUIC)"),
    sni: Optional[str] = typer.Option(None, "--sni", help="Override TLS SNI server name"),
    no_sni: bool = typer.Option(False, "--no-sni", help="Disable SNI extension"),
    ipv4: bool = typer.Option(True, "--ipv4/--no-ipv4", help="Resolve/use IPv4 addresses"),
    ipv6: bool = typer.Option(True, "--ipv6/--no-ipv6", help="Resolve/use IPv6 addresses"),
    module: Optional[str] = typer.Option(None, "-m", "--module", help="Single module or comma list (v1.x: heart, ccs, poodle, freak, logjam, drown, crime, anonymous)"),
    include: Optional[list[str]] = typer.Option(None, "--include", help="Include plugin IDs, aliases, or tag:<tag>"),
    exclude: Optional[list[str]] = typer.Option(None, "--exclude", help="Exclude plugin IDs, aliases, or tag:<tag>"),
    plugin_dir: Optional[list[str]] = typer.Option(None, "--plugin-dir", help="Load third-party CheckPlugin classes from directory"),
    profile: Optional[str] = typer.Option(None, "--profile", help=f"Scan profile: {', '.join(PROFILE_DEFINITIONS)}"),
    config_path: Optional[Path] = typer.Option(None, "-c", "--config", help="TOML or YAML config file"),
    concurrency: Optional[int] = typer.Option(None, "--concurrency", "-j", help="Max concurrent endpoint scans (default 50)"),
    rate: Optional[float] = typer.Option(None, "--rate", help="Global handshakes/sec limit"),
    per_host_rate: Optional[float] = typer.Option(None, "--per-host-rate", help="Per-host handshakes/sec limit"),
    timeout: Optional[float] = typer.Option(None, "--timeout", help="Per-connection timeout in seconds (default 6)"),
    retries: Optional[int] = typer.Option(None, "--retries", help="Retries on transient network errors (default 1)"),
    aggressive: bool = typer.Option(False, "--aggressive", help="Enable active renegotiation/padding/memory probes"),
    acknowledge_scope: bool = typer.Option(False, "--acknowledge-scope", help="Confirm authorization for CIDR/range scans"),
    max_targets: Optional[int] = typer.Option(None, "--max-targets", help="Circuit breaker cap on expanded targets (default 4096)"),
    allow_cidr: Optional[list[str]] = typer.Option(None, "--allow-cidr", help="Restrict scan to CIDR allowlist"),
    deny_cidr: Optional[list[str]] = typer.Option(None, "--deny-cidr", help="Denylist CIDRs"),
    no_private: bool = typer.Option(False, "--no-private", help="Block RFC1918/loopback/link-local targets"),
    ca_bundle: Optional[str] = typer.Option(None, "--ca-bundle", help="Custom CA bundle PEM for private PKI trust"),
    client_cert: Optional[str] = typer.Option(None, "--client-cert", help="Client certificate PEM for mTLS endpoints"),
    client_key: Optional[str] = typer.Option(None, "--client-key", help="Client private key PEM for mTLS"),
    proxy: Optional[str] = typer.Option(None, "--proxy", help="http://, https://, socks5:// or socks5h:// proxy"),
    dns_server: Optional[str] = typer.Option(None, "--dns-server", help="Custom DNS resolver IP"),
    fetch_aia: bool = typer.Option(False, "--fetch-aia", help="Fetch missing intermediate certs via AIA"),
    check_revocation: bool = typer.Option(False, "--check-revocation", help="Query live OCSP responder when not stapled"),
    no_http: bool = typer.Option(False, "--no-http", help="Skip HTTP/HSTS/mixed-content probing"),
    compliance: Optional[list[str]] = typer.Option(None, "--compliance", help="Frameworks: 'PCI DSS 4.0', 'NIST SP 800-52r2', 'Mozilla Modern', 'HIPAA', 'SOC 2'"),
    server_type: Optional[str] = typer.Option(None, "--server-type", help="Server for tailored remediation (nginx, apache, haproxy, iis, envoy, tomcat, postfix, dovecot, aws_elb)"),
    out: Optional[list[str]] = typer.Option(None, "-o", "--out", help="Output file (repeatable; format inferred from extension: .json/.sarif/.html/.pdf/.csv/.md/.cbom.json/.xml)"),
    fmt: Optional[str] = typer.Option(None, "--format", help=f"Output format: {', '.join(SUPPORTED_FORMATS)} (stdout when no -o and not console)"),
    display: Optional[str] = typer.Option(None, "-d", "--display", help="[Y/y] Show output, [N/n] Hide output (v1.x compatible)"),
    quiet: bool = typer.Option(False, "-q", "--quiet", help="Suppress console report (stderr); errors still reported"),
    verbose: bool = typer.Option(False, "-V", "--verbose", help="Show passing checks and remediation in console"),
    no_color: bool = typer.Option(False, "--no-color", help="Disable ANSI colors"),
    evidence_dir: Optional[str] = typer.Option(None, "--evidence-dir", help="Write SHA-256 hashed auditor evidence bundle"),
    fail_on: Optional[str] = typer.Option(None, "--fail-on", help="Exit 1 if findings >= severity (critical|high|medium|low|info); with --baseline only NEW/escalated issues fail"),
    fail_on_incomplete: bool = typer.Option(True, "--fail-on-incomplete/--no-fail-on-incomplete", help="Exit 3 if scan was interrupted or all targets failed (default: enabled)"),
    baseline: Optional[Path] = typer.Option(None, "--baseline", help="Baseline JSON report for diff/regression gating"),
    save_baseline: Optional[Path] = typer.Option(None, "--save-baseline", help="Write JSON report as future baseline"),
    db: Optional[str] = typer.Option(None, "--db", help="SQLite history database path (default .a2sv/a2sv.db)"),
    no_store: bool = typer.Option(False, "--no-store", help="Do not persist results to SQLite"),
    encrypt_store: bool = typer.Option(False, "--encrypt-store", help="Encrypt stored reports at rest (Fernet)"),
    webhook: Optional[list[str]] = typer.Option(None, "--webhook", help="Slack/Teams/Discord/generic webhook URL (repeatable)"),
    webhook_secret: Optional[str] = typer.Option(None, "--webhook-secret", help="HMAC-SHA256 signing secret for generic webhooks"),
    update: bool = typer.Option(False, "-u", "--update", help="Check for signed A2SV release update (never runs git reset)"),
    version: Optional[bool] = typer.Option(None, "-v", "--version", callback=_version_callback, is_eager=True, help="Show version"),
) -> None:
    """Scan TLS/SSL endpoints for vulnerabilities, PKI issues, compliance & PQC readiness."""
    if update:
        from a2sv.integrations.updater import self_update

        info = asyncio.run(self_update(apply=False))
        typer.echo(json.dumps(info, indent=2))
        raise typer.Exit(0)

    display_off = quiet or (display is not None and display.lower() == "n")
    console = make_console(quiet=display_off, no_color=no_color)

    inc = list(include or [])
    if module:
        inc = [module, *inc]

    try:
        cfg = build_config(
            config_path,
            profile=profile,
            concurrency=concurrency,
            rate_limit=rate,
            per_host_rate=per_host_rate,
            timeout=timeout,
            retries=retries,
            include=inc,
            exclude=list(exclude or []),
            aggressive=aggressive or None,
            acknowledge_scope=acknowledge_scope or None,
            max_targets=max_targets,
            allow_cidrs=list(allow_cidr or []),
            deny_cidrs=list(deny_cidr or []),
            allow_private=False if no_private else None,
            no_sni=no_sni or None,
            ipv4=ipv4 if not ipv4 else None,
            ipv6=ipv6 if not ipv6 else None,
            ca_bundle=ca_bundle,
            client_cert=client_cert,
            client_key=client_key,
            proxy=proxy,
            dns_server=dns_server,
            fetch_aia=fetch_aia or None,
            check_revocation=check_revocation or None,
            http_probe=False if no_http else None,
            fail_on=_parse_severity(fail_on),
            fail_on_incomplete=fail_on_incomplete,
            compliance=list(compliance or []),
            server_type=server_type,
            evidence_dir=evidence_dir,
            database=db,
            encrypt_store=encrypt_store or None,
            webhooks=list(webhook or []),
            webhook_secret=webhook_secret,
            quiet=display_off or None,
            no_color=no_color or None,
        )
    except Exception as exc:
        console.print(f"[red]Configuration error:[/red] {exc}")
        raise typer.Exit(2) from None

    if cfg.profile not in PROFILE_DEFINITIONS:
        console.print(f"[red]Unknown profile '{cfg.profile}'. Available: {', '.join(PROFILE_DEFINITIONS)}[/red]")
        raise typer.Exit(2)
    if fmt and fmt.lower() not in SUPPORTED_FORMATS:
        console.print(f"[red]Unknown format '{fmt}'. Supported: {', '.join(SUPPORTED_FORMATS)}[/red]")
        raise typer.Exit(2)

    try:
        chosen_ports = parse_port_spec(ports or port or "443")
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(2) from None

    try:
        trans = Transport(transport.lower())
    except ValueError:
        console.print("[red]--transport must be 'tcp' or 'udp'[/red]")
        raise typer.Exit(2) from None

    guard = ScopeGuard(cfg)
    raw_targets = [*(targets or []), *(target or [])]
    files = list(targetfile or []) + list(nmap_xml or [])

    # Validate plugin names early (before any network traffic).
    try:
        from a2sv.plugins import select_plugins

        active_plugins = select_plugins(cfg, plugin_dir)
    except Exception as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(2) from None

    if not display_off and (not out or (fmt or "console") == "console"):
        render_banner(console)

    try:
        resolved_targets, resolve_errors = expand_inputs(
            raw_targets,
            ports=chosen_ports,
            sni=sni,
            starttls=starttls,
            transport=trans,
            guard=guard,
            source_files=files,
        )
        for kf in k8s_file or []:
            from a2sv.integrations.cloud import import_kubernetes_yaml

            for t in import_kubernetes_yaml(kf):
                guard.check_host(t.host)
                guard.reserve()
                resolved_targets.append(t)
        if aws_region:
            from a2sv.integrations.cloud import import_aws_listeners

            aws_targets, policies = asyncio.run(asyncio.to_thread(import_aws_listeners, aws_region, aws_profile))
            resolved_targets.extend(aws_targets)
            for p in policies:
                console.print(f"[dim][AWS][/dim] {p}")
        import os

        for dom in ct_domain or []:
            from a2sv.integrations.cloud import discover_crtsh

            ct_targets = asyncio.run(discover_crtsh(dom, cfg.effective_timeout, cfg.max_targets))
            resolved_targets.extend(ct_targets)
        if shodan_query:
            key = os.environ.get("SHODAN_API_KEY")
            if not key:
                console.print("[red]SHODAN_API_KEY environment variable is required for --shodan-query[/red]")
                raise typer.Exit(2)
            from a2sv.integrations.cloud import discover_shodan

            resolved_targets.extend(asyncio.run(discover_shodan(shodan_query, key, cfg.effective_timeout)))
        if len(resolved_targets) > cfg.max_targets:
            console.print(f"[red]Circuit breaker: {len(resolved_targets)} targets exceeds --max-targets={cfg.max_targets}[/red]")
            raise typer.Exit(2)
    except Exception as exc:
        console.print(f"[red]Target discovery error:[/red] {exc}")
        raise typer.Exit(2) from None

    for err in resolve_errors:
        console.print(f"[yellow]⚠ {err}[/yellow]")

    if not resolved_targets:
        if resolve_errors:
            console.print("[red]No scannable in-scope targets remain — resolve the scope/parse errors above.[/red]")
        else:
            console.print("[yellow]No targets specified. Use -t example.com, positional targets, -tf targets.txt, or --help.[/yellow]")
        raise typer.Exit(2)

    output_mode = (fmt or "console").lower()
    show_console = not display_off and (not out or output_mode == "console")
    if show_console:
        _, _, agg = cfg.resolved_selection()
        console.print(
            f"[dim]Scanning [bold]{len(resolved_targets)}[/bold] target(s) · profile [bold]{cfg.profile}[/bold] · "
            f"{len(active_plugins)} plugins · concurrency {cfg.concurrency}"
            + (" · [bold red]AGGRESSIVE[/bold red]" if agg else "") + "[/dim]\n"
        )

    async def _run() -> ScanReport:
        progress_ctx = make_progress(console) if (show_console and sys.stderr.isatty()) else None
        task_id = None

        def on_event(ev: dict) -> None:
            nonlocal task_id
            if progress_ctx is None:
                if show_console and ev["type"] == "target_finished":
                    style = "green" if ev["reachable"] and ev["issues"] == 0 else ("yellow" if ev["reachable"] else "red")
                    console.print(
                        f"  [{style}]{'✔' if ev['reachable'] else '✘'}[/{style}] {ev['target']} "
                        f"[{ev['completed']}/{ev['total']}] grade={ev['grade']} issues={ev['issues']}"
                    )
                return
            if ev["type"] == "started":
                task_id = progress_ctx.add_task("scan", total=ev["total"], target="starting…")
            elif ev["type"] == "target_started" and task_id is not None:
                progress_ctx.update(task_id, target=ev["target"][:42])
            elif ev["type"] == "target_finished" and task_id is not None:
                progress_ctx.advance(task_id, 1)

        async with Scanner(cfg, plugins=active_plugins, plugin_dirs=plugin_dir, guard=guard, persist=not no_store) as scanner:
            if progress_ctx is not None:
                with progress_ctx:
                    try:
                        return await scanner.scan(resolved_targets, progress=on_event)
                    except KeyboardInterrupt:
                        console.print("\n[yellow]Interrupted — flushing partial results…[/yellow]")
                        raise
            return await scanner.scan(resolved_targets, progress=on_event)

    interrupted = False
    try:
        report = asyncio.run(_run())
    except KeyboardInterrupt:
        console.print("\n[yellow]Scan cancelled by user.[/yellow]")
        raise typer.Exit(3) from None

    if report.errors:
        interrupted = any("interrupted" in e.lower() for e in report.errors)

    if show_console:
        console.print()
        for r in report.results:
            render_endpoint(console, r, verbose=verbose)
        render_summary(console, report)

    chosen_fmt = (fmt or "").lower() or None
    wrote_file = False
    for dest in out or []:
        dest_fmt = chosen_fmt if chosen_fmt and chosen_fmt != "console" else infer_format(dest, "json")
        if dest_fmt == "console":
            continue
        if dest == "-":
            stdout_data = write_report(report, "-", dest_fmt)
            if isinstance(stdout_data, bytes):
                sys.stdout.buffer.write(stdout_data)
                sys.stdout.buffer.flush()
            elif isinstance(stdout_data, str):
                sys.stdout.write(stdout_data if stdout_data.endswith("\n") else stdout_data + "\n")
                sys.stdout.flush()
            continue
        write_report(report, dest, dest_fmt)
        wrote_file = True
        if not display_off:
            console.print(f"[green]📄 Wrote {dest_fmt.upper()} report →[/green] {dest}")

    if save_baseline:
        write_report(report, save_baseline, "json")
        if not display_off:
            console.print(f"[green]💾 Saved baseline →[/green] {save_baseline}")

    if chosen_fmt and chosen_fmt != "console":
        data = render_report(report, chosen_fmt)
        if isinstance(data, bytes):
            sys.stdout.buffer.write(data)
        elif not wrote_file and not out:
            sys.stdout.write(data if data.endswith("\n") else data + "\n")
    elif not out and display_off:
        # Silent mode without -o still emits JSON to stdout for pipelines (`a2sv -t host -d n | jq`)
        sys.stdout.write(render_report(report, "json") + "\n")  # type: ignore[operator]

    if cfg.evidence_dir:
        if not display_off:
            console.print(f"[green]🗂 Evidence bundle →[/green] {Path(cfg.evidence_dir) / report.scan_id}")

    base_report: ScanReport | None = None
    if baseline:
        base_report = _load_report(baseline)
        d = diff_reports(base_report, report)
        if not display_off:
            render_diff(console, d)

    if interrupted and cfg.fail_on_incomplete:
        raise typer.Exit(3)
    if report.results and all(not r.reachable for r in report.results) and cfg.fail_on_incomplete:
        raise typer.Exit(3)
    if cfg.fail_on:
        if base_report is not None:
            regressions = [x for x in [*d.new_issues, *d.escalated_issues] if Severity(x.severity).rank >= cfg.fail_on.rank]
            if regressions:
                raise typer.Exit(1)
        else:
            if any(f.severity.rank >= cfg.fail_on.rank for r in report.results for f in r.issues):
                raise typer.Exit(1)
    raise typer.Exit(0)


@app.command("diff")
def diff_cmd(
    baseline: Path = typer.Argument(..., help="Baseline A2SV JSON report"),
    current: Path = typer.Argument(..., help="Current A2SV JSON report"),
    out: Optional[Path] = typer.Option(None, "-o", "--out", help="Write diff JSON"),
    fmt: str = typer.Option("console", "--format", help="Output format: console or json"),
    fail_on: Optional[str] = typer.Option(None, "--fail-on", help="Exit 1 on new/escalated findings >= severity"),
) -> None:
    """Compare two A2SV JSON reports (new, escalated, fixed, grade & expiry changes)."""
    if fmt.lower() not in ("console", "json"):
        raise typer.BadParameter("--format must be 'console' or 'json'")
    console = make_console(quiet=fmt.lower() == "json")
    base = _load_report(baseline)
    cur = _load_report(current)
    d = diff_reports(base, cur)
    if fmt.lower() == "json":
        typer.echo(d.model_dump_json(indent=2))
    else:
        render_diff(console, d)
    if out:
        out.write_text(d.model_dump_json(indent=2), encoding="utf-8")
    threshold = _parse_severity(fail_on)
    if threshold and any(Severity(x.severity).rank >= threshold.rank for x in [*d.new_issues, *d.escalated_issues]):
        raise typer.Exit(1)


@app.command("plugins")
def plugins_cmd(
    fmt: str = typer.Option("table", "--format", help="table or json"),
    plugin_dir: Optional[list[str]] = typer.Option(None, "--plugin-dir"),
) -> None:
    """List all built-in and external check plugins."""
    from rich import box
    from rich.table import Table

    reg = all_plugins(plugin_dir)
    metas = [reg[k].metadata() for k in sorted(reg)]
    if fmt == "json":
        typer.echo(json.dumps(metas, indent=2))
        return
    console = make_console()
    t = Table(title=f"🧩 A2SV Plugins ({len(metas)})", box=box.ROUNDED)
    t.add_column("ID", style="bold cyan")
    t.add_column("Category")
    t.add_column("Sev")
    t.add_column("CVEs / Aliases")
    t.add_column("Flags")
    t.add_column("Title")
    for m in metas:
        flags = []
        if m["aggressive"]:
            flags.append("[red]aggressive[/red]")
        if m["passive"]:
            flags.append("[green]passive[/green]")
        if m["requires_http"]:
            flags.append("http")
        extra = list(m["cves"])
        if m["aliases"]:
            extra.append(f"alias:{','.join(m['aliases'])}")
        t.add_row(m["id"], m["category"], m["default_severity"], ", ".join(extra), " ".join(flags), m["title"])
    console.print(t)


@app.command("profiles")
def profiles_cmd() -> None:
    """List built-in scan profiles."""
    console = make_console()
    from rich.table import Table

    t = Table(title="⚙️ A2SV Scan Profiles")
    t.add_column("Profile", style="bold cyan")
    t.add_column("Description")
    t.add_column("Compliance")
    for name, spec in PROFILE_DEFINITIONS.items():
        t.add_row(name, spec["description"], ", ".join(spec.get("compliance", [])) or "—")
    console.print(t)


@app.command("remediate")
def remediate_cmd(
    server: Optional[str] = typer.Option(None, "--server", help="nginx, apache, haproxy, envoy, tomcat, iis, postfix, dovecot, aws_elb, openssl"),
    report_path: Optional[Path] = typer.Option(None, "--report", "-r", help="A2SV JSON report: print prioritized fixes & auto-detect server stack"),
) -> None:
    """Print prioritized remediation steps (from --report) and hardened TLS configuration templates."""
    from collections import Counter

    from a2sv.scoring.grading import match_server_stack, render_remediation

    chosen = server
    if report_path is not None:
        rep = _load_report(report_path)
        banners = [r.http.server for r in rep.results if r.http and r.http.server]
        if not chosen and banners:
            chosen = Counter(banners).most_common(1)[0][0]
        issues = sorted(
            ((r.target.key, f) for r in rep.results for f in r.issues),
            key=lambda pair: (-pair[1].severity.rank, pair[0]),
        )
        if issues:
            typer.echo("# ===== PRIORITIZED ACTION PLAN =====")
            seen: set[tuple[str, str]] = set()
            for tkey, f in issues:
                dedup = (f.plugin_id, f.remediation[0] if f.remediation else f.summary)
                if dedup in seen:
                    continue
                seen.add(dedup)
                cve_s = f" ({', '.join(f.cves)})" if f.cves else ""
                fix = f.remediation[0] if f.remediation else f.summary
                typer.echo(f"# [{f.severity.value.upper()}] {tkey}: {f.title}{cve_s}\n#   -> {fix}")
            typer.echo("")
        else:
            typer.echo("# No actionable findings in report.\n")
    if chosen and not match_server_stack(chosen):
        valid = ", ".join(sorted(render_remediation().keys()))
        typer.echo(f"Unknown server stack/banner '{chosen}'. Supported: {valid}", err=True)
        raise typer.Exit(2)
    snippets = render_remediation(chosen)
    for name, body in snippets.items():
        typer.echo(f"# ===== {name.upper()} =====\n{body}\n")


@app.command("cbom")
def cbom_cmd(
    report_path: Path = typer.Argument(..., help="A2SV JSON report"),
    out: Optional[Path] = typer.Option(None, "-o", "--out", help="Output CycloneDX 1.6 CBOM JSON (default stdout)"),
) -> None:
    """Generate a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) from a scan report."""
    from a2sv.reporters.cbom import to_cbom

    data = to_cbom(_load_report(report_path))
    if out:
        out.write_text(data + "\n", encoding="utf-8")
        typer.echo(f"Wrote CBOM → {out}", err=True)
    else:
        typer.echo(data)


@app.command("history")
def history_cmd(
    db: str = typer.Option(".a2sv/a2sv.db", "--db"),
    limit: int = typer.Option(20, "--limit"),
) -> None:
    """List scans stored in the local SQLite database."""
    store = ScanStore(db)
    try:
        typer.echo(json.dumps(store.list_scans(limit), indent=2))
    finally:
        store.close()


@app.command("inventory")
def inventory_cmd(
    db: str = typer.Option(".a2sv/a2sv.db", "--db"),
    expiring_days: int = typer.Option(30, "--expiring-days"),
) -> None:
    """List discovered certificate inventory from the local database."""
    from datetime import datetime, timezone

    store = ScanStore(db)
    try:
        items = store.inventory()
    finally:
        store.close()
    now = datetime.now(timezone.utc)
    out = []
    for it in items:
        if it.get("not_after"):
            days = (datetime.fromisoformat(it["not_after"]) - now).days
            if days <= expiring_days:
                out.append({**it, "days_to_expiry": days})
    typer.echo(json.dumps(out, indent=2))


@app.command("self-update")
def self_update_cmd(
    apply: bool = typer.Option(False, "--apply", help="Install the SHA-256 verified wheel via pip"),
    sha256: Optional[str] = typer.Option(None, "--sha256", help="Pin expected wheel SHA-256 digest"),
) -> None:
    """Safely check/apply signed releases (replaces destructive `git reset --hard`)."""
    from a2sv.integrations.updater import self_update

    info = asyncio.run(self_update(apply=apply, expected_sha256=sha256))
    typer.echo(json.dumps(info, indent=2))


@app.command("update-db")
def update_db_cmd(
    url: str = typer.Option(..., "--url", help="URL to custom CVE/EPSS/KEV JSON feed"),
    dest: Path = typer.Option(Path(".a2sv/cve_feed.json"), "--out", help="Destination feed path"),
    sha256: Optional[str] = typer.Option(None, "--sha256", help="Pin expected SHA-256 digest"),
) -> None:
    """Update offline CVE/EPSS/KEV enrichment feed with SHA-256 verification."""
    from a2sv.integrations.updater import update_cve_feed

    info = asyncio.run(update_cve_feed(url, dest, sha256))
    typer.echo(json.dumps(info, indent=2))


@app.command("schedule")
def schedule_cmd(
    name: str = typer.Argument(..., help="Schedule name"),
    targets: list[str] = typer.Option(..., "-t", "--target", help="Targets to monitor"),
    every_minutes: int = typer.Option(1440, "--every-minutes", help="Interval in minutes (default 24h)"),
    profile: str = typer.Option("full", "--profile"),
    db: str = typer.Option(".a2sv/a2sv.db", "--db"),
) -> None:
    """Register a recurring continuous-monitoring schedule (executed by `a2sv serve`)."""
    import uuid

    store = ScanStore(db)
    try:
        sid = str(uuid.uuid4())
        store.upsert_schedule(sid, name, targets, {"profile": profile}, every_minutes * 60)
        store.audit("cli", "schedule.create", {"schedule_id": sid, "name": name, "targets": targets})
        typer.echo(f"Created schedule '{name}' ({sid}) every {every_minutes}m for {len(targets)} target(s)")
    finally:
        store.close()


@app.command("serve")
def serve_cmd(
    host: str = typer.Option("0.0.0.0", "--host"),
    port: int = typer.Option(8080, "--port", "-p"),
    db: str = typer.Option(".a2sv/a2sv.db", "--db"),
    encrypt_store: bool = typer.Option(False, "--encrypt-store"),
    reload: bool = typer.Option(False, "--reload"),
) -> None:
    """Start the A2SV REST API, Web Dashboard & continuous-monitoring scheduler."""
    try:
        import uvicorn
    except ImportError:
        typer.echo("Server extras required: pip install 'a2sv[server]'", err=True)
        raise typer.Exit(2) from None
    from a2sv.server.app import create_app

    application = create_app(database=db, encrypt_store=encrypt_store)
    uvicorn.run(application, host=host, port=port, log_level="info", reload=reload)


@app.command("agent")
def agent_cmd(
    server: str = typer.Option(..., "--server", help="Central server URL, e.g. https://a2sv.internal:8080"),
    token: str = typer.Option(..., "--token", help="Agent enrollment/API token"),
    agent_name: Optional[str] = typer.Option(None, "--name"),
    ca_bundle: Optional[str] = typer.Option(None, "--ca-bundle"),
    client_cert: Optional[str] = typer.Option(None, "--client-cert"),
    client_key: Optional[str] = typer.Option(None, "--client-key"),
    once: bool = typer.Option(False, "--once", help="Poll one job then exit (useful for tests/cron)"),
) -> None:
    """Run a distributed internal scan agent (outbound-only mTLS job pull)."""
    from a2sv.server.agent import run_agent

    asyncio.run(run_agent(server, token, agent_name=agent_name, ca_bundle=ca_bundle, client_cert=client_cert, client_key=client_key, once=once))


@app.callback(invoke_without_command=True)
def main_callback(
    ctx: typer.Context,
    version: Optional[bool] = typer.Option(None, "--version", callback=_version_callback, is_eager=True, help="Show version and exit"),
) -> None:
    if ctx.invoked_subcommand is None:
        typer.echo(ctx.get_help())
        raise typer.Exit(0)


def main() -> None:
    """Entry point that transparently forwards legacy v1.x flags to `scan`."""
    args = sys.argv[1:]
    if args and args[0] not in _SUBCOMMANDS and args[0] not in ("--help", "-h", "--version", "--install-completion", "--show-completion"):
        if args[0] == "-v" and len(args) == 1:
            typer.echo(f"A2SV v{__version__}")
            return
        sys.argv = [sys.argv[0], "scan", *args]
    elif not args:
        # Preserve v1.x behavior: print banner + help hint instead of raw traceback.
        sys.argv = [sys.argv[0], "--help"]
    app(prog_name="a2sv")


if __name__ == "__main__":
    main()
