from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import yaml

from a2sv.models import Target


def import_kubernetes_yaml(path: str | Path) -> list[Target]:
    """Zero-dependency discovery of TLS hosts from Ingress / Gateway / Route YAML manifests."""
    docs = list(yaml.safe_load_all(Path(path).read_text(encoding="utf-8")))
    targets: list[Target] = []
    for doc in docs:
        if not isinstance(doc, dict):
            continue
        kind = doc.get("kind", "")
        spec = doc.get("spec", {}) or {}
        if kind == "Ingress":
            tls_hosts: set[str] = set()
            for tls in spec.get("tls", []) or []:
                for h in tls.get("hosts", []) or []:
                    tls_hosts.add(h)
            for rule in spec.get("rules", []) or []:
                h = rule.get("host")
                if h:
                    tls_hosts.add(h)
            for h in sorted(tls_hosts):
                if not h.startswith("*"):
                    targets.append(Target(host=h, port=443, sni=h, source="k8s-ingress", tags={"kind": "Ingress"}))
        elif kind in ("Gateway", "HTTPRoute"):
            for listener in spec.get("listeners", []) or []:
                h = listener.get("hostname")
                port = int(listener.get("port", 443))
                if h and not h.startswith("*"):
                    targets.append(Target(host=h, port=port, sni=h, source="k8s-gateway", tags={"kind": kind}))
            for h in spec.get("hostnames", []) or []:
                if not h.startswith("*"):
                    targets.append(Target(host=h, port=443, sni=h, source="k8s-route", tags={"kind": kind}))
        elif kind == "Route":  # OpenShift
            h = spec.get("host")
            if h and spec.get("tls"):
                targets.append(Target(host=h, port=443, sni=h, source="openshift-route", tags={"kind": "Route"}))
    seen: set[str] = set()
    out: list[Target] = []
    for t in targets:
        if t.key not in seen:
            seen.add(t.key)
            out.append(t)
    return out


def import_aws_listeners(region: str | None = None, profile: str | None = None) -> tuple[list[Target], list[dict[str, Any]]]:
    """Enumerate AWS ELBv2 HTTPS/TLS listeners & CloudFront distributions (requires `a2sv[cloud]` / boto3)."""
    try:
        import boto3  # type: ignore
    except ImportError as exc:
        raise RuntimeError("AWS discovery requires boto3: pip install 'a2sv[cloud]'") from exc
    session = boto3.Session(region_name=region, profile_name=profile)
    elb = session.client("elbv2")
    targets: list[Target] = []
    policies: list[dict[str, Any]] = []
    lbs = elb.describe_load_balancers().get("LoadBalancers", [])
    lb_names = {lb["LoadBalancerArn"]: lb.get("DNSName", "") for lb in lbs}
    for arn, dns in lb_names.items():
        listeners = elb.describe_listeners(LoadBalancerArn=arn).get("Listeners", [])
        for ls in listeners:
            if ls.get("Protocol") not in ("HTTPS", "TLS"):
                continue
            port = int(ls.get("Port", 443))
            policy = ls.get("SslPolicy", "")
            policies.append({"arn": ls.get("ListenerArn"), "dns": dns, "port": port, "ssl_policy": policy})
            if dns:
                targets.append(Target(host=dns, port=port, sni=dns, source="aws-elb", tags={"ssl_policy": policy}))
    try:
        cf = session.client("cloudfront")
        items = cf.list_distributions().get("DistributionList", {}).get("Items", [])
        for dist in items:
            domain = dist.get("DomainName")
            min_tls = (dist.get("ViewerCertificate") or {}).get("MinimumProtocolVersion", "")
            aliases = (dist.get("Aliases") or {}).get("Items", [])
            if min_tls:
                policies.append({"cloudfront": dist.get("Id"), "minimum_protocol_version": min_tls})
            for h in [domain, *aliases]:
                if h:
                    targets.append(Target(host=h, port=443, sni=h, source="aws-cloudfront", tags={"min_tls": min_tls}))
    except Exception:
        pass
    return targets, policies


async def discover_crtsh(domain: str, timeout: float = 10.0, limit: int = 200) -> list[Target]:
    clean = domain.lstrip("*.").strip(".")
    url = f"https://crt.sh/?q=%25.{clean}&output=json"
    async with httpx.AsyncClient(timeout=timeout) as client:
        resp = await client.get(url)
        resp.raise_for_status()
        names: set[str] = set()
        for row in resp.json():
            for n in str(row.get("name_value", "")).splitlines():
                n = n.strip().lower()
                if n and "*" not in n and n.endswith(clean):
                    names.add(n)
    return [Target(host=h, port=443, sni=h, source="crt.sh") for h in sorted(names)[:limit]]


async def discover_shodan(query: str, api_key: str, timeout: float = 15.0, limit: int = 200) -> list[Target]:
    async with httpx.AsyncClient(timeout=timeout) as client:
        resp = await client.get(
            "https://api.shodan.io/shodan/host/search",
            params={"key": api_key, "query": f"ssl {query}" if "ssl" not in query else query},
        )
        resp.raise_for_status()
        targets: list[Target] = []
        for m in resp.json().get("matches", [])[:limit]:
            ip = m.get("ip_str")
            port = int(m.get("port", 443))
            hostnames = m.get("hostnames") or []
            sni = (m.get("ssl") or {}).get("cert", {})
            cn = None
            if isinstance(sni, dict):
                subj = sni.get("subject") or {}
                cn = subj.get("CN")
            host = hostnames[0] if hostnames else (cn if cn and "*" not in cn else ip)
            if host:
                targets.append(Target(host=host, ip=ip if host != ip else None, port=port, sni=host if host != ip else None, source="shodan"))
        return targets


async def discover_censys(query: str, api_id: str, api_secret: str, timeout: float = 15.0, limit: int = 200) -> list[Target]:
    async with httpx.AsyncClient(timeout=timeout, auth=(api_id, api_secret)) as client:
        resp = await client.post(
            "https://search.censys.io/api/v2/hosts/search",
            json={"q": query, "per_page": min(limit, 100)},
        )
        resp.raise_for_status()
        targets: list[Target] = []
        for hit in resp.json().get("result", {}).get("hits", []):
            ip = hit.get("ip")
            for svc in hit.get("services", []):
                if svc.get("service_name") in ("HTTPS", "IMAPS", "POP3S", "SMTPS", "LDAPS") or "tls" in svc:
                    port = int(svc.get("port", 443))
                    if ip:
                        targets.append(Target(host=ip, port=port, source="censys"))
        return targets[:limit]
