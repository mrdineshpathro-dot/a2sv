from __future__ import annotations

from typing import Any

from a2sv.data import load_json
from a2sv.models import ComplianceResult, ControlResult, EndpointResult, Status
from a2sv.transport.ciphers import SUITES, get_cipher

PROTOCOL_SCORES = {
    "SSLv2": 0, "SSLv3": 20, "TLS1.0": 40, "TLS1.1": 60, "TLS1.2": 90, "TLS1.3": 100,
    "TLSv1": 40, "TLSv1.1": 60, "TLSv1.2": 90, "TLSv1.3": 100,
}


def _norm_proto(p: str) -> str:
    return p.replace("v", "") if p.startswith("TLSv") else p


def compute_grade(result: EndpointResult) -> tuple[str, int]:
    """SSL Labs-inspired A+..F grade from protocol floor/ceiling, key exchange, cipher strength & cert."""
    if not result.reachable:
        return "N/A", 0
    if not result.tls.negotiated_protocol and not result.tls.supported_protocols:
        return "T", 0  # No TLS support

    protos = [_norm_proto(p) for p in (result.tls.supported_protocols or [result.tls.negotiated_protocol or ""])]
    scores = [PROTOCOL_SCORES.get(p, 50) for p in protos if p]
    best_proto = max(scores) if scores else 0
    worst_proto = min(scores) if scores else 0
    proto_score = int(worst_proto * 0.3 + best_proto * 0.7)

    leaf = result.leaf_certificate
    key_score = 50
    if leaf:
        if leaf.key_type == "RSA":
            if leaf.key_size < 2048:
                key_score = 20
            elif leaf.key_size == 2048:
                key_score = 85
            elif leaf.key_size == 3072:
                key_score = 92
            elif leaf.key_size >= 4096:
                key_score = 100
        elif leaf.key_type in ("ECDSA", "Ed25519"):
            key_score = 95 if leaf.key_size >= 256 else 40
        elif leaf.key_type == "DSA":
            key_score = 30
        if leaf.signature_hash in ("MD5", "SHA1"):
            key_score = min(key_score, 20)
    if result.tls.dh_bits:
        if result.tls.dh_bits < 1024:
            key_score = min(key_score, 20)
        elif result.tls.dh_bits < 2048:
            key_score = min(key_score, 70)
        else:
            key_score = max(key_score, 90)

    cipher_scores: list[int] = []
    names = result.tls.supported_ciphers or ([result.tls.cipher_iana] if result.tls.cipher_iana else [])
    for name in names:
        if not name:
            continue
        c = next((s for s in SUITES.values() if s.name == name), None)
        if c:
            cipher_scores.append({"strong": 100, "acceptable": 80, "weak": 40, "insecure": 0, "signaling": 90}.get(c.strength, 50))
        elif "TLS_AES" in name or "CHACHA20" in name:
            cipher_scores.append(100)
    if result.tls.dh_bits and result.tls.dh_bits < 2048:
        cipher_scores.append(40)
    if cipher_scores:
        cipher_score = int(min(cipher_scores) * 0.3 + max(cipher_scores) * 0.7)
    else:
        cipher_score = 60

    score = int(proto_score * 0.30 + key_score * 0.30 + cipher_score * 0.40)

    vuln_ids = {f.plugin_id for f in result.findings if f.status == Status.VULNERABLE}
    cap = 100
    forced: str | None = None
    if leaf and (leaf.is_expired or leaf.is_self_signed):
        forced = "T"
    if "hostname" in vuln_ids:
        forced = "M"  # Certificate name mismatch (SSL Labs convention)
    if {"heartbleed", "ticketbleed", "roca", "robot"} & vuln_ids:
        forced = forced or "F"
        cap = min(cap, 40)
    if "sslv2" in protos or "SSLv2" in result.tls.supported_protocols or "drown" in vuln_ids:
        cap = min(cap, 20)
        forced = forced or "F"
    if "poodle" in vuln_ids or "tls_poodle" in vuln_ids:
        cap = min(cap, 60)
    if {"ccs", "freak", "logjam", "renegotiation"} & vuln_ids:
        cap = min(cap, 65)
    if {"crime", "sweet32", "beast"} & vuln_ids:
        cap = min(cap, 75)
    if "TLS1.0" in protos or "TLS1.1" in protos:
        cap = min(cap, 80)  # Cap at B when deprecated protocols enabled
    score = min(score, cap)

    if forced in ("T", "F", "M"):
        return forced, score
    if score >= 95:
        grade = "A"
    elif score >= 85:
        grade = "A-" if score < 90 else "A"
    elif score >= 80:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 50:
        grade = "D"
    elif score >= 35:
        grade = "E"
    else:
        grade = "F"
    # A+ requires clean scan + HSTS on HTTPS
    if grade in ("A", "A-") and not vuln_ids and score >= 95:
        if result.http and result.http.hsts_max_age and result.http.hsts_max_age >= 15552000:
            return "A+", score
    return grade, score


def evaluate_compliance(result: EndpointResult, frameworks: list[str] | None = None) -> dict[str, ComplianceResult]:
    catalog: dict[str, Any] = load_json("compliance.json")
    selected = frameworks or list(catalog.keys())
    protos = {_norm_proto(p) for p in result.tls.supported_protocols}
    if not protos and result.tls.negotiated_protocol:
        protos = {_norm_proto(result.tls.negotiated_protocol)}
    vuln_ids = {f.plugin_id for f in result.findings if f.status == Status.VULNERABLE}
    names = set(result.tls.supported_ciphers)
    if result.tls.cipher_iana:
        names.add(result.tls.cipher_iana)
    ciphers = [get_cipher(c.code) for c in SUITES.values() if c.name in names and not c.is_scsv]
    leaf = result.leaf_certificate
    http = result.http

    cert_time_ok = bool(leaf and not leaf.is_expired and not leaf.not_yet_valid)
    host_ok = "hostname" not in vuln_ids
    self_signed_ok = bool(leaf and not leaf.is_self_signed) and "chain" not in vuln_ids
    cert_ok = cert_time_ok and host_ok and self_signed_ok

    def strong_key(min_ec: int = 224) -> bool:
        if not leaf:
            return False
        if leaf.signature_hash in ("MD5", "SHA1"):
            return False
        if leaf.key_type == "RSA":
            return leaf.key_size >= 2048
        if leaf.key_type in ("ECDSA", "Ed25519"):
            return leaf.key_size >= min_ec
        return False

    out: dict[str, ComplianceResult] = {}
    for fw in selected:
        spec = catalog.get(fw)
        if not spec:
            continue
        controls: list[ControlResult] = []
        for ctrl in spec["controls"]:
            rule = ctrl["rule"]
            passed = True
            reason = "Compliant"
            if not result.reachable:
                passed, reason = False, "Endpoint unreachable / TLS unavailable"
            elif rule == "min_tls12":
                bad = sorted(protos & {"SSLv2", "SSLv3", "TLS1.0", "TLS1.1"})
                passed = not bad and bool(protos & {"TLS1.2", "TLS1.3"})
                reason = f"Deprecated protocols enabled: {', '.join(bad)}" if bad else ("TLS 1.2+ enabled" if passed else "No TLS 1.2/1.3")
            elif rule == "no_weak_ciphers":
                weak = [c.name for c in ciphers if c and (c.null or c.export or c.anon or c.rc4 or c.block64 or c.bits < 128)]
                passed = not weak
                reason = f"Weak ciphers present: {', '.join(weak[:5])}" if weak else "No weak ciphers"
            elif rule == "valid_cert":
                reasons = []
                if not cert_time_ok:
                    reasons.append("expired or not yet valid")
                if not host_ok:
                    reasons.append("hostname mismatch")
                if not self_signed_ok:
                    reasons.append("untrusted/self-signed or broken chain")
                passed = not reasons
                reason = "; ".join(reasons) if reasons else "Certificate valid and hostname matches"
            elif rule in ("strong_cert_key", "strong_cert_key_256"):
                min_ec = 256 if rule.endswith("256") else 224
                passed = strong_key(min_ec)
                reason = "Strong key & signature" if passed else f"Weak key/signature ({leaf.key_type if leaf else '?'} {leaf.key_size if leaf else 0}, {leaf.signature_hash if leaf else '?'})"
            elif rule == "no_known_tls_cves":
                known = sorted(vuln_ids & {"heartbleed", "ccs", "poodle", "freak", "logjam", "drown", "crime", "robot", "ticketbleed"})
                passed = not known
                reason = f"Vulnerable checks: {', '.join(known)}" if known else "No known critical TLS CVEs"
            elif rule == "nist_protocols":
                passed = "TLS1.2" in protos and "TLS1.3" in protos and not (protos & {"SSLv2", "SSLv3", "TLS1.0", "TLS1.1"})
                reason = f"Supported protocols: {', '.join(sorted(protos)) or 'none'}"
            elif rule in ("nist_ciphers", "moz_intermediate_ciphers"):
                bad = [c.name for c in ciphers if c and (not c.aead or not c.pfs or c.cbc or c.kex == "RSA")]
                passed = not bad and bool(ciphers or result.tls.negotiated_protocol)
                reason = f"Non-AEAD/non-PFS/CBC suites present ({len(bad)}): {', '.join(bad[:4])}" if bad else "AEAD + PFS suites only"
            elif rule == "secure_reneg":
                passed = bool(result.tls.secure_renegotiation) and result.tls.client_renegotiation_allowed is not True
                reason = "Secure renegotiation enforced, client renegotiation disabled" if passed else "Missing secure renegotiation or client renegotiation allowed"
            elif rule == "no_compression":
                passed = "crime" not in vuln_ids and not [m for m in result.tls.compression_methods if m not in ("null", "0")]
                reason = "TLS compression disabled" if passed else "TLS/SPDY compression enabled"
            elif rule in ("hipaa_baseline", "soc2_baseline"):
                crit_high = [f.plugin_id for f in result.findings if f.status == Status.VULNERABLE and f.severity.rank >= 4]
                bad_proto = bool(protos & {"SSLv2", "SSLv3", "TLS1.0", "TLS1.1"})
                passed = cert_ok and not bad_proto and not crit_high
                reason = "Baseline encryption controls satisfied" if passed else "Certificate, protocol floor, or critical/high findings require remediation"
            elif rule == "moz_modern_proto":
                passed = protos == {"TLS1.3"} or (result.tls.negotiated_protocol in ("TLSv1.3", "TLS1.3") and not protos)
                reason = f"Protocols: {', '.join(sorted(protos)) or result.tls.negotiated_protocol}"
            elif rule == "moz_modern_cipher":
                bad = [c.name for c in ciphers if c and not (0x1301 <= c.code <= 0x1305)]
                passed = not bad
                reason = "TLS 1.3 AEAD suites only" if passed else f"Non-TLS1.3 suites present ({len(bad)})"
            elif rule == "hsts_modern":
                age = http.hsts_max_age if http else None
                passed = bool(age and age >= 63072000 and http and http.hsts_include_subdomains)
                reason = f"HSTS max-age={age}" if age else "HSTS missing or below 2 years / missing includeSubDomains"
            elif rule == "hsts_intermediate":
                age = http.hsts_max_age if http else None
                passed = bool(age and age >= 15552000)
                reason = f"HSTS max-age={age}" if age else "HSTS missing or below 6 months (HTTPS only)"
            controls.append(ControlResult(control=ctrl["id"], title=ctrl["title"], passed=passed, reason=reason))
        out[fw] = ComplianceResult(framework=fw, passed=all(c.passed for c in controls), controls=controls)
    return out


_SERVER_PRODUCT_MAP: tuple[tuple[str, str], ...] = (
    ("openresty", "nginx"),
    ("nginx", "nginx"),
    ("apache-coyote", "tomcat"),
    ("tomcat", "tomcat"),
    ("jetty", "tomcat"),
    ("apache", "apache"),
    ("httpd", "apache"),
    ("haproxy", "haproxy"),
    ("envoy", "envoy"),
    ("microsoft-iis", "iis"),
    ("iis", "iis"),
    ("postfix", "postfix"),
    ("dovecot", "dovecot"),
    ("awselb", "aws_elb"),
    ("elb", "aws_elb"),
    ("aws", "aws_elb"),
    ("cloudfront", "aws_elb"),
    ("openssl", "openssl"),
)


def match_server_stack(server_type: str | None) -> str | None:
    """Normalize a CLI stack name or HTTP `Server` banner (e.g. 'Microsoft-IIS/10.0') to a template key."""
    if not server_type:
        return None
    key = server_type.strip().lower()
    if not key:
        return None
    templates: dict[str, str] = load_json("remediation.json")
    if key in templates:
        return key
    for token, stack in _SERVER_PRODUCT_MAP:
        if token in key:
            return stack if stack in templates else None
    return None


def render_remediation(server_type: str | None = None) -> dict[str, str]:
    """Return hardened config template(s). None -> all stacks; unknown explicit stack -> {} (never dump all)."""
    templates: dict[str, str] = load_json("remediation.json")
    if server_type is None:
        return templates
    matched = match_server_stack(server_type)
    return {matched: templates[matched]} if matched else {}
