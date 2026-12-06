from __future__ import annotations

from pathlib import Path

from a2sv.config import ScanConfig
from a2sv.engine.resolver import expand_inputs, import_nmap_xml, parse_port_spec, parse_target_string
from a2sv.engine.scope import ScopeGuard
from a2sv.integrations.cloud import import_kubernetes_yaml
from a2sv.models import Target, Transport


def test_parse_urls_ipv6_and_ports():
    t = parse_target_string("https://example.com:8443/path?q=1")[0]
    assert (t.host, t.port, t.starttls) == ("example.com", 8443, None)
    t6 = parse_target_string("[2001:db8::1]:9443")[0]
    assert (t6.host, t6.port) == ("2001:db8::1", 9443)
    t6b = parse_target_string("2001:db8::1", default_port=443)[0]
    assert t6b.host == "2001:db8::1"
    assert parse_port_spec("443,8443,9000-9002") == [443, 8443, 9000, 9001, 9002]


def test_scheme_starttls_and_implicit_tls():
    smtp = parse_target_string("smtp://mail.example.test")[0]
    assert (smtp.port, smtp.starttls) == (25, "smtp")
    imaps = parse_target_string("imaps://mail.example.test")[0]
    assert (imaps.port, imaps.starttls, imaps.tags.get("service")) == (993, None, "imap")
    dtls = parse_target_string("dtls://vpn.example.test:4443")[0]
    assert dtls.transport == Transport.UDP
    auto = parse_target_string("mail.example.test:587")[0]
    assert auto.starttls == "smtp"


def test_sni_override_syntax():
    t = parse_target_string("internal.example.test@10.0.0.5:443")[0]
    assert (t.host, t.sni, t.server_name) == ("10.0.0.5", "internal.example.test", "internal.example.test")
    t2 = parse_target_string("10.0.0.6:8443#vhost.example.test")[0]
    assert (t2.host, t2.port, t2.sni) == ("10.0.0.6", 8443, "vhost.example.test")
    t3 = parse_target_string("https://vhost.example.test@10.0.0.7:443/")[0]
    assert (t3.host, t3.sni) == ("10.0.0.7", "vhost.example.test")


def test_cidr_expansion_and_scope_ack():
    cfg = ScanConfig()
    guard = ScopeGuard(cfg)
    targets, errs = expand_inputs(["10.0.0.0/29"], guard=guard)
    assert targets == []
    assert any("explicit authorization" in e for e in errs)
    cfg_ok = ScanConfig(acknowledge_scope=True)
    targets, errs = expand_inputs(["10.0.0.0/30"], guard=ScopeGuard(cfg_ok))
    assert errs == []
    assert [t.host for t in targets] == ["10.0.0.1", "10.0.0.2"]


def test_metadata_and_multicast_blocked():
    cfg = ScanConfig()
    guard = ScopeGuard(cfg)
    targets, errs = expand_inputs(["169.254.169.254", "224.0.0.1", "127.0.0.1"], guard=guard)
    assert [t.host for t in targets] == ["127.0.0.1"]
    assert len(errs) == 2


def test_circuit_breaker_and_ignore_file(tmp_path: Path, monkeypatch):
    (tmp_path / ".a2sv-ignore").write_text("blocked.example.test\n*.skip.test\n")
    monkeypatch.chdir(tmp_path)
    cfg = ScanConfig(max_targets=2)
    guard = ScopeGuard(cfg)
    targets, errs = expand_inputs(
        ["blocked.example.test", "a.skip.test", "one.test", "two.test", "three.test"], guard=guard
    )
    assert [t.host for t in targets] == ["one.test", "two.test"]
    assert any("max_targets" in e for e in errs)
    assert any(".a2sv-ignore" in e for e in errs)


def test_nmap_xml_import():
    xml = """<?xml version="1.0"?>
    <nmaprun>
      <host><status state="up"/><address addr="10.1.1.5" addrtype="ipv4"/>
        <hostnames><hostname name="web.example.test" type="PTR"/></hostnames>
        <ports>
          <port protocol="tcp" portid="443"><state state="open"/><service name="https" tunnel="ssl"/></port>
          <port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
          <port protocol="tcp" portid="587"><state state="open"/><service name="submission"/></port>
        </ports>
      </host>
    </nmaprun>"""
    targets = import_nmap_xml(xml)
    assert len(targets) == 2
    https = next(t for t in targets if t.port == 443)
    assert (https.host, https.ip, https.starttls) == ("web.example.test", "10.1.1.5", None)
    sub = next(t for t in targets if t.port == 587)
    assert sub.starttls == "smtp"


def test_kubernetes_manifest_import(tmp_path: Path):
    manifest = tmp_path / "ingress.yaml"
    manifest.write_text(
        """
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: app
spec:
  tls:
    - hosts: [app.example.test, "*.wild.example.test"]
  rules:
    - host: app.example.test
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: gw
spec:
  listeners:
    - hostname: api.example.test
      port: 8443
"""
    )
    targets = import_kubernetes_yaml(manifest)
    hosts = sorted((t.host, t.port) for t in targets)
    assert hosts == [("api.example.test", 8443), ("app.example.test", 443)]


def test_target_key_formatting():
    t = Target(host="2001:db8::5", port=443)
    assert t.key == "[2001:db8::5]:443"
