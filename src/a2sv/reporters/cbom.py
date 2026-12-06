from __future__ import annotations

import json
import uuid
from typing import Any

from a2sv.models import ScanReport
from a2sv.transport.ciphers import SUITES


def to_cbom(report: ScanReport) -> str:
    """CycloneDX 1.6 Cryptographic Bill of Materials (CBOM)."""
    components: list[dict[str, Any]] = []
    dependencies: list[dict[str, Any]] = []
    seen_keys: set[str] = set()

    for r in report.results:
        host_ref = f"endpoint:{r.target.key}"
        related: list[str] = []
        for cert in r.certificates:
            ref = f"cert:{cert.sha256_fingerprint[:24]}"
            algo = f"{cert.key_type}-{cert.key_size}" if cert.key_size else cert.key_type
            asset: dict[str, Any] = {
                "type": "cryptographic-asset",
                "bom-ref": ref,
                "name": cert.common_name or cert.subject or cert.sha256_fingerprint[:16],
                "cryptoProperties": {
                    "assetType": "certificate",
                    "certificateProperties": {
                        "subjectName": cert.subject,
                        "issuerName": cert.issuer,
                        "notValidBefore": cert.not_before.isoformat() if cert.not_before else None,
                        "notValidAfter": cert.not_after.isoformat() if cert.not_after else None,
                        "signatureAlgorithmRef": f"alg:sig:{cert.signature_hash or 'unknown'}",
                        "subjectPublicKeyRef": f"alg:key:{algo.lower()}",
                        "certificateFormat": "X.509",
                        "certificateExtension": "pem",
                    },
                    "x509Fingerprints": {
                        "sha256": cert.sha256_fingerprint,
                        "sha1": cert.sha1_fingerprint,
                    },
                },
                "properties": [
                    {"name": "a2sv:spki_sha256", "value": cert.spki_sha256},
                    {"name": "a2sv:is_self_signed", "value": str(cert.is_self_signed).lower()},
                ],
            }
            if ref not in seen_keys:
                seen_keys.add(ref)
                components.append(asset)
                components.append(
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": f"alg:key:{algo.lower()}:{cert.spki_sha256[:16]}",
                        "name": algo,
                        "cryptoProperties": {
                            "assetType": "related-crypto-material",
                            "relatedCryptoMaterialProperties": {
                                "type": "public-key" if cert.key_type != "UNKNOWN" else "key",
                                "algorithmRef": f"oid:{algo}",
                                "size": cert.key_size or None,
                                "curve": cert.curve,
                                "state": "active",
                            },
                        },
                    }
                )
            related.append(ref)

        names = r.tls.supported_ciphers or ([r.tls.cipher_iana] if r.tls.cipher_iana else [])
        for name in names:
            if not name:
                continue
            cs = next((s for s in SUITES.values() if s.name == name), None)
            ref = f"cipher:{name.lower()}"
            if ref not in seen_keys:
                seen_keys.add(ref)
                components.append(
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": ref,
                        "name": name,
                        "cryptoProperties": {
                            "assetType": "algorithm",
                            "algorithmProperties": {
                                "primitive": "aead" if (cs and cs.aead) else ("block" if cs else "unknown"),
                                "parameterSetIdentifier": str(cs.bits) if cs else None,
                                "executionEnvironment": "software-plain-ram",
                                "implementationPlatform": "unknown",
                                "cryptoFunctions": ["encrypt", "decrypt", "keygen"] if cs and cs.kex != "ANY" else ["encrypt", "decrypt"],
                                "classicalSecurityLevel": cs.bits if cs else None,
                            },
                        },
                        "properties": [
                            {"name": "a2sv:strength", "value": cs.strength if cs else "unknown"},
                            {"name": "a2sv:pfs", "value": str(bool(cs and cs.pfs)).lower()},
                        ],
                    }
                )
            related.append(ref)

        for proto in r.tls.supported_protocols:
            ref = f"protocol:{proto.lower()}"
            if ref not in seen_keys:
                seen_keys.add(ref)
                components.append(
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": ref,
                        "name": proto,
                        "cryptoProperties": {
                            "assetType": "protocol",
                            "protocolProperties": {"type": "tls", "version": proto.replace("TLS", "").replace("SSL", "")},
                        },
                    }
                )
            related.append(ref)
        dependencies.append({"ref": host_ref, "dependsOn": list(dict.fromkeys(related))})

    cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": (report.finished_at or report.started_at).isoformat(),
            "tools": [{"vendor": "A2SV", "name": "a2sv", "version": report.tool_version}],
            "properties": [
                {"name": "a2sv:scan_id", "value": report.scan_id},
                {"name": "a2sv:profile", "value": report.profile},
            ],
        },
        "components": [
            {
                "type": "application",
                "bom-ref": f"endpoint:{r.target.key}",
                "name": r.target.host,
                "description": f"TLS endpoint {r.target.key} (grade {r.grade})",
                "properties": [
                    {"name": "a2sv:port", "value": str(r.target.port)},
                    {"name": "a2sv:grade", "value": r.grade},
                    {"name": "a2sv:pqc_ready", "value": str(not any(f.plugin_id == "pqc" and f.status.value == "vulnerable" for f in r.findings)).lower()},
                ],
            }
            for r in report.results
        ]
        + components,
        "dependencies": dependencies,
    }
    return json.dumps(cbom, indent=2)
