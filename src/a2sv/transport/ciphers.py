from __future__ import annotations

from dataclasses import dataclass

from a2sv.data import load_json


@dataclass(frozen=True)
class CipherSuite:
    code: int
    hex: str
    name: str
    kex: str
    auth: str
    enc: str
    mac: str
    bits: int
    pfs: bool
    aead: bool
    cbc: bool
    export: bool
    null: bool
    anon: bool
    rc4: bool
    block64: bool
    weak_hash: bool
    strength: str
    protocols: tuple[str, ...]

    @property
    def is_scsv(self) -> bool:
        return self.kex == "SCSV"

    @property
    def is_weak(self) -> bool:
        return self.strength in ("weak", "insecure")


_DATA = load_json("ciphers.json")["suites"]
SUITES: dict[int, CipherSuite] = {
    int(k, 16): CipherSuite(
        code=v["code"], hex=v["hex"], name=v["name"], kex=v["kex"], auth=v["auth"],
        enc=v["enc"], mac=v["mac"], bits=v["bits"], pfs=v["pfs"], aead=v["aead"],
        cbc=v["cbc"], export=v["export"], null=v["null"], anon=v["anon"], rc4=v["rc4"],
        block64=v["block64"], weak_hash=v["weak_hash"], strength=v["strength"],
        protocols=tuple(v["protocols"]),
    )
    for k, v in _DATA.items()
}
BY_NAME: dict[str, CipherSuite] = {c.name: c for c in SUITES.values()}

_REG = load_json("tls_registry.json")
GROUPS: dict[int, dict] = {int(k): v for k, v in _REG["groups"].items()}
GROUP_IDS_BY_NAME: dict[str, int] = {v["name"]: k for k, v in GROUPS.items()}
SIGALGS: dict[int, str] = {int(k): v for k, v in _REG["signature_algorithms"].items()}
SIGALG_IDS_BY_NAME: dict[str, int] = {v: k for k, v in SIGALGS.items()}
VERSION_NAMES: dict[int, str] = {int(k, 16): v for k, v in _REG["versions"].items()}
VERSION_IDS: dict[str, int] = {v: k for k, v in VERSION_NAMES.items()}

# Ordered probe lists (exclude signaling SCSV values from real negotiation offers unless requested).
ALL_TLS12_CIPHERS: list[int] = [
    c for c in sorted(SUITES)
    if c not in (0x00FF, 0x5600) and "TLS1.2" in SUITES[c].protocols and not SUITES[c].null and not SUITES[c].anon
]
MODERN_CIPHERS: list[int] = [0xC02B, 0xC02F, 0xCCA9, 0xCCA8, 0xC02C, 0xC030, 0xC027, 0xC023, 0x009E, 0x009F, 0xCCAA]
TLS13_CIPHERS: list[int] = [0x1301, 0x1302, 0x1303, 0x1304, 0x1305]
EXPORT_CIPHERS: list[int] = [c for c in sorted(SUITES) if SUITES[c].export]
ANON_CIPHERS: list[int] = [c for c in sorted(SUITES) if SUITES[c].anon]
NULL_CIPHERS: list[int] = [c for c in sorted(SUITES) if SUITES[c].null]
RC4_CIPHERS: list[int] = [c for c in sorted(SUITES) if SUITES[c].rc4]
DES3_CIPHERS: list[int] = [c for c in sorted(SUITES) if SUITES[c].block64]
DHE_CIPHERS: list[int] = [c for c in sorted(SUITES) if SUITES[c].kex == "DHE" and not SUITES[c].export and not SUITES[c].null]
STATIC_RSA_CIPHERS: list[int] = [c for c in sorted(SUITES) if SUITES[c].kex == "RSA"]
GMTLS_CIPHERS: list[int] = [c for c in sorted(SUITES) if "GMTLS1.1" in SUITES[c].protocols]

# Mozilla HTTP/2 prohibited cipher list (RFC 7540 Section 9.2.2 Appendix A).
H2_PROHIBITED: set[int] = {
    0x0000, 0x0001, 0x0002, 0x0003, 0x0004, 0x0005, 0x0006, 0x0007, 0x0008, 0x0009, 0x000A,
    0x0011, 0x0012, 0x0013, 0x0014, 0x0015, 0x0016, 0x0017, 0x0018, 0x0019, 0x001A, 0x001B,
    0x002F, 0x0030, 0x0031, 0x0032, 0x0033, 0x0034, 0x0035, 0x0036, 0x0037, 0x0038, 0x0039,
    0x003A, 0x003B, 0x003C, 0x003D, 0x003E, 0x003F, 0x0040, 0x0041, 0x0042, 0x0043, 0x0044,
    0x0045, 0x0046, 0x0060, 0x0061, 0x0062, 0x0063, 0x0064, 0x0065, 0x0066, 0x0067, 0x0068,
    0x0069, 0x006A, 0x006B, 0x006C, 0x006D, 0x0084, 0x0087, 0x0088, 0x0089, 0x008A, 0x008B,
    0x008C, 0x008D, 0x0090, 0x0091, 0x0092, 0x0093, 0x0096, 0x0097, 0x0098, 0x0099, 0x009A,
    0x009B, 0x009D, 0xC001, 0xC002, 0xC003, 0xC004, 0xC005, 0xC006, 0xC007, 0xC008, 0xC009,
    0xC00A, 0xC00B, 0xC00C, 0xC00D, 0xC00E, 0xC00F, 0xC010, 0xC011, 0xC012, 0xC013, 0xC014,
    0xC015, 0xC016, 0xC017, 0xC018, 0xC019, 0xC023, 0xC024, 0xC025, 0xC026, 0xC027, 0xC028,
    0xC029, 0xC02A, 0xC02D, 0xC02E, 0xC031, 0xC032, 0xC033, 0xC034, 0xC035, 0xC036, 0xC037,
    0xC038, 0xC039, 0xC03A, 0xC03B, 0xC03C, 0xC03D, 0xC03E, 0xC03F, 0xC040, 0xC041, 0xC042,
    0xC043, 0xC044, 0xC045, 0xC046, 0xC047, 0xC048, 0xC049, 0xC04A, 0xC04B, 0xC04C, 0xC04D,
    0xC04E, 0xC04F, 0xC050, 0xC051, 0xC052, 0xC053, 0xC054, 0xC055, 0xC056, 0xC057, 0xC058,
    0xC059, 0xC05A, 0xC05B, 0xC05C, 0xC05D, 0xC05E, 0xC05F, 0xC060, 0xC061, 0xC062, 0xC063,
    0xC064, 0xC065, 0xC066, 0xC067, 0xC068, 0xC069, 0xC06A, 0xC06B, 0xC06C, 0xC06D, 0xC06E,
    0xC06F, 0xC070, 0xC071, 0xC072, 0xC073, 0xC074, 0xC075, 0xC076, 0xC077, 0xC078, 0xC079,
    0xC07A, 0xC07B, 0xC07C, 0xC07D, 0xC07E, 0xC07F, 0xC080, 0xC081, 0xC082, 0xC083, 0xC084,
    0xC085, 0xC086, 0xC087, 0xC088, 0xC089, 0xC08A, 0xC08B, 0xC08C, 0xC08D, 0xC08E, 0xC08F,
    0xC090, 0xC091, 0xC092, 0xC093, 0xC094, 0xC095, 0xC096, 0xC097, 0xC098, 0xC099, 0xC09A,
    0xC09B, 0xC09C, 0xC09D, 0xC0A0, 0xC0A1, 0xC0A2, 0xC0A3, 0xC0A4, 0xC0A5, 0xC0A6, 0xC0A7,
    0xC0A8, 0xC0A9, 0xC0AA, 0xC0AB, 0xC0AC, 0xC0AD, 0xC0AE, 0xC0AF, 0xCCAB, 0xCCAC, 0xCCAD,
}


def get_cipher(code: int) -> CipherSuite | None:
    return SUITES.get(code)


def cipher_name(code: int) -> str:
    c = SUITES.get(code)
    return c.name if c else f"0x{code:04X}"


def group_name(code: int) -> str:
    g = GROUPS.get(code)
    return g["name"] if g else f"group_0x{code:04x}"


def version_name(code: int) -> str:
    return VERSION_NAMES.get(code, f"0x{code:04x}")


def resolve_cipher_codes(names_or_codes: list[str]) -> list[int]:
    out: list[int] = []
    for item in names_or_codes:
        item = item.strip()
        if item in BY_NAME:
            out.append(BY_NAME[item].code)
        elif item.lower().startswith("0x"):
            out.append(int(item, 16))
        else:
            matches = [c.code for c in SUITES.values() if item.upper() in c.name]
            out.extend(matches)
    return list(dict.fromkeys(out))
