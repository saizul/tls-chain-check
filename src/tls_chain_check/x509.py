"""A small DER reader: just enough X.509 (RFC 5280) to describe a certificate chain. It verifies no signatures."""

from __future__ import annotations

import hashlib
import ipaddress
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone

OIDS = {
    "2.5.4.3": "CN",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
}
SAN, BASIC, AIA = "2.5.29.17", "2.5.29.19", "1.3.6.1.5.5.7.1.1"
CA_ISSUERS = "1.3.6.1.5.5.7.48.2"


class DerError(ValueError):
    """The bytes are not the DER structure we expected."""


@dataclass
class Cert:
    subject: str
    issuer: str
    subject_raw: bytes
    issuer_raw: bytes
    not_before: datetime
    not_after: datetime
    serial: str
    dns_names: list[str] = field(default_factory=list)
    ip_names: list[str] = field(default_factory=list)
    is_ca: bool = False
    ca_issuers: list[str] = field(default_factory=list)
    sha256: str = ""

    @property
    def self_issued(self) -> bool:
        return self.subject_raw == self.issuer_raw


def read(data: bytes, pos: int) -> tuple[int, bytes, int]:
    """Read one TLV. Returns (tag, value, position after it)."""
    try:
        tag, size = data[pos], data[pos + 1]
        pos += 2
        if size & 0x80:
            n = size & 0x7F
            if not 1 <= n <= 4 or pos + n > len(data):
                raise DerError("bad length")
            size = int.from_bytes(data[pos : pos + n], "big")
            pos += n
    except IndexError as exc:
        raise DerError("truncated") from exc
    if pos + size > len(data):
        raise DerError("truncated value")
    return tag, data[pos : pos + size], pos + size


def items(data: bytes) -> Iterator[tuple[int, bytes]]:
    pos = 0
    while pos < len(data):
        tag, value, pos = read(data, pos)
        yield tag, value


def oid(raw: bytes) -> str:
    if not raw:
        raise DerError("empty OID")
    first = min(raw[0] // 40, 2)
    parts, n = [first, raw[0] - 40 * first], 0
    for b in raw[1:]:
        n = n << 7 | b & 0x7F
        if not b & 0x80:
            parts.append(n)
            n = 0
    return ".".join(map(str, parts))


def text(tag: int, raw: bytes) -> str:
    codec = {0x1E: "utf-16-be", 0x14: "latin-1"}.get(tag, "utf-8")
    return "".join(c if c.isprintable() else "?" for c in raw.decode(codec, "replace"))


def name(raw: bytes) -> str:
    out = []
    for _, rdn in items(raw):
        for _, pair in items(rdn):
            (_, key), (tag, value) = list(items(pair))[:2]
            label = OIDS.get(oid(key))
            if label:
                out.append(f"{label}={text(tag, value)}")
    return ", ".join(out) or "(empty name)"


def when(tag: int, raw: bytes) -> datetime:
    s = raw.decode("ascii", "replace")
    try:
        if tag == 0x17:  # UTCTime: two-digit year, 50 to 99 mean 19xx
            s = ("19" if int(s[:2]) >= 50 else "20") + s
        return datetime.strptime(s, "%Y%m%d%H%M%SZ").replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise DerError(f"bad time {s!r}") from exc


def _extension(cert: Cert, key: str, value: bytes) -> None:
    if key == SAN:
        for tag, v in items(read(value, 0)[1]):
            if tag == 0x82:
                cert.dns_names.append(text(tag, v))
            elif tag == 0x87 and len(v) in (4, 16):
                cert.ip_names.append(str(ipaddress.ip_address(v)))
    elif key == BASIC:
        cert.is_ca = any(tag == 0x01 and v != b"\0" for tag, v in items(read(value, 0)[1]))
    elif key == AIA:
        for _, access in items(read(value, 0)[1]):
            (_, method), (tag, location) = list(items(access))[:2]
            if oid(method) == CA_ISSUERS and tag == 0x86:
                cert.ca_issuers.append(text(tag, location))


def parse(der: bytes) -> Cert:
    try:
        tbs = list(items(read(read(der, 0)[1], 0)[1]))
        if tbs[0][0] == 0xA0:  # explicit version
            tbs = tbs[1:]
        serial, _, issuer, validity, subject = (v for _, v in tbs[:5])
        begin, end = list(items(validity))[:2]
        cert = Cert(
            subject=name(subject),
            issuer=name(issuer),
            subject_raw=subject,
            issuer_raw=issuer,
            not_before=when(*begin),
            not_after=when(*end),
            serial=serial.hex(),
            sha256=hashlib.sha256(der).hexdigest(),
        )
        for tag, value in tbs[6:]:
            if tag == 0xA3:
                for _, ext in items(read(value, 0)[1]):
                    parts = list(items(ext))
                    _extension(cert, oid(parts[0][1]), parts[-1][1])
        return cert
    except (IndexError, ValueError) as exc:
        raise DerError(f"cannot parse certificate: {exc}") from exc


def matches(cert: Cert, host: str) -> bool:
    """RFC 9525 style match: exact, or one wildcard as the whole left-most label."""
    try:
        return str(ipaddress.ip_address(host)) in cert.ip_names
    except ValueError:
        pass
    host = host.lower().rstrip(".")
    for pattern in (n.lower().rstrip(".") for n in cert.dns_names):
        if pattern == host:
            return True
        if pattern.startswith("*.") and "." in host and host.split(".", 1)[1] == pattern[2:]:
            return True
    return False
