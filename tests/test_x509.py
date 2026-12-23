from __future__ import annotations

import ssl
from pathlib import Path

import pytest

from tls_chain_check.x509 import DerError, matches, oid, parse, read


def load(pki: Path, name: str) -> bytes:
    return ssl.PEM_cert_to_DER_cert((pki / f"{name}.crt").read_text())


def test_parse_site(pki: Path) -> None:
    c = parse(load(pki, "site"))
    assert c.issuer == "O=Test Org, CN=Test Intermediate"
    assert c.ip_names == ["127.0.0.9"]
    assert c.ca_issuers == ["http://ca.example.test/inter.der"]
    assert not c.is_ca
    assert not c.self_issued
    assert (c.not_after - c.not_before).days == 90


def test_parse_root(pki: Path) -> None:
    c = parse(load(pki, "root"))
    assert c.is_ca
    assert c.self_issued


@pytest.mark.parametrize(
    ("host", "want"),
    [
        ("shop.example.test", True),
        ("SHOP.example.test.", True),
        ("a.wild.test", True),
        ("wild.test", False),
        ("a.b.wild.test", False),
        ("127.0.0.9", True),
        ("127.0.0.1", False),
    ],
)
def test_matches(pki: Path, host: str, want: bool) -> None:
    assert matches(parse(load(pki, "site")), host) is want


def test_oid() -> None:
    assert oid(bytes.fromhex("2b06010505073002")) == "1.3.6.1.5.5.7.48.2"
    assert oid(bytes.fromhex("551d11")) == "2.5.29.17"


@pytest.mark.parametrize("raw", [b"", b"\x30", b"\x30\x05ab", b"\x30\x85aaaaa", b"\x30\x00", b"hello world"])
def test_garbage(raw: bytes) -> None:
    with pytest.raises(DerError):
        parse(raw)


def test_every_truncation_is_a_clean_error(pki: Path) -> None:
    der = load(pki, "site")
    for n in range(0, len(der) - 1, 7):
        with pytest.raises(DerError):
            parse(der[:n])


def test_read_long_length() -> None:
    assert read(b"\x04\x81\x80" + b"x" * 128, 0) == (4, b"x" * 128, 131)
