from __future__ import annotations

import json
import socket
import ssl
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from conftest import HOST
from tls_chain_check import check, cli
from tls_chain_check.check import Report, run

Serve = Callable[..., int]


def go(port: int, pki: Path | None = None, host: str = HOST, **kw: datetime) -> Report:
    return run(host, port, "127.0.0.1", str(pki / "root.crt") if pki else None, 3.0, kw.get("now"))


def test_full_chain_is_ok(serve: Serve, pki: Path) -> None:
    r = go(serve("site", "site", "inter"), pki)
    assert (r.ok, r.kind, r.notes) == (True, "ok", [])
    assert [c.subject for c in r.chain] == [f"CN={HOST}", "O=Test Org, CN=Test Intermediate"]


def test_missing_intermediate(serve: Serve, pki: Path) -> None:
    r = go(serve("site", "site"), pki)
    assert r.kind == "missing-intermediate"
    assert "code 20" in r.openssl or "code 21" in r.openssl
    assert any("http://ca.example.test/inter.der" in line for line in r.fixes[0].check)


def test_unknown_root(serve: Serve) -> None:
    r = go(serve("site", "site", "inter"))
    assert r.kind == "unknown-root"
    assert "Test Root" in r.verdict


def test_unknown_root_sent_by_server(serve: Serve) -> None:
    assert go(serve("site", "site", "inter", "root")).kind == "unknown-root"


def test_useless_root_is_a_note(serve: Serve, pki: Path) -> None:
    r = go(serve("site", "site", "inter", "root"), pki)
    assert r.ok
    assert "also sends the root" in r.notes[0]


def test_wrong_intermediate(serve: Serve, pki: Path) -> None:
    assert go(serve("site", "site", "other"), pki).kind == "broken-chain"


def test_wrong_order_still_works_but_warns(serve: Serve, pki: Path) -> None:
    r = go(serve("site", "site", "other", "inter"), pki)
    assert r.ok
    assert "out of order" in r.notes[0]


def test_self_signed(serve: Serve, pki: Path) -> None:
    assert go(serve("selfsigned", "selfsigned"), pki).kind == "self-signed"


def test_hostname_mismatch(serve: Serve, pki: Path) -> None:
    r = go(serve("site", "site", "inter"), pki, host="www.example.test")
    assert r.kind == "hostname-mismatch"
    assert HOST in r.verdict


@pytest.mark.parametrize(("days", "kind"), [(200, "expired"), (-30, "not-yet-valid")])
def test_dates(serve: Serve, pki: Path, days: int, kind: str) -> None:
    now = datetime.now(timezone.utc) + timedelta(days=days)
    assert go(serve("site", "site", "inter"), pki, now=now).kind == kind


def test_expiry_warning(serve: Serve, pki: Path) -> None:
    r = go(serve("site", "site", "inter"), pki, now=datetime.now(timezone.utc) + timedelta(days=80))
    assert r.ok
    assert "expires in 9 days" in r.notes[0]


def test_other_certificate_without_sni(serve: Serve, pki: Path) -> None:
    r = go(serve("site", "site", "inter", no_sni="default"), pki)
    assert r.ok
    assert "CN=default.test" in r.notes[0]


def test_server_refuses_name(serve: Serve, pki: Path) -> None:
    r = go(serve("site", "site", "inter", refuse=True), pki)
    assert r.kind == "handshake"
    assert "refused the handshake" in r.verdict


def test_plain_http_port() -> None:
    import threading

    srv = socket.create_server(("127.0.0.1", 0))

    def answer() -> None:
        conn, _ = srv.accept()
        conn.recv(100)
        conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        conn.close()

    threading.Thread(target=answer, daemon=True).start()
    r = go(srv.getsockname()[1])
    srv.close()
    assert "does not speak TLS" in r.verdict


def test_nothing_listens() -> None:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        r = go(s.getsockname()[1])
    assert (r.ok, r.kind) == (False, "connect")


def test_cli(serve: Serve, pki: Path, capsys: pytest.CaptureFixture[str]) -> None:
    port = serve("site", "site")
    args = [f"{HOST}:{port}", "--connect", "127.0.0.1", "--cafile", str(pki / "root.crt")]
    assert cli.main(args) == 1
    out = capsys.readouterr().out
    assert "Sent by the server: 1 certificate\n" in out
    assert "FAIL The server sends only its own certificate" in out
    assert cli.main([*args, "--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["kind"] == "missing-intermediate"
    assert data["chain"][0]["dns_names"] == [HOST, "*.wild.test"]


def test_complete(serve: Serve, pki: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pem = (pki / "inter.crt").read_text()
    monkeypatch.setattr(check, "download", lambda url, timeout: ssl.PEM_cert_to_DER_cert(pem))
    out = tmp_path / "chain.pem"
    args = [f"{HOST}:{serve('site', 'site')}", "--connect", "127.0.0.1", "--cafile", str(pki / "root.crt")]
    assert cli.main([*args, "--complete", str(out)]) == 1
    assert out.read_text() == (pki / "site.crt").read_text() + pem
    assert cli.main([*args, "--complete", str(out)]) == 2  # never overwrites a file


def test_complete_rejects_the_wrong_download(serve: Serve, pki: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        check, "download", lambda url, timeout: ssl.PEM_cert_to_DER_cert((pki / "other.crt").read_text())
    )
    r = run(HOST, serve("site", "site"), "127.0.0.1", str(pki / "root.crt"), 3.0, fetch_missing=True)
    assert r.pem == ""
    assert "is not the certificate of" in r.notes[-1]


def test_download_only_http() -> None:
    with pytest.raises(ValueError, match="unsupported address"):
        check.download("file:///etc/passwd", 1)


def test_cli_bad_cafile(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["example.test", "--cafile", "/nonexistent.pem"]) == 2
    assert "cannot read CA file" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("text", "want"),
    [
        ("Example.com", ("example.com", 443)),
        ("example.com:8443", ("example.com", 8443)),
        ("https://example.com/a?b", ("example.com", 443)),
        ("[::1]:444", ("::1", 444)),
        ("::1", ("::1", 443)),
        ("bücher.example", ("xn--bcher-kva.example", 443)),
    ],
)
def test_targets(text: str, want: tuple[str, int]) -> None:
    assert cli.split_target(text) == want


@pytest.mark.parametrize("text", ["", "a b", "host:99999", "-x;y"])
def test_bad_targets(text: str) -> None:
    with pytest.raises(SystemExit) as exc:
        cli.main(["--", text])
    assert exc.value.code == 2
