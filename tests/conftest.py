from __future__ import annotations

import contextlib
import socket
import ssl
import subprocess
import threading
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

HOST = "shop.example.test"


def openssl(*args: str, cwd: Path) -> None:
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True)


def issue(d: Path, name: str, subject: str, signer: str | None, ext: str, days: int = 90) -> None:
    """Create name.key and name.crt, signed by `signer` or by itself."""
    openssl(
        "req", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", subject, cwd=d
    )
    (d / f"{name}.ext").write_text(ext)
    ca = (
        ["-CA", f"{signer}.crt", "-CAkey", f"{signer}.key", "-CAcreateserial"]
        if signer
        else ["-signkey", f"{name}.key"]
    )
    openssl(
        "x509",
        "-req",
        "-in",
        f"{name}.csr",
        *ca,
        "-days",
        str(days),
        "-out",
        f"{name}.crt",
        "-extfile",
        f"{name}.ext",
        cwd=d,
    )


@pytest.fixture(scope="session")
def pki(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Root > intermediate > site, plus a self-signed one and an unrelated CA. All names are invented."""
    d = tmp_path_factory.mktemp("pki")
    ca = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n"
    site = (
        f"basicConstraints=CA:FALSE\nsubjectAltName=DNS:{HOST},DNS:*.wild.test,IP:127.0.0.9\n"
        "authorityInfoAccess=caIssuers;URI:http://ca.example.test/inter.der\n"
    )
    issue(d, "root", "/O=Test Org/CN=Test Root", None, ca)
    issue(d, "inter", "/O=Test Org/CN=Test Intermediate", "root", ca)
    issue(d, "other", "/CN=Unrelated CA", None, ca)
    issue(d, "site", f"/CN={HOST}", "inter", site)
    issue(d, "selfsigned", f"/CN={HOST}", None, f"subjectAltName=DNS:{HOST}\n")
    issue(d, "default", "/CN=default.test", None, "subjectAltName=DNS:default.test\n")
    return d


class TlsServer:
    def __init__(self, d: Path, key: str, certs: list[str], no_sni: str | None = None, refuse: bool = False) -> None:
        bundle = d / f"{'-'.join([key, *certs])}.pem"
        bundle.write_text("".join((d / f"{c}.crt").read_text() for c in certs))
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(bundle, d / f"{key}.key")

        def choose(sock: ssl.SSLObject, name: str | None, _: ssl.SSLContext) -> int | None:
            if name is None and no_sni:
                other = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                other.load_cert_chain(d / f"{no_sni}.crt", d / f"{no_sni}.key")
                sock.context = other
            return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME if refuse else None

        self.ctx.sni_callback = choose
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port: int = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with contextlib.suppress(OSError), conn, self.ctx.wrap_socket(conn, server_side=True) as tls:
                tls.settimeout(2)
                tls.recv(1)


@pytest.fixture
def serve(pki: Path) -> Iterator[Callable[..., int]]:
    servers: list[TlsServer] = []

    def start(key: str, *certs: str, no_sni: str | None = None, refuse: bool = False) -> int:
        servers.append(TlsServer(pki, key, list(certs), no_sni, refuse))
        return servers[-1].port

    yield start
    for s in servers:
        s.sock.close()
