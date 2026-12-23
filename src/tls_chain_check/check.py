"""Connect, read the chain the server really sends, and explain why verification fails."""

from __future__ import annotations

import ipaddress
import itertools
import socket
import ssl
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from tls_chain_check.x509 import Cert, DerError, matches, parse


@dataclass
class Fix:
    title: str
    why: str
    check: list[str] = field(default_factory=list)


@dataclass
class Report:
    host: str
    connect: str
    port: int
    ok: bool = False
    kind: str = ""
    verdict: str = ""
    openssl: str = ""
    protocol: str = ""
    trust_store: str = ""
    chain: list[Cert] = field(default_factory=list)
    fixes: list[Fix] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    pem: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        del d["pem"]
        for c in d["chain"]:
            del c["subject_raw"], c["issuer_raw"]
            c["not_before"], c["not_after"] = c["not_before"].isoformat(), c["not_after"].isoformat()
        return d


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def plain_context() -> ssl.SSLContext:
    """No verification: used only to look at the certificates. No data is sent over it."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def sent_chain(sock: ssl.SSLSocket) -> list[bytes]:
    """The certificates as the server sent them. Public API since Python 3.13, private before."""
    if hasattr(sock, "get_unverified_chain"):
        return [bytes(c) for c in sock.get_unverified_chain() or []]
    inner = getattr(sock, "_sslobj", None)
    if inner is not None and hasattr(inner, "get_unverified_chain"):
        return [ssl.PEM_cert_to_DER_cert(c.public_bytes()) for c in inner.get_unverified_chain() or []]
    leaf = sock.getpeercert(binary_form=True)
    return [leaf] if leaf else []


def fetch(connect: str, port: int, sni: str | None, timeout: float) -> tuple[list[Cert], str]:
    with (
        socket.create_connection((connect, port), timeout) as raw,
        plain_context().wrap_socket(raw, server_hostname=sni) as tls,
    ):
        return [parse(d) for d in sent_chain(tls)], tls.version() or ""


def verify(connect: str, port: int, host: str, timeout: float, ctx: ssl.SSLContext) -> tuple[int, str]:
    """Handshake with normal verification, host name aside. Returns OpenSSL's verify code and message."""
    ctx.check_hostname = False
    try:
        with (
            socket.create_connection((connect, port), timeout) as raw,
            ctx.wrap_socket(raw, server_hostname=None if is_ip(host) else host),
        ):
            return 0, ""
    except ssl.SSLCertVerificationError as exc:
        return exc.verify_code, exc.verify_message


def trust_context(cafile: str | None) -> ssl.SSLContext:
    """The normal client settings, but the chain must end at a root, as OpenSSL, Node.js and PHP demand."""
    ctx = ssl.create_default_context(cafile=cafile)
    ctx.verify_flags &= ~ssl.VERIFY_X509_PARTIAL_CHAIN
    return ctx


def download(url: str, timeout: float) -> bytes:
    """One CA certificate from the address inside a certificate (AIA). Small, http(s) only, not trusted by itself."""
    if urlsplit(url).scheme not in ("http", "https"):
        raise ValueError(f"unsupported address {url}")
    with urllib.request.urlopen(url, timeout=timeout) as res:
        data: bytes = res.read(65536)
    return ssl.PEM_cert_to_DER_cert(data.decode("ascii")) if data.startswith(b"-----BEGIN") else data


def complete(r: Report, cafile: str | None, timeout: float) -> str:
    """Follow the issuer addresses until normal verification succeeds. Returns the PEM chain file."""
    with (
        socket.create_connection((r.connect, r.port), timeout) as raw,
        plain_context().wrap_socket(raw, server_hostname=None if is_ip(r.host) else r.host) as tls,
    ):
        ders = sent_chain(tls)[:1]
    added: list[str] = []
    while True:
        ctx = trust_context(cafile)
        if added:
            ctx.load_verify_locations(cadata="".join(added))
        code, message = verify(r.connect, r.port, r.host, timeout, ctx)
        if code == 0:
            return "".join(ssl.DER_cert_to_PEM_cert(d) for d in ders)
        top = parse(ders[-1])
        if top.self_issued or not top.ca_issuers or len(added) == 5:
            raise ValueError(f"no trusted chain found after {len(added)} downloads: {message}")
        der = download(top.ca_issuers[0], timeout)
        if parse(der).subject_raw != top.issuer_raw:
            raise ValueError(f"{top.ca_issuers[0]} is not the certificate of {top.issuer}")
        ders.append(der)
        added.append(ssl.DER_cert_to_PEM_cert(der))


def store_label(cafile: str | None) -> str:
    if cafile:
        return cafile
    p = ssl.get_default_verify_paths()
    return p.cafile or p.capath or "none found"


def order_problem(chain: list[Cert]) -> bool:
    return any(a.issuer_raw != b.subject_raw for a, b in itertools.pairwise(chain))


def _date(d: datetime) -> str:
    return d.strftime("%Y-%m-%d %H:%M UTC")


def _missing(r: Report) -> None:
    leaf = r.chain[0]
    fetch_it = [
        line
        for url in leaf.ca_issuers[:1]
        for line in (
            f"curl -s {url} -o intermediate.der   # the missing certificate",
            "openssl x509 -inform der -in intermediate.der -out intermediate.pem",
        )
    ]
    r.kind = "missing-intermediate"
    r.verdict = (
        f"The server sends only its own certificate and not the intermediate that signed it ({leaf.issuer}). "
        "Browsers often hide this; curl, Node.js, Python, PHP and Git do not."
    )
    r.fixes += [
        Fix(
            "On the server: serve the full chain",
            "The file must hold the site certificate first and the intermediate after it. Leave the root out.",
            [
                "nginx:  ssl_certificate /etc/letsencrypt/live/DOMAIN/fullchain.pem;   # not cert.pem",
                "Apache: SSLCertificateFile .../fullchain.pem",
                "other CA: cat site.crt intermediate.crt > fullchain.pem",
                *fetch_it,
                "nginx -t && systemctl reload nginx",
            ],
        ),
        Fix(
            "You cannot change the server: trust the intermediate in this one client",
            "A stopgap that breaks when the CA changes the intermediate, so tell the owner of the server as well. Some "
            "CAs need more than one extra certificate; --complete finds them all.",
            [
                f"tls-chain-check {r.host} --complete chain.pem",
                "NODE_EXTRA_CA_CERTS=chain.pem node app.js",
            ],
        ),
    ]
    if not leaf.ca_issuers:
        r.notes.append(
            "The certificate names no address for its issuer, which is typical of a private CA. If that CA signed it "
            "directly, there is no intermediate: install the CA's root certificate on this computer instead."
        )


def _unknown_root(r: Report) -> None:
    top = r.chain[-1]
    if top.ca_issuers and not top.self_issued:
        r.fixes.append(
            Fix(
                "The chain may stop one certificate too early",
                "Newer CAs need two intermediates. This downloads what is missing and proves that it works.",
                [f"tls-chain-check {r.host} --complete chain.pem"],
            )
        )
    r.kind = "unknown-root"
    r.verdict = (
        f"The server sends {len(r.chain)} certificates, but this computer does not trust the end of the chain: "
        f"{top.issuer}."
    )
    r.fixes += [
        Fix(
            "A private CA, a company proxy or an antivirus program signs the traffic",
            "Look at the issuer above. If it is your company or a security product, its root must be installed here.",
            [
                "Debian/Ubuntu: copy root.crt to /usr/local/share/ca-certificates/ && sudo update-ca-certificates",
                "Node.js: NODE_EXTRA_CA_CERTS=/path/root.pem   Python requests: REQUESTS_CA_BUNDLE=/path/bundle.pem",
            ],
        ),
        Fix(
            "The CA bundle on this computer is old or missing",
            f"Used here: {r.trust_store}. Slim containers often have no bundle at all.",
            [
                "sudo apt-get install --reinstall ca-certificates",
                "macOS python.org build: run 'Install Certificates.command' in the Python folder",
            ],
        ),
    ]


def diagnose(r: Report, code: int, message: str, now: datetime) -> Report:
    r.openssl = f"{message} (code {code})" if code else ""
    leaf = r.chain[0]
    late = next((c for c in r.chain if c.not_after < now), None)
    early = next((c for c in r.chain if c.not_before > now), None)
    name_ok = matches(leaf, r.host)
    if late is not None and (late is leaf or code == 10):
        r.kind = "expired"
        r.verdict = f"Certificate expired on {_date(late.not_after)}: {late.subject}."
        r.fixes.append(
            Fix(
                "Renew it, then reload the web server",
                "A renewed file on disk changes nothing until the server reads it again.",
                ["sudo certbot renew --dry-run && sudo certbot renew", "sudo systemctl reload nginx"],
            )
        )
        if late is not leaf:
            r.fixes[0] = Fix(
                "Replace the expired intermediate", "Use the current chain file from your CA, and remove the old one."
            )
    elif early is not None:
        r.kind = "not-yet-valid"
        r.verdict = f"Certificate is valid only from {_date(early.not_before)}: {early.subject}."
        r.fixes.append(Fix("Check the clock of this computer", "A wrong date is the usual cause.", ["date -u"]))
    elif not name_ok:
        names = [*leaf.dns_names, *leaf.ip_names]
        shown = ", ".join(names[:6]) + (f" and {len(names) - 6} more" if len(names) > 6 else "")
        r.kind = "hostname-mismatch"
        r.verdict = f"The certificate is not for {r.host}. It covers: {shown or 'no names at all'}."
        r.fixes += [
            Fix(
                "The server has no site for this name and shows its default certificate",
                "SNI chooses the certificate by name. If no server block matches, the default one answers.",
                [f"grep -rn server_name /etc/nginx/ | grep {r.host}", "certbot certificates"],
            ),
            Fix(
                "The name is missing from the certificate",
                "A wildcard covers one level only: *.example.com does not cover example.com or a.b.example.com.",
                [f"certbot --nginx -d {r.host}   # list every name the certificate must have"],
            ),
        ]
    elif code == 0:
        r.ok, r.kind = True, "ok"
        r.verdict = "The chain is complete and trusted, and the certificate matches the name."
        days = (leaf.not_after - now).days
        if days < 14:
            r.notes.append(f"The certificate expires in {days} days.")
    elif len(r.chain) == 1 and leaf.self_issued:
        r.kind = "self-signed"
        r.verdict = f"The server uses a self-signed certificate: {leaf.subject}."
        r.fixes.append(
            Fix(
                "Use a certificate from a public CA, or trust this one on purpose",
                "For an internal service, give the client this certificate instead of switching verification off.",
                ["certbot --nginx -d DOMAIN", "curl --cacert server.pem https://..."],
            )
        )
    elif len(r.chain) == 1:
        _missing(r)
    elif order_problem(r.chain):
        r.kind = "broken-chain"
        r.verdict = (
            "The certificates the server sends do not form a chain: one does not match the issuer of the one before."
        )
        r.fixes.append(
            Fix(
                "Rebuild the chain file",
                "Site certificate first, then the intermediate that signed it, in that order. An intermediate from "
                "an earlier CA or key type is a common leftover.",
                ["cat site.crt intermediate.crt > fullchain.pem"],
            )
        )
    elif code in (18, 19, 20, 21):
        _unknown_root(r)
    else:
        r.kind = "other"
        r.verdict = f"OpenSSL rejects the chain: {message}."
    if r.kind != "broken-chain" and len(r.chain) > 1 and order_problem(r.chain):
        r.notes.append(
            "The certificates are out of order or include an unrelated one. Some clients do not accept that."
        )
    if len(r.chain) > 1 and r.chain[-1].self_issued and r.kind != "unknown-root":
        r.notes.append("The server also sends the root. That is allowed but useless: clients use their own copy.")
    return r


def sni_note(r: Report, timeout: float) -> None:
    """Compare with a client that sends no server name (SNI)."""
    try:
        other, _ = fetch(r.connect, r.port, None, timeout)
    except (OSError, DerError):
        r.notes.append("Without SNI the server refuses the handshake. Clients must send the host name.")
        return
    if other and other[0].sha256 != r.chain[0].sha256:
        r.notes.append(
            f"Without SNI the server shows another certificate ({other[0].subject}). A client that connects by IP "
            "address or does not send SNI fails with a host name error."
        )


def handshake_failed(r: Report, exc: Exception) -> Report:
    text = str(exc)
    flat = text.upper().replace("_", " ")  # the wording depends on the Python and OpenSSL versions
    r.kind, r.verdict = "handshake", f"No TLS connection: {text}"
    if isinstance(exc, ssl.SSLError):
        if "WRONG VERSION NUMBER" in flat or "RECORD LAYER FAILURE" in flat:
            r.verdict = f"Port {r.port} does not speak TLS (plain HTTP, or a STARTTLS service)."
            r.fixes.append(Fix("Check the port", "HTTPS is normally 443.", ["grep -rn 'listen.*443' /etc/nginx/"]))
        elif "ALERT" in flat or "UNRECOGNIZED NAME" in flat:
            r.verdict = f"The server refused the handshake for the name {r.host}: {text}"
            r.fixes.append(
                Fix(
                    "The server has no certificate for this name",
                    "Many servers and CDNs refuse an unknown SNI name instead of showing a default certificate.",
                    [f"openssl s_client -connect {r.connect}:{r.port} -servername {r.host}"],
                )
            )
    elif isinstance(exc, ConnectionResetError):
        r.kind = "reset"
        r.verdict = f"{r.connect} port {r.port} closed the connection during the handshake, before any certificate."
        r.fixes.append(
            Fix(
                "A firewall, a proxy or an overloaded server cut the connection",
                "Try again, then try from another network. If only one network fails, something there filters it.",
                [f"curl -v https://{r.host}/"],
            )
        )
    else:
        r.kind = "connect"
        r.verdict = (
            f"Cannot connect to {r.connect} port {r.port}: {text}. This is a network or DNS problem, not a certificate."
        )
    return r


def run(
    host: str,
    port: int = 443,
    connect: str | None = None,
    cafile: str | None = None,
    timeout: float = 8.0,
    now: datetime | None = None,
    fetch_missing: bool = False,
) -> Report:
    r = Report(host, connect or host, port, trust_store=store_label(cafile))
    ctx = trust_context(cafile)
    try:
        r.chain, r.protocol = fetch(r.connect, port, None if is_ip(host) else host, timeout)
        if not r.chain:
            r.kind, r.verdict = "handshake", "The server sent no certificate."
            return r
        code, message = verify(r.connect, port, host, timeout, ctx)
    except (OSError, DerError) as exc:
        return handshake_failed(r, exc)
    diagnose(r, code, message, now or datetime.now(timezone.utc))
    if not is_ip(host):
        sni_note(r, timeout)
    if fetch_missing:
        try:
            r.pem = complete(r, cafile, timeout)
        except (OSError, ValueError) as exc:
            r.notes.append(f"Could not complete the chain: {exc}")
    return r
