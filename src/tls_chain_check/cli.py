"""Command line interface: tls-chain-check HOST[:PORT] [options]."""

from __future__ import annotations

import argparse
import json
import re
import ssl
import sys
from urllib.parse import urlsplit

from tls_chain_check import __version__
from tls_chain_check.check import Report, is_ip, run


def split_target(text: str, default: int = 443) -> tuple[str, int]:
    """Accept host, host:port, [IPv6]:port and full URLs."""
    if is_ip(text):
        return text, default
    try:
        parts = urlsplit(text if "://" in text else f"//{text}")
        host, port = parts.hostname, parts.port or default
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"'{text}': {exc}") from exc
    if host and not is_ip(host):
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise argparse.ArgumentTypeError(f"'{text}' is not a host name") from exc
    if not host or not (is_ip(host) or re.fullmatch(r"[a-z0-9_.-]+", host)):
        raise argparse.ArgumentTypeError(f"'{text}' is not a host name")
    return host, port


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="tls-chain-check",
        description="Explain 'unable to get local issuer certificate' and other TLS verification errors: shows the "
        "certificates the server really sends, names the fault and prints the fix.",
    )
    p.add_argument("target", type=split_target, help="host, host:port or https:// URL")
    p.add_argument(
        "--connect",
        type=split_target,
        metavar="ADDR[:PORT]",
        help="connect here but ask for the target's name, for example the origin server behind a CDN",
    )
    p.add_argument("--cafile", metavar="PEM", help="trust this CA bundle instead of the system one")
    p.add_argument(
        "--complete",
        metavar="FILE",
        help="download the missing CA certificates from the addresses in the certificate, prove that they fix the "
        "chain, and write the full chain (site certificate first) to FILE",
    )
    p.add_argument("--timeout", type=float, default=8.0, metavar="SEC", help="per connection (default: 8)")
    p.add_argument("--json", action="store_true", help="JSON output")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def render(r: Report) -> str:
    via = f" via {r.connect}" if r.connect != r.host else ""
    out = [f"tls-chain-check {__version__}: {r.host} port {r.port}{via}" + (f" ({r.protocol})" if r.protocol else "")]
    if r.chain:
        out += ["", f"Sent by the server: {len(r.chain)} certificate{'s' if len(r.chain) != 1 else ''}"]
        for i, c in enumerate(r.chain):
            role = "self-signed" if c.self_issued else "CA" if c.is_ca else "site"
            out += [
                f"  {i}  {c.subject}  [{role}]",
                f"     issued by {c.issuer}",
                f"     valid {c.not_before:%Y-%m-%d} to {c.not_after:%Y-%m-%d}",
            ]
    if r.openssl:
        out += ["", f"OpenSSL says: {r.openssl}"]
    out += ["", ("OK   " if r.ok else "FAIL ") + r.verdict]
    if r.fixes:
        out += ["", "What to do:"]
        for i, f in enumerate(r.fixes, 1):
            out += [f"  {i}. {f.title}", f"     {f.why}"]
            out.extend(f"       {cmd}" for cmd in f.check)
    for n in r.notes:
        out += ["", f"Note: {n}"]
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.timeout <= 0:
        parser.error("--timeout must be above 0")
    host, port = args.target
    connect = None
    if args.connect:
        connect, port = args.connect if args.connect[1] != 443 else (args.connect[0], port)
    try:
        report = run(host, port, connect, args.cafile, args.timeout, fetch_missing=bool(args.complete))
    except (OSError, ssl.SSLError) as exc:
        print(f"tls-chain-check: cannot read CA file: {exc}", file=sys.stderr)
        return 2
    if report.pem:
        try:
            with open(args.complete, "x", encoding="ascii") as f:
                f.write(report.pem)
        except OSError as exc:
            print(f"tls-chain-check: cannot write {args.complete}: {exc}", file=sys.stderr)
            return 2
        count = report.pem.count("BEGIN CERTIFICATE")
        report.notes.append(f"Wrote {args.complete}: {count} certificates, verified against this computer's roots.")
    print(json.dumps(report.to_dict(), indent=2) if args.json else render(report))
    return 0 if report.ok else 1
