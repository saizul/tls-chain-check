# tls-chain-check

[![CI](https://github.com/saizul/tls-chain-check/actions/workflows/ci.yml/badge.svg)](https://github.com/saizul/tls-chain-check/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![No dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

Find out **why TLS verification fails** when curl, Node.js, Python, PHP or Git says
`unable to get local issuer certificate` or `unable to verify the first certificate`, while the browser shows no problem.

It connects, reads the certificates the server **really sends**, runs a normal verification, and names the fault:

| Result | Meaning | Who fixes it |
| --- | --- | --- |
| missing intermediate | the server sends only its own certificate | server: use `fullchain.pem` |
| unknown root | private CA, company proxy, antivirus, or an old CA bundle | this computer |
| self-signed | no CA at all | server, or trust it on purpose |
| expired, not yet valid | renewal failed, server not reloaded, or wrong clock | server, or the clock |
| host name mismatch | wrong virtual host (SNI), or the name is not in the certificate | server |
| broken chain | the intermediate does not belong to the certificate | server |
| handshake refused | unknown SNI name, or the port does not speak TLS | server, or the address |

## Install

```bash
pipx install git+https://github.com/saizul/tls-chain-check
# or
pip install git+https://github.com/saizul/tls-chain-check
```

Python 3.10+, standard library only. No `openssl` command needed.

## Usage

```bash
tls-chain-check example.com
tls-chain-check https://example.com:8443/path
tls-chain-check example.com --connect 203.0.113.10      # the origin server behind a CDN
tls-chain-check example.com --complete chain.pem        # download what is missing, prove it, save it
```

| Option | Meaning |
| --- | --- |
| `--connect ADDR[:PORT]` | connect here, but ask for the target's name |
| `--cafile PEM` | trust this CA bundle instead of the system one |
| `--complete FILE` | fetch the missing CA certificates from the addresses inside the certificates, check that they fix the chain, and write the full chain to a new file |
| `--timeout SEC` | per connection (default 8) |
| `--json` | machine-readable output |

Exit codes: `0` the chain is fine, `1` a problem was found, `2` bad arguments or files.

## Example

[incomplete-chain.badssl.com](https://badssl.com/) is a public test host with a missing intermediate (output shortened):

```text
$ tls-chain-check incomplete-chain.badssl.com --complete chain.pem
tls-chain-check 0.1.0: incomplete-chain.badssl.com port 443 (TLSv1.2)

Sent by the server: 1 certificate
  0  CN=*.badssl.com  [site]
     issued by C=US, O=Let's Encrypt, CN=YR2
     valid 2026-12-01 to 2027-03-01

OpenSSL says: unable to get local issuer certificate (code 20)

FAIL The server sends only its own certificate and not the intermediate that signed it (C=US, O=Let's Encrypt, CN=YR2). Browsers often hide this; curl, Node.js, Python, PHP and Git do not.

What to do:
  1. On the server: serve the full chain
     The file must hold the site certificate first and the intermediate after it. Leave the root out.
       nginx:  ssl_certificate /etc/letsencrypt/live/DOMAIN/fullchain.pem;   # not cert.pem
       ...

Note: Wrote chain.pem: 3 certificates, verified against this computer's roots.
```

Three certificates, not two: this chain needs a second intermediate, which is why adding only the first one often still
fails.

## Safety and limits

- The first connection does not verify the certificate, because it has to look at a broken one. No request is sent over it.
- Without `--complete` the tool talks only to the server you name. With it, it also downloads from the CA addresses in the
  certificates, over plain HTTP as CAs publish them. A download counts only if the chain then verifies against a root you
  already trust.
- No revocation check (OCSP, CRL), no cipher audit. It is not a replacement for a full scanner such as testssl.sh.
- No STARTTLS yet, so mail servers on ports 25, 143 and 587 are not covered.
- On Python 3.10 to 3.12 it reads the sent chain through a private `ssl` method; 3.13 has a public one.

## Related

- [cf-origin-check](https://github.com/saizul/cf-origin-check): find the cause of Cloudflare 52x errors at the origin
- [nxdomain-check](https://github.com/saizul/nxdomain-check): find out why a domain does not resolve
- [port-in-use](https://github.com/saizul/port-in-use): find out who holds a port

## License

MIT, by [Saizul Amin](https://saizul.com/).
