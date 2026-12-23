# Contributing to tls-chain-check

Thanks for helping out.

## Development setup

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
ruff check . && ruff format --check . && mypy && pytest
```

All four must pass; CI runs them on Python 3.10 to 3.13.
Tests start TLS servers on 127.0.0.1 with throwaway certificates made by the `openssl` command; they never reach the internet.

## Good first issues

- STARTTLS for SMTP, IMAP and PostgreSQL
- PKCS #7 (.p7c) downloads
- Show which root in the local store closes the chain
- Check every IP address of a name

## Pull requests

- One change per PR, with a test.
- Update `CHANGELOG.md` under *Unreleased*.
- Keep the tool dependency-free (standard library only).
