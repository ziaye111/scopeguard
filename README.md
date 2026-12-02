# ScopeGuard

Authorization-first Python command-line checks for HTTP security headers and basic TLS connectivity.

## Quick start

Requires Python 3.11 or newer; no third-party runtime dependencies.

```bash
python -m scopeguard --help
python -m scopeguard https://example.com --i-have-authorization
python -m scopeguard https://example.com --i-have-authorization --json
python -m unittest discover -v
```

Only assess systems you own or have explicit permission to check. Redirects are deliberately not followed: authorize and scan the destination separately. URLs containing credentials and non-finite or non-positive timeouts are rejected.

## Checks and limitations

Checks for missing CSP, HSTS, MIME-sniffing and referrer-policy headers, exposed server headers, HTTP transport, and TLS certificate validation/connectivity. Header presence does not establish that a policy is effective. This learning tool does not crawl, exploit, test application logic, or certify security. HTTP failures and blocked redirects are reported as incomplete checks; a zero exit status does not mean a target is secure.

## Development

```bash
python -m pip install -e .
python -m compileall -q scopeguard tests
```

CI runs unit tests and compilation on Python 3.11, 3.12 and 3.13. No automated deployment is configured.

## Provenance

Extracted from [cybersecurity-Computer-science-](https://github.com/ziaye111/cybersecurity-Computer-science-) at `976a952`, retaining relevant Git history and original author metadata. Coursework, security challenge solutions and unrelated projects are excluded. The original repository remains intact. Extraction changes commit hashes; original history is available at the source.

See [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), and [LICENSE](LICENSE).
