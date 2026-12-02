# ScopeGuard

A small Python command-line tool for basic web security observations. It checks HTTP headers and TLS connectivity and reports findings in text or JSON.

## Run locally

From the repository root, with Python 3.11 or newer:

```bash
python -m scopeguard --help
python -m unittest discover -v
```

For a web target you own or have explicit permission to assess, supply its URL and the required `--i-have-authorization` flag. Add `--json` for structured output.

## Code layout

- `cli.py`: command-line arguments and report output
- `scanner.py`: checks and target handling
- `models.py`: report data structures
- `../tests/`: unit tests

## Limitations

This is a learning project and a basic posture checker, not a comprehensive vulnerability scanner or a security certification. See the [security policy](../SECURITY.md).
