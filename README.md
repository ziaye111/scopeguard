# Computer Science & Cybersecurity

I'm a computer science master's student at the University of Vienna. This repository brings together my coursework, security labs and personal technical experiments. I'm particularly interested in Linux, network security and secure software design.

## Selected work

| Area | What you'll find |
| --- | --- |
| [ScopeGuard](scopeguard/) | Python tool for basic HTTP header and TLS checks |
| [Software projects](projects/) | Java software engineering coursework and design artifacts |
| [Security labs](challenges/) | Notes and experiments from controlled security challenges |
| [Fundamentals](fundamentals/) | Linux, networking, cryptography and scripting practice |
| [Coursework](assignments/) | Programming and computer science exercises |

## ScopeGuard

ScopeGuard is a small, read-only security posture checker. It examines HTTP security headers, transport choice and basic TLS connectivity. Use it only on systems you own or have explicit permission to assess.

```bash
python -m scopeguard https://example.com --i-have-authorization
python -m scopeguard https://example.com --i-have-authorization --json
```

See the [tests](tests/), [security policy](SECURITY.md) and [contribution guide](CONTRIBUTING.md) for supporting material.

## Current focus

I'm working on improving my programming foundations, understanding how systems behave, and connecting security concepts with practical software development. This is a learning portfolio rather than a collection of production-ready tools.

Coursework and lab material should only be reused in accordance with the relevant course rules. Security experiments belong in authorized environments.

## License

See [LICENSE](LICENSE).
