# Contributing to Sigil

Contributions, bug reports, and security reviews are welcome.

## Development Setup

```bash
git clone https://github.com/aliysnm/sigil.git
cd sigil
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest -v
```

## Guidelines

- Keep all code, docstrings, tests, and documentation in clear English.
- Never commit `.env`, `secrets/`, `data/`, `workspace/`, `memory.md`, or real credentials.
- Preserve strict security boundaries: owner-only numeric Telegram locking, `/workspace` path containment, passive-only OSINT with SSRF private/local/CGNAT blocking, and turn-separated time-locked host access.
- Ensure the full `pytest` suite (including `tests/test_privacy_and_hygiene.py`) passes before opening a pull request.

## High-Impact Areas

- OpenAI-compatible and Ollama provider backends alongside Gemini 3
- Additional optional self-hosted modules (opt-in via `.env`)
- Expanded browser automation and Linux systemd packaging tests

## Licensing

By contributing, you agree that your contributions will be licensed under the Apache License 2.0 (see [LICENSE](LICENSE) and [NOTICE](NOTICE)).
