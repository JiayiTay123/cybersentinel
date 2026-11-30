# Contributing to CyberSentinel

Thanks for your interest. CyberSentinel is a defensive security project; please
keep contributions within that scope (no offensive tooling, evasion or
credential-harvesting functionality).

## Development setup

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

## Before opening a pull request

```bash
pytest
ruff check .
ruff format --check .
mypy
# dashboard changes (Node.js LTS)
cd frontend && npm ci && npm run typecheck && npm run lint && npm test
```

- Add tests for new behaviour, including malformed and edge-case input.
- Use synthetic data only. Never commit real alerts, credentials, API keys or
  `.env` files.
- Keep business logic out of the CLI/API layers and out of the dashboard.
- Never render untrusted text as HTML in the dashboard.
- Use [Conventional Commits](https://www.conventionalcommits.org/) messages
  (`feat:`, `fix:`, `docs:`, `test:`, `chore:`).
- Update `CHANGELOG.md` and the documentation when behaviour changes.
