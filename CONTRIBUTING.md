# Contributing Guidelines

## Development Setup

1. Create a local virtual environment and install locked development dependencies:
   ```bash
   python -m venv .venv
   # Windows PowerShell: .\.venv\Scripts\Activate.ps1
   # Linux/macOS: source .venv/bin/activate
   pip install -e ".[dev]"
   ```
2. Copy `.env.example` to `.env` and populate local tokens (`python -c "import secrets; print(secrets.token_urlsafe(32))"`). Never commit `.env` or `.secrets/`.
3. Run quality gates locally before committing:
   ```bash
   ruff check src tests
   mypy src
   pytest
   ```

## Security Rules

- Never commit secrets, Webhook URLs, private keys, or screenshots containing credentials.
- Never load PyTorch checkpoints with `weights_only=False`.
- Never execute shell command strings via `shell=True` or unvalidated LLM text.
- Always document verified vs. mocked/simulated test coverage honestly.
