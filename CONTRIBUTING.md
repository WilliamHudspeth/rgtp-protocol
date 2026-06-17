# Contributing

Thanks for your interest in RGT Protocol. This is a security-focused
project; please read the threat model in `docs/ARCHITECTURE.md` before
opening a PR that touches the proxy, the kill-switch monitor, or the
signature-verification path.

## Setup

```bash
git clone https://github.com/WilliamHudspeth/rgtp-protocol
cd rgtp-protocol
python3 -m venv .venv
.venv/bin/pip install -e ".[test]"
.venv/bin/pip install ruff
```

## Development loop

```bash
.venv/bin/pytest -q                # tests
.venv/bin/ruff check rgtp/ tests/ examples/
.venv/bin/python -m examples/demo   # smoke the 4 scenarios
```

## Pull requests

1. Branch off `master`.
2. TDD: write the failing test first, then the minimal code to pass.
3. Keep PRs small. One logical change per PR.
4. The CI pipeline runs `ruff` and `pytest`. Both must pass.
5. New modules belong in `rgtp/`; examples in `examples/`.

## Adding to the public API

Any name added to `rgtp.__all__` is part of the protocol contract.
The internal modules can change; the public surface cannot without a
major version bump. If you need a new public symbol, justify it in the
PR description: "what consumer needs this, and what existing symbol
was insufficient."

## Security disclosures

Please do NOT open a public issue for a security finding. Email
`security@rgt-protocol.example` (or contact a maintainer directly) so
we can fix and coordinate disclosure.

## License

By contributing, you agree that your contributions will be licensed
under the MIT License (see `LICENSE`).
