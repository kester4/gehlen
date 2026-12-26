# Contributing

## Setup

```bash
git clone <your-fork-url>
cd schat
pip install -e .
python -m unittest discover -s tests -v
python examples/demo.py
```

Requirements: Python ≥ 3.11. There are no third-party runtime dependencies —
please keep it that way; additions need a clear justification (the small
trusted computing base is a security feature).

## Ground rules

- **Crypto changes need tests.** Any change touching `crypto.py`, `pool.py`,
  or `protocol.py` must ship with tests covering the failure mode it
  addresses (reuse, replay, tamper, rollback, exhaustion).
- **Preserve single-use semantics.** Never add a code path that reads pool
  bytes twice, derives pads from a PRG/password, or silently falls back to
  weaker encryption when a pool is exhausted. Failing closed is correct.
- **No "unbreakable" claims** in docs, comments, or PR descriptions. State
  the layer and the assumptions (see docs/THREAT_MODEL.md).
- Keep messages fixed-size; do not introduce variable-length fields into
  envelopes without updating docs/PROTOCOL.md.
- Standard library only, type hints on public functions, `unittest` style
  tests (no new test-framework dependency).

## Pull requests

1. Branch from `main`, keep changes focused.
2. Run the full suite + demo; paste the output in the PR description.
3. Update docs (PROTOCOL / KEY_CEREMONY / THREAT_MODEL) when behaviour or
   guarantees change, and add a CHANGELOG entry under *Unreleased*.
