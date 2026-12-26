# Independent audit checklist

Use this as the starting point for an external review.  It is not a claim
that the code has been audited.

## Priorities

1. `src/schat/crypto.py` — Vernam/XOR, Carter–Wegman MAC, block encoding.
2. `src/schat/pool.py` — cursor persistence, zeroing, encryption at rest,
   renewal reserve sizing.
3. `src/schat/protocol.py` — envelope validation, replay/gap handling,
   MAC-failure no-burn property.
4. `src/schat/ceremony.py` and `src/schat/renewal.py` — entropy combining,
   SAS transcript, reserve consumption, old-pool destruction.
5. `src/schat/token.py`, `src/schat/counter.py`, `src/schat/anchor.py` —
   rollback resistance, key handling, external counter fallback.
6. `src/schat/node.py`, `src/schat/transport.py`, `src/schat/tor_manager.py`
   — framing, SOCKS, loopback-only bind, file/text chunk validation.

## Questions to answer

- Can any path reuse a pool segment, including crash, retry, outbox flush,
  or a lost ACK?
- Can a peer steer a local write outside `inbox/` or `downloads/`?
- Can a tampered counter/anchor/key file be silently downgraded?
- Are consumed bytes actually zeroed on the supported filesystems?
- Are all new features (long text, V2 file digest, TTL, revocation)
  compatible with the threat model in `docs/THREAT_MODEL.md`?

## Evidence to collect

- Full test suite output and `python examples/demo.py`.
- Real-Tor onion exchange output from `scripts/onion_e2e.py`.
- Reproduction notes for every finding, with severity and affected versions.
