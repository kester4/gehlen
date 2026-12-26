# Pool state machine model

This document records the invariants that the pool consumption state machine
must preserve.  They are exercised by `tests/test_features.py::PoolStateMachineTest`,
`tests/test_pool.py`, and `tests/test_protocol.py` (MAC-failure no-burn).

## State

- `cursor_blocks`: number of leading strides already burned.  Monotonic.
- `total_blocks`: fixed at pool creation.
- Segment indices are integers in `[0, total_blocks)`.

## Transitions

1. `consume_next` — requires `cursor_blocks < total_blocks`.  Persists
   `cursor_blocks + 1` before returning the segment, then zeroes it.
   Returns the old cursor as the segment index.
2. `read_at(index)` — requires `cursor_blocks <= index < total_blocks`.
   Does not change state.  Consumed indices raise `ReplayError`.
3. `burn_through(index)` — requires `cursor_blocks <= index < total_blocks`.
   Persists `index + 1`, zeroes `[cursor_blocks, index]`, and makes the
   cursor monotonic even when a message was lost (gap burn).
4. `revoke_and_delete` — terminal: zero the file and remove pool/state.

## Invariants

- A segment index is returned by `consume_next` at most once.
- `read_at` never succeeds for an index below the cursor.
- The cursor never decreases, including across process restarts.
- A failed MAC check on the receive side burns nothing.
- Pool exhaustion is an error, not a silent wrap or reuse.

## Verification scope

The tests use small pools and deterministic sequences.  A future formal
proof should model `Pool` plus `protocol.decrypt_payload` together, because
the no-burn-on-MAC-failure property crosses those modules.
