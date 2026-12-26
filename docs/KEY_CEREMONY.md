# Key ceremony and pool lifecycle

A *ceremony* is the in-person procedure that creates the shared secret
entropy two tokens will spend, forever after, one segment at a time. It has
three jobs: **authenticate** (you are talking to the right token/person),
**generate** (shared pools nobody else knows), and **prove** (both copies
match).

## The ceremony (per pair)

Run with `schat ceremony-host` / `schat ceremony-guest` over a local channel
between the two tokens (cable/dock in a real deployment; the CLI's local TCP
link simulates that channel in tests and demos):

1. **Hello.** Both sides exchange device id, display name, nonce.
2. **Parameters.** The host proposes `block_size`, `msg_blocks`, `renewals`
   and the pool instance IDs for all four shared pools (msg/renew × A→B/B→A).
   The guest validates ranges.
3. **SAS confirmation.** Both sides hash the whole transcript
   (hellos + init) and show an 8-digit code. The humans compare the codes on
   both screens and confirm on each side. A mismatch (or a relay tampering
   with the transcript) aborts before any secret material moves.
4. **Commit–reveal.** Each side generates its contribution buffer with
   `os.urandom`, sends `SHA256(contribution ‖ commit_nonce)`, then reveals
   contribution + nonce. Binding commitments prevent either side from
   biasing its contribution after seeing the other's.
5. **Combine.** For each section: `shared = R_host XOR R_guest`. The pools
   are therefore uniform if *either* side's entropy source was honest —
   no trusted generator, no manufacturer-provisioned secrets.
6. **Install + liveness proof.** Pools are written (direction from the
   owner's perspective), then one sacrificial segment is spent each way
   carrying a fixed test payload. If it doesn't decrypt, the just-created
   pools are revoked and deleted.

If any step fails after installation, `install` is rolled back by removing
the peer and destroying its pool files.

### Why the reveal channel should be physical

Contributions in the CLI prototype travel over a local channel protected
only by the ceremony itself. If an adversary records a *radio* reveal and
later breaks whatever protected it, XOR security degrades. In the intended
deployment the two tokens are cabled/docked in a controlled room, so the
reveal path is not recordable at a distance. Treat the localhost-TCP demo
mode as a simulation, not a deployment.

## Pool parameters and sizing

One message = one stride = `block_size + 32` pad/MAC bytes, **even for a
two-word greeting** (fixed-size padding). Size accordingly:

```
strides_per_direction = messages_per_day_to_this_peer × days_between_ceremonies
pad_bytes             = strides × (block_size + 32)
```

Examples for one direction, `block_size = 4096`:

| Traffic to one peer | 1 year of strides | Pad |
|---|---|---|
| 5 msgs/day | 1 825 | ≈ 7.5 MB |
| 20 msgs/day | 7 300 | ≈ 30 MB |
| 100 msgs/day | 36 500 | ≈ 150 MB |

A group of 6 fully meshed has 15 relationships; each member's token holds
10 directional *message* pools (5 out + 5 in). With 20 msgs/day to each
peer, each token consumes ≈ 300 MB of pad per year across its pools.

Smaller blocks waste less pad on short texts but cap message size sooner
(block 1024 ⇒ 1020 payload bytes). `schat` messages are single-block; there
is no attachment chunking in 0.1.0 (see Roadmap in
[THREAT_MODEL.md](THREAT_MODEL.md)).

The **renewal reserve** is sized from the same parameters: one renewal
transfers `2 × msg_len` contribution bytes per direction, so
`--renewals R` provisions roughly `R` renewals' worth of reserve strides
(see `pool_layout` in `src/schat/pool.py`).

## Automated renewal

When a message pool runs low, run `schat renew --peer NAME` (the peer's
node must be serving; over Tor add `--socks`). Renewal:

1. Initiator chooses new pool instance IDs + parameters, sends a fragmented
   HELLO under its `renew` pool.
2. Responder ACKs and streams its contribution (sections for both new
   directional pools) under the reverse `renew` pool.
3. Initiator streams its contribution the same way.
4. Both XOR contributions → identical new pools. The responder installs,
   swaps registry pointers, destroys the old pools, and sends DONE *under
   the new pool* — successful decryption is the liveness proof.
5. The initiator verifies DONE (including the envelope's pool id), swaps
   pointers, and destroys its old pools.

**Entropy conservation.** Transferring L bytes of fresh contribution costs
L bytes of reserve. Renewal therefore *spends* the stockpile created at the
physical ceremony; it never creates entropy from nothing. `--renewals 2`
buys roughly two renewals. When status shows the reserve nearly spent,
schedule a new physical ceremony.

## Group onboarding cost

Each new member needs a ceremony with every existing member:
15 ceremonies for 6 people, 45 for 10, 190 for 20. Practical groups are
therefore small (≈ 6–10) or split into cells with bridge members. Adding a
member later costs one ceremony per existing member — budget 30–60 seconds
per pair including SAS comparison.

## Loss and recovery

- **Lost token = lost pools.** There is deliberately no backup/restore of
  pool bytes: restoring a directory snapshot would roll the cursor back
  and risk pad reuse, which is fatal for OTP. This is now enforced
  mechanically: pool files are encrypted under a master key stored in a
  sibling `<token>.schatkey` file, and an external anchor
  (`<token>.anchor.json`, sibling, MAC-protected) records monotonic cursor
  maxima — local burns plus peer-witnessed ACK checkpoints — and an
  external monotonic counter (registry-backed on Windows, pluggable
  hardware interface elsewhere) anchors the same maxima outside every
  token file. Restoring the token directory from an old copy is
  **rejected at load time** (`RollbackDetectedError`), including when
  directory + anchor + key are all rolled back together (the counter was
  never part of the restore). Treat the token directory like a hardware
  key regardless: no snapshots, no sync folders, no VM clones of token +
  siblings as a set, and never delete the counter namespace
  (`HKCU\Software\schat\counters\…`) for a live token.
- **Recovery** is a fresh ceremony; counterparts revoke the old pools
  (`schat` has no remote revocation protocol in 0.1.0 — coordinate out of
  band and remove the peer entry, which destroys pool files).
- **Pool exhaustion** is not an error to "fix" by regenerating pads locally
  — that would silently downgrade to a PRG and break the security claim.
  Renew or re-ceremony.
