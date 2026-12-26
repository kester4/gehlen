# Threat model

## Assets

1. **Pool bytes** (unused segments) — the crown jewels. Whoever holds an
   unused `A→B` segment can read and forge exactly that segment's message.
2. **Plaintexts** at endpoints (inbox files, terminal, memory).
3. **Metadata**: who talks to whom, when, how often, how much.
4. **Availability** of the shared pools (an attacker who can make a peer
   burn segments can exhaust them).

## Adversary classes

- **Passive global observer** — records all ciphertexts forever, breaks any
  computational cryptography later. (The adversary the OTP layer is
  designed against.)
- **Active network attacker** — modifies, drops, replays, injects traffic.
- **Malicious/curious intermediary** — Tor relays, ISPs, group-server
  operators (schat has no group server; intermediaries see only fixed-size
  envelopes on Tor circuits).
- **Compromised peer token** — holds that relationship's pools.
- **Malicious group member** — legitimately receives plaintexts.
- **Endpoint malware** — sees plaintexts and pool files directly.
- **Supply-chain attacker** — backdoored RNG, compiler, or hardware.

## What schat guarantees (under stated assumptions)

Assumptions: pools were generated from uniform bytes unknown to the
adversary (honest contribution from at least one side + controlled reveal
channel), segments are never reused, endpoints are uncompromised.

- **Content confidentiality is information-theoretic.** Ciphertexts are
  statistically independent of plaintexts (same-length Vernam + fixed-size
  random padding). A future adversary with unbounded computation learns
  nothing beyond the block-size class — *for messages encrypted under
  segments that were secret at send time*.
- **Integrity/authenticity is information-theoretic** via the Carter–Wegman
  one-time MAC: forgeries succeed with probability ≈ 2⁻¹²⁷ per attempt
  (plus the universal-hash collision term), independent of future compute.
- **Replay protection**: delivered indices cannot be replayed; tampered
  envelopes are rejected without desynchronising the stream.
- **Compartmentalisation**: compromising one pairwise relationship does not
  expose others; revoking a member destroys only their pools.
- **No accounts, no phone numbers, no central directory.** Identities are
  random device IDs; addressing is by onion service.

## What schat does NOT guarantee

| Limitation | Discussion |
|---|---|
| **Metadata analysis** | A global observer sees connection timing/volume to Tor guards and hidden-service rendezvous patterns. Fixed block sizes hide exact lengths only. Constant-rate cover traffic and always-on nodes are future work, not present. |
| **Endpoint compromise** | Malware on the token host reads plaintexts and pool files. The prototype stores pools as files; a production token must keep them in a secure element that computes XOR internally. |
| **Cursor rollback** | Copying a whole token directory (snapshot/VM clone/sync) rolls cursors back and can cause pad reuse — catastrophic for OTP. **Mitigated in 1.0.x:** pool files are encrypted under a master key stored in a sibling file *outside* the token directory (DPAPI-sealed on Windows — a copied key file is useless to another user/machine), and a MAC-protected file anchor plus a pluggable external monotonic counter record cursor maxima from local burns and peer-witnessed ACK checkpoints. On Windows the counter lives in the registry (`HKCU\Software\schat\counters\<ns>`), outside every token file: tests prove load is rejected even after directory + anchor + key are all rolled back together. Residual: a same-user attacker who deletes the registry counter namespace defeats that layer (the peer's cursor still rejects reused segments); a hardware secure-element counter remains the strongest form. |
| **Entropy source failure** | If `os.urandom` (hence the OS RNG underneath) is backdoored or broken *on both sides*, pools are predictable. Real ceremonies add independent hardware entropy sources and XOR contributions from multiple devices/vendors. |
| **Insider/group-member leakage** | Any recipient can photograph or forward plaintext. Cryptography cannot fix the analog hole. Mitigations are social/operational: small vetted groups, need-to-know compartmentalisation, watermarking, split-knowledge for critical secrets. |
| **Availability** | A peer (or a MITM causing burns? no — see below) can exhaust pools by sending many valid messages; network attackers can drop traffic forcing gap-burns. Pool exhaustion forces renewal/re-ceremony. Note a *third party* cannot burn segments: envelopes must MAC-verify under pool keys to burn anything. |
| **Implementation bugs** | Python implementation bugs, side channels (timing, memory disclosure), and OS vulnerabilities are in scope for a prototype. Keep the trusted base small; audit `crypto.py`, `pool.py`, `protocol.py` first. |
| **Finite entropy stockpile** | Renewal spends pre-shared reserve (entropy conservation). Protection is finite: when message + reserve pools are spent, a physical ceremony is mandatory. There is no silent downgrade path. |
| **Forward secrecy caveats** | Consumed segments are zeroed, so later seizure of *geometry* cannot decrypt already-burned messages — but unused segments in a seized token *do* decrypt future traffic until pools are revoked. Revoke fast on suspected loss. |

## On "unbreakable"

The phrase is only meaningful per-layer. schat's content layer reduces to
Shannon's conditions, which are checkable: uniform keys, length ≥ message,
never reused, kept secret. Everything around it — ceremony honesty, RNG
hardware, endpoint integrity, human behaviour, Tor's metadata resistance —
remains an engineering and operational assumption. Any system claiming
absolute unbreakability is misdescribing at least one of those layers.

## Roadmap

Done in 1.0.0: desktop application, file chunking over multiple segments
with per-chunk MACs, Tor daemon management (torrc generation/process
control), single-writer token lock.  Real-Tor behaviour is covered by
`scripts/onion_e2e.py` (two bundled-tor hidden services exchanging text,
a file, and a reply solely over `.onion`); metadata resistance of Tor
itself is of course bounded by Tor's own limits noted above.

Still open:

- Hardware-token pool storage with internal XOR + monotonic counter
  (file pools with a writer lock remain the rollback-sensitive part).
- Constant-rate cover traffic on long-lived node connections.
- Revocation protocol messages and multi-device support.
- Formal verification of the pool consumption state machine.
- Independent security audit and signed releases.
