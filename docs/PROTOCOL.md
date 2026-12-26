# Protocol

## Pools and strides

A *pool* is a file of `total_blocks` strides. One stride is

```
stride = block_size bytes (encryption pad) || 32 bytes (MAC key: r || s)
```

Every envelope consumes exactly one stride from the sender's outgoing pool
and the same-index stride from the receiver's incoming pool. Pool instance
IDs are 16 random bytes (hex) agreed during the handshake and stored
identically by both tokens.

Two kinds exist per direction: `msg` (everyday traffic) and `renew`
(reserve spent only by renewal handshakes). The reserve exists because
transferring fresh shared entropy under OTP costs as many reserve bytes as
entropy transferred — renewal stockpile is finite by construction.

## Envelope

JSON object, carried in a length-prefixed frame:

| Field | Meaning |
|---|---|
| `v` | protocol version, currently `1` |
| `type` | `msg`, `renew`, or `renew_done` |
| `msg_id` | 16 random bytes hex; doubles as inbox filename |
| `pool_id` | shared pool instance id the segment belongs to |
| `sender` | sender device id (32 hex) |
| `index` | segment index inside the pool |
| `block_size` | agreed block size for this pool |
| `tag` | Carter–Wegman tag hex (16 bytes) |
| `ct` | base64 ciphertext, exactly `block_size` bytes |

Plaintext encoding inside the block: `>I length || payload || random pad`
to `block_size`. Payload capacity is `block_size − 4` bytes.

## Cryptography

### Confidentiality — Vernam cipher

`ct = padded_plaintext XOR pad` with a fresh, uniform, never-reused pad of
the same length. Under those conditions the ciphertext is statistically
independent of the plaintext (Shannon). Padding hides the exact length;
the visible leak is the block-size class.

### Authenticity — Carter–Wegman one-time MAC

Over the Mersenne prime \(p = 2^{127}-1\), with one-time key \((r, s)\) drawn
from the same stride:

```
msg'   = len(data) (8B LE) || data, split into 16-byte limbs m_i
acc    = 0;  for each limb: acc = (acc + m_i) * r mod p
tag    = (acc + s) mod p        (16 bytes LE)
data   = canonical_header || ciphertext
```

`r = 0` is remapped to 1. Verification is constant-time. Reusing an
\((r, s)\) pair would break authenticity — segments are single-use, so this
cannot happen unless the pool itself is rolled back (see
[THREAT_MODEL.md](THREAT_MODEL.md)).

## Consumption semantics (the safety-critical part)

**Sender.** Take the next stride, copy pad+MAC key out, advance and persist
the cursor (atomic JSON replace + fsync), zero the segment in memory and on
disk, *then* encrypt and send. A crash between persist and send wastes one
segment; it can never reuse one.

**Receiver.** Look up the pool by `pool_id`; require direction `in` and
counterparty == `sender`; reject `index < cursor` as a replay; read a copy
of segment `index`; verify the MAC over header‖ciphertext; **only then**
burn everything up to and including `index` (this also burns any gap left
by lost messages) and decrypt.

**Checkpoints.** Every cursor advance updates a hash-chain head in the
pool state (`SHA256(prev_head ‖ pool_id ‖ cursor ‖ fingerprint)`) and is
recorded in the token's external anchor (sibling file outside the token
directory, HMAC-protected). Delivery ACKs carry the receiver's checkpoint
for the pool just burned; the sender records it as a peer witness. On load,
any pool behind its anchored maximum (local or witnessed) is refused —
see `anchor.py`. Pool files themselves are encrypted at rest under the
token master key (sibling `.schatkey` file).

Failure behaviour:

| Situation | Result |
|---|---|
| Replay of a delivered envelope | rejected (`ReplayError`), nothing burned |
| Corrupted/forged envelope | MAC fails, nothing burned, node drops the connection |
| Lost message (gap) | next valid envelope burns the gap and decrypts |
| Sender crash after burning | segment lost; receiver gap-burns on next message |
| Pool exhausted | `PoolExhaustedError`; run renewal or a new ceremony |

## Framing and transport

Frames are `>I length || payload`, payload being JSON padded with trailing
spaces to a multiple of 1024 bytes (coarse length bucketing). Maximum frame
64 MiB. Direct mode is plain TCP to `host:port`. Tor mode is SOCKS5
(no-auth, domain address type for `.onion`) to a system Tor daemon —
see [TOR.md](TOR.md).

The node acknowledges each delivered `msg` envelope with
`{"ack": msg_id}` on the same connection; senders wait for it, so delivery
confirmation is synchronous.

## Renewal messages

Renewal reuses the same envelope machinery with `kind=renew` pools.
Payloads are tagged with a single byte:

| Tag | Name | Direction | Body |
|---|---|---|---|
| 1 | HELLO | initiator → responder | fragmented JSON: `total_len(4B) ‖ fragment` … |
| 2 | ACK | responder → initiator | JSON `{status, transfer_len}` |
| 3 | DATA | both ways | raw contribution chunk (≤ block−5 bytes) |
| 4 | DONE | responder → initiator | `OK`, sent under the *new* `msg` pool, `type=renew_done` |

HELLO carries the new parameters (`block_size`, `msg_blocks`) and the new
pool instance IDs chosen by the initiator. DATA streams are exactly
`2 × msg_len` bytes per direction (contributions for both directional
pools). On receipt of all DATA, each side XORs contributions section-wise,
installs the new pools, and — responder first (before DONE), initiator
after verifying DONE — swaps registry pointers and destroys the old
message pools.
