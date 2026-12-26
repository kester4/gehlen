# Architecture

## Design lineage

schat follows the topology of [Cwtch](https://cwtch.im) — onion-service
identities, peer-to-peer delivery, no accounts, no central registry, small
groups — but is an independent, clean-room implementation in pure Python
(standard library only). Cwtch itself is Go, built on the Bramble protocol
with Tor hidden services integrated and computational AEAD (X25519 +
XSalsa20-Poly1305 style handshakes). schat instead isolates the one-time-pad
layer so it can be audited and tested without link crypto, and it does not
reuse Cwtch code. Where Cwtch relies on computationally secure encryption,
schat's *content* layer is information-theoretic; the price is pre-shared
entropy, single-use pools, fixed-size blocks, and small groups.

## Layers

```
┌──────────────────────────────────────────────────────────────┐
│ GUI (gui.py) + CLI (cli.py)                                  │
│   init · ceremony wizard · serve · send · group-send · files │
│   inbox/history · status · peers · address · renew · torrc   │
├──────────────────────────────────────────────────────────────┤
│ Node (node.py)                                               │
│   serve loop (loopback TCP, thread per connection)           │
│   pairwise send · group fan-out (one envelope per peer)      │
├──────────────────────────────┬───────────────────────────────┤
│ Protocol (protocol.py)       │ Renewal (renewal.py)          │
│   envelopes, Vernam+MAC,     │   reserve-funded pool swap    │
│   replay/gap semantics       │   over the same envelopes     │
├──────────────────────────────┴───────────────────────────────┤
│ Ceremony (ceremony.py)                                       │
│   SAS confirmation · commit–reveal · XOR combining · test    │
├──────────────────────────────────────────────────────────────┤
│ Token (token.py) + Pools (pool.py)                           │
│   identity.json · peers.json · pools/*.pool + *.json         │
│   monotonic cursors, burn-before-send, zeroing               │
├──────────────────────────────────────────────────────────────┤
│ Crypto (crypto.py)                                           │
│   XOR pad · block codec · Carter–Wegman one-time MAC         │
├──────────────────────────────────────────────────────────────┤
│ Transport (transport.py) + Tor manager (tor_manager.py)      │
│   length-prefixed JSON frames · direct TCP · SOCKS5 → Tor    │
│   tor discovery · torrc generation · daemon process · onion  │
└──────────────────────────────────────────────────────────────┘
```

## Token directory

```
<token>/
  identity.json     {"device_id": "<32 hex>", "name": "Alice"}
  peers.json        peer_id -> {name, address, group,
                                out_msg_pool_id, in_msg_pool_id,
                                out_renew_pool_id, in_renew_pool_id}
  pools/
    <pool_id>.pool  ENCRYPTED one-time pad bytes (stride = block + 32;
                    HMAC-keystream + MAC under the token master key)
    <pool_id>.json  {direction, kind, block_size, total_blocks,
                     cursor_blocks, fingerprint, peer_id, checkpoint_head}
  inbox/
    <msg_id>.json   decrypted messages (server side)
<token>.schatkey    sibling of the directory: 32-byte master key
<token>.anchor.json sibling of the directory: external monotonic cursor
                    anchor (maxima from local burns + peer-witnessed ACK
                    checkpoints, MAC-protected) — anti-rollback, see
                    anchor.py / docs/THREAT_MODEL.md
```

Pool IDs are *shared instance identifiers* negotiated during the handshake:
both tokens store the same ID for the same logical pool, in different
directories. Direction (`in`/`out`) is owner-relative; kind is `msg` for everyday
traffic or `renew` (reserve stockpile).

## Message flow (1-to-1)

1. Sender token calls `encrypt_payload`: consumes (burns) the next `out_msg`
   stride — cursor persisted *before* the bytes leave the pool — pads the
   plaintext to the fixed block size, XORs, MACs header‖ciphertext.
2. Envelope goes over one TCP/Tor connection to the recipient's node.
3. Recipient decrypts: verifies the MAC against a *copy* of the segment,
   burns up to that index (gap-burning any lost segments), stores plaintext
   in the inbox, and returns `{"ack": msg_id}`.
4. Sender waits for the ACK; delivery failure is reported, and the burned
   segment is simply lost (sender must compose a fresh message).

## Group flow

There is no group key and no group server. `group-send` loops over group
peers and performs step 1–3 independently per recipient. Consequences:

- A compromise/leak of one pairwise pool affects only that relationship.
- Revoking a member only requires destroying that member's pools.
- Cost is O(N²) relationships: N=6 ⇒ 15 ceremonies / 30 directional pools.

## Renewal flow

See [KEY_CEREMONY.md](KEY_CEREMONY.md#automated-renewal). In short: the
`renew` reserve pools (pre-shared at the ceremony) pay for transferring
fresh contributions; both sides XOR them into new message pools; DONE is
sent under the new pools as a liveness proof; old message pools are zeroed
and deleted on both sides.

## Production hardening status

Implemented in 1.0.0: desktop GUI (`gui.py`) over the same core, inline
node server thread, file chunking over ordinary OTP envelopes, Tor
management (`tor_manager.py`: torrc generation, tor discovery, process
control, onion hostname), single-writer token lock
(`Token.locked()` — pid + heartbeat lock file with stale reclaim),
DPAPI-sealed master key and an external monotonic counter
(`counter.py`: registry-backed on Windows, pluggable in-memory/hardware
implementations behind one interface; `dpapi.py`), and
PyInstaller/zipapp packaging (`scripts/build_app.py`).

Still open (see [THREAT_MODEL.md](THREAT_MODEL.md)):

- move pools and the monotonic cursor into a secure element / hardware
  token that performs XOR internally and never exports pad bytes
  (the registry counter is OS-backed but same-user-deletable);
- compose/confirm plaintext on the token's own screen and button;
- add constant-rate cover traffic around always-on nodes;
- multi-device sync story and signed releases.
