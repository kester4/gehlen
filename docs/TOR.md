# Running schat over Tor

schat nodes serve on loopback TCP only (enforced in code). Tor is the
publication and transport layer in front of that socket:

```
peer ──SOCKS5──▶ local tor ──Tor network──▶ peer's tor ──127.0.0.1:7777──▶ schat serve
```

## Bundled tor binary

```bash
python scripts/fetch_tor.py   # official Tor Expert Bundle -> tools/tor/
```

`tor_manager.find_tor_executable()` prefers this bundled copy (system
PATH, Tor Browser installs, then well-known locations), and packaged
builds made afterwards include it (`scripts/build_app.py` passes
`--add-data tools/tor`).  `tools/tor/` is git-ignored; fetch it per
release environment and rebuild to ship a self-contained application.

## Verified end-to-end over .onion

`scripts/onion_e2e.py` runs two real tor daemons with two hidden
services, performs a CLI ceremony between two application instances, wires
peer addresses *only* as `.onion` addresses, and exchanges a text message,
a 5 KB file (verified by SHA-256 at the receiver), and a reply — all over
Tor.  It prints `ONION E2E: PASS` and exits 0 on success:

```bash
python scripts/fetch_tor.py
python scripts/onion_e2e.py            # ~30-60 s once tor bootstraps
SCHAT_ONION_E2E=1 python -m unittest tests.test_onion_e2e_script
```

Verified run (Tor 0.4.9.18 bundle, Windows): both hidden services
published, SAS codes matched (`23895111`), text/file/reply delivered with
matching file SHA-256, `ONION E2E: PASS`.

## Automated setup (application)

The desktop app and CLI can generate the configuration for you:

```bash
schat torrc --data-dir ./tor-data --hidden-dir ./tor-hidden --output torrc.schat
schat tor-onion --hidden-dir ./tor-hidden     # after tor has published it
schat tor-check --socks 127.0.0.1:9050        # is the SOCKS listener up?
```

In the GUI, *Start Tor* writes `<token>/torrc.schat`, launches a found
`tor` binary, waits for the hidden-service hostname, and shows your onion
address in the status line. If no tor binary is found, install one (next
section) or run Tor manually with the generated torrc.

## 1. Install a standalone Tor daemon

You need a `tor` process listening on SOCKS — **Tor Browser does not
count**: its proxy is for the browser itself and does not offer a general
9050 listener to other applications.

- Linux: `apt install tor` (or your distro's package).
- Windows: use the Tor Expert Bundle / `tor.exe` from the Tor Project, or
  run Tor in a VM/container and expose its SOCKS port to the host on
  loopback only.
- macOS: `brew install tor`.

## 2. Hidden service for your node

Add to `torrc` (paths are examples):

```torrc
SocksPort 127.0.0.1:9050
HiddenServiceDir /var/lib/tor/schat/
HiddenServicePort 7777 127.0.0.1:7777
```

Start your node and Tor:

```bash
schat serve --dir token-bob --listen 127.0.0.1:7777
tor -f torrc
```

Your onion address appears in `$HiddenServiceDir/hostname`
(56 characters + `.onion`, v3). schat can validate it:
`schat.transport.validate_onion_address` rejects bad checksums/versions.

## 3. Tell peers where to reach you

```bash
# on Bob's side, hand Alice the address out of band (in person is best):
cat /var/lib/tor/schat/hostname
# e.g. abcdef....onion

# on Alice's side:
schat address --dir token-alice --peer Bob --value abcdef....onion:7777
```

## 4. Send through Tor

```bash
schat send       --dir token-alice --peer Bob --message "hello" --socks 127.0.0.1:9050
schat group-send --dir token-alice --message "hi all"          --socks 127.0.0.1:9050
schat renew      --dir token-alice --peer Bob                  --socks 127.0.0.1:9050
```

With `--socks`, the destination hostname (including `.onion`) is sent to
the proxy using SOCKS5 domain addressing, so resolution happens inside Tor
and your ISP/DNS never sees it.

## Notes and limits

- Hidden-service reachability can take a minute after Tor starts; retry.
- Direct (non-Tor) mode still exists for localhost/LAN testing:
  `--value 127.0.0.1:7778` without `--socks`. Do not expose `schat serve`
  on a clearnet interface — the code refuses non-loopback binds.
- Tor hides IP addresses and destination from the local network, but a
  *global* observer can still correlate timing/volume (see
  [THREAT_MODEL.md](THREAT_MODEL.md)). schat pads envelopes to fixed block
  sizes, but 0.1.0 has no constant-rate cover traffic.
- Onion addresses are self-certifying (v3 checksum + ed25519 identity
  inside Tor's own handshake); schat validates format/checksum before
  dialing so typos fail locally instead of burning pool segments on a
  bogus connection.
