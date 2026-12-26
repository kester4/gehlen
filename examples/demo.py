"""Runnable demo: three tokens, ceremonies, nodes, and a group message.

Run from the repository root (source layout, no install needed)::

    python examples/demo.py

With the package installed, ``python -m examples.demo`` is not used;
the demo works the same either way because it adds ``src/`` to sys.path
when needed.
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from schat.ceremony import CeremonyParams, run_ceremony_pair_in_memory  # noqa: E402
from schat.node import send_group_text, send_text_to_peer, serve_in_thread  # noqa: E402
from schat.renewal import renew_with_peer  # noqa: E402
from schat.token import Token  # noqa: E402


def main() -> int:
    tmp = tempfile.mkdtemp(prefix="schat-demo-")
    print(f"demo tokens under: {tmp}")
    params = CeremonyParams(block_size=1024, msg_blocks=64, renewals=2)

    alice = Token.create(Path(tmp) / "alice", "Alice")
    bob = Token.create(Path(tmp) / "bob", "Bob")
    carol = Token.create(Path(tmp) / "carol", "Carol")

    servers = []
    bob_server, bob_addr = serve_in_thread(bob, "127.0.0.1:0")
    carol_server, carol_addr = serve_in_thread(carol, "127.0.0.1:0")
    servers += [bob_server, carol_server]

    print("\n-- key ceremonies (in person, simulated in-process) --")
    run_ceremony_pair_in_memory(alice, bob, params=params)
    print("Alice <-> Bob pools installed")
    run_ceremony_pair_in_memory(alice, carol, params=params)
    print("Alice <-> Carol pools installed")

    alice.set_peer_address(bob.device_id, bob_addr)
    alice.set_peer_address(carol.device_id, carol_addr)

    print("\n-- Alice sends one group message (separately encrypted per peer) --")
    results = send_group_text(alice, "hello from Alice (demo)")
    for peer_id, msg_id in results.items():
        name = alice.peers[peer_id]["name"]
        print(f"  delivered copy for {name}: msg_id={msg_id}")

    print("\n-- inboxes --")
    for token in (bob, carol):
        for record in token.list_inbox():
            print(f"  {token.name}: {record.get('text')}")

    print("\n-- Alice renews her pools with Bob via the reserve --")
    renew_with_peer(alice, bob.device_id)
    print("  renewal DONE verified under fresh pools; old pools destroyed")
    send_text_to_peer(alice, bob.device_id, "post-renewal hello")
    print(f"  Bob inbox now: {[r.get('text') for r in bob.list_inbox()]}")

    for server in servers:
        server.shutdown()
        server.server_close()
    print("\ndemo OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
