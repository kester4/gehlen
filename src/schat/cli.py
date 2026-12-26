"""Command line interface.

Typical local (direct TCP) ceremony + chat::

    schat init --dir token-alice --name Alice
    schat init --dir token-bob --name Bob
    schat ceremony-host  --dir token-alice --port 7801 &
    schat ceremony-guest --dir token-bob --host 127.0.0.1 --port 7801
    schat serve --dir token-bob --listen 127.0.0.1:7778 &
    schat address --dir token-alice --peer Bob --value 127.0.0.1:7778
    schat send --dir token-alice --peer Bob --message "hello"

Tor deployment adds ``schat serve`` behind a hidden service and
``--socks 127.0.0.1:9050`` on send/group-send/renew (docs/TOR.md).
"""

from __future__ import annotations

import argparse
import json
import sys
import time

from . import __version__
from .ceremony import CeremonyParams, TcpChannel, run_ceremony, tcp_listen
from .errors import SchatError
from .node import make_server, send_file_to_peer, send_group_text, send_text_to_peer
from .renewal import renew_with_peer
from .token import Token
from .tor_manager import TorConfig, check_socks_listening, read_onion_address
from .transport import connect_direct


def _confirm_cli(sas: str) -> bool:
    print("\n=== CONFIRM THIS CEREMONY ===", flush=True)
    print(f"  SAS code on this token:  {sas[:4]} {sas[4:]}", flush=True)
    print("  Compare it with the code shown on the OTHER token.", flush=True)
    answer = input("  Type the code from the other token to confirm: ").strip().replace(" ", "")
    return answer == sas


def _cmd_init(args) -> int:
    token = Token.create(args.dir, args.name)
    print(f"token created at {args.dir}")
    print(f"  device_id : {token.device_id}")
    print(f"  name      : {token.name}")
    return 0


def _cmd_status(args) -> int:
    token = Token(args.dir)
    print(json.dumps(token.status(), indent=2, ensure_ascii=False))
    return 0


def _cmd_peers(args) -> int:
    token = Token(args.dir)
    if not token.peers:
        print("(no peers yet — run a key ceremony)")
        return 0
    for entry in sorted(token.peers.values(), key=lambda e: e.get("name", "")):
        print(
            f"{entry.get('name')}  id={entry['peer_id']}  "
            f"address={entry.get('address')}  group={entry.get('group', True)}"
        )
    return 0


def _cmd_address(args) -> int:
    token = Token(args.dir)
    entry = token.set_peer_address(args.peer, args.value)
    print(f"{entry.get('name')} address set to {args.value}")
    return 0


def _ceremony_params(args) -> CeremonyParams:
    return CeremonyParams(
        block_size=args.block_size, msg_blocks=args.blocks, renewals=args.renewals
    )


def _cmd_ceremony_host(args) -> int:
    token = Token(args.dir)
    params = _ceremony_params(args)
    listener = tcp_listen(args.listen_host, args.port)
    print(f"waiting for guest on {args.listen_host}:{args.port} ...", flush=True)
    listener.settimeout(args.timeout)
    conn, _ = listener.accept()
    listener.close()
    with conn:
        result = run_ceremony(
            TcpChannel(conn),
            token,
            is_host=True,
            confirm=_confirm_cli,
            params=params,
            peer_address=args.peer_address,
        )
    print(f"ceremony complete with peer {result['peer_id']}")
    return 0


def _cmd_ceremony_guest(args) -> int:
    token = Token(args.dir)
    print(f"connecting to ceremony host {args.host}:{args.port} ...", flush=True)
    # The host may not be listening yet (started second): retry instead of
    # failing instantly on connection-refused.
    deadline = time.time() + args.timeout
    while True:
        try:
            conn = connect_direct(f"{args.host}:{args.port}", timeout=5)
            break
        except OSError:
            if time.time() >= deadline:
                raise
            time.sleep(0.5)
    with conn:
        result = run_ceremony(
            TcpChannel(conn),
            token,
            is_host=False,
            confirm=_confirm_cli,
            peer_address=args.peer_address,
        )
    print(f"ceremony complete with peer {result['peer_id']}")
    return 0


def _cmd_serve(args) -> int:
    token = Token(args.dir)
    with token.locked():
        server = make_server(token, args.listen)
        host, port = server.server_address[:2]
        print(f"[schat] {token.name} serving on {host}:{port} (Ctrl+C to stop)", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.shutdown()
            server.server_close()
    return 0


def _cmd_gui(args) -> int:
    from .gui import main as gui_main

    return gui_main([args.dir] if args.dir else [])


def _cmd_torrc(args) -> int:
    cfg = TorConfig(
        data_dir=args.data_dir,
        hidden_service_dir=args.hidden_dir,
        socks_port=args.socks_port,
        hidden_port=args.hidden_port,
        target_host=args.target_host,
        target_port=args.target_port,
    )
    path = cfg.write_torrc(args.output)
    print(f"torrc written to {path}")
    print(cfg.render())
    return 0


def _cmd_tor_onion(args) -> int:
    addr = read_onion_address(args.hidden_dir)
    if addr is None:
        raise SchatError(f"no hostname found in {args.hidden_dir} (is Tor running with this hidden service?)")
    print(addr)
    return 0


def _cmd_tor_check(args) -> int:
    ok = check_socks_listening(args.socks)
    print(f"{args.socks}: {'reachable' if ok else 'unreachable'}")
    return 0 if ok else 1


def _message_text(args) -> str:
    if args.message_file:
        with open(args.message_file, "r", encoding="utf-8") as fh:
            return fh.read()
    return args.message


def _cmd_send(args) -> int:
    token = Token(args.dir)
    entry = token.get_peer(args.peer)
    msg_id = send_text_to_peer(
        token, entry["peer_id"], _message_text(args), address=args.address, socks=args.socks
    )
    print(f"sent to {entry.get('name')} (msg_id={msg_id})")
    return 0


def _cmd_send_file(args) -> int:
    token = Token(args.dir)
    entry = token.get_peer(args.peer)
    result = send_file_to_peer(
        token, entry["peer_id"], args.path, address=args.address, socks=args.socks
    )
    token.save_sent_message(
        entry["peer_id"],
        result["msg_ids"][0],
        f"[file: {args.path}]".encode("utf-8"),
        kind="file",
        path=str(args.path),
    )
    print(f"file sent to {entry.get('name')} ({result['chunks']} chunks, transfer={result['transfer_id']})")
    return 0


def _cmd_group_send(args) -> int:
    token = Token(args.dir)
    results = send_group_text(token, _message_text(args), socks=args.socks)
    names = {pid: token.peers[pid].get("name", pid[:8]) for pid in results}
    for peer_id, msg_id in results.items():
        print(f"sent to {names[peer_id]} (msg_id={msg_id})")
    return 0


def _cmd_inbox(args) -> int:
    token = Token(args.dir)
    records = token.list_inbox()
    if args.peer:
        sender = token.get_peer(args.peer)["peer_id"]
        records = [r for r in records if r.get("sender") == sender]
    for record in records:
        body = record.get("text") or f"<binary {record.get('data_b64', '')[:24]}...>"
        print(f"[{record.get('received_at')}] {record.get('sender', '?')[:8]}... {body}")
    if not records:
        print("(inbox empty)")
    return 0


def _cmd_renew(args) -> int:
    token = Token(args.dir)
    entry = token.get_peer(args.peer)
    result = renew_with_peer(token, entry["peer_id"], address=args.address, socks=args.socks)
    print(f"pools renewed with {entry.get('name')}")
    print(json.dumps(result["pool_ids"], indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gehlen",
        description="Gehlen - Tor messenger with one-time-pad confidentiality",
    )
    parser.add_argument("--version", action="version", version=f"gehlen {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("init", help="create a new token directory")
    p.add_argument("--dir", required=True)
    p.add_argument("--name", required=True)
    p.set_defaults(func=_cmd_init)

    p = sub.add_parser("status", help="show token and pool status (JSON)")
    p.add_argument("--dir", required=True)
    p.set_defaults(func=_cmd_status)

    p = sub.add_parser("peers", help="list registered peers")
    p.add_argument("--dir", required=True)
    p.set_defaults(func=_cmd_peers)

    p = sub.add_parser("address", help="set a peer's node address (host:port or .onion:port)")
    p.add_argument("--dir", required=True)
    p.add_argument("--peer", required=True)
    p.add_argument("--value", required=True)
    p.set_defaults(func=_cmd_address)

    def _add_ceremony_args(p):
        p.add_argument("--dir", required=True)
        p.add_argument("--peer-address", default=None,
                       help="this peer's serve address, stored on the other token")
        p.add_argument("--timeout", type=float, default=300.0)

    p = sub.add_parser("ceremony-host", help="host a key ceremony (local TCP, in person)")
    _add_ceremony_args(p)
    p.add_argument("--listen-host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=7801)
    p.add_argument("--block-size", type=int, default=4096)
    p.add_argument("--blocks", type=int, default=128, help="message strides per direction")
    p.add_argument("--renewals", type=int, default=2, help="renewals covered by the reserve")
    p.set_defaults(func=_cmd_ceremony_host)

    p = sub.add_parser("ceremony-guest", help="join a key ceremony (local TCP, in person)")
    _add_ceremony_args(p)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=7801)
    p.set_defaults(func=_cmd_ceremony_guest)

    p = sub.add_parser("serve", help="run the node server for a token")
    p.add_argument("--dir", required=True)
    p.add_argument("--listen", default="127.0.0.1:7777")
    p.set_defaults(func=_cmd_serve)

    p = sub.add_parser("send", help="send a text message to one peer")
    p.add_argument("--dir", required=True)
    p.add_argument("--peer", required=True)
    p.add_argument("--message", default="")
    p.add_argument("--message-file", default=None)
    p.add_argument("--address", default=None, help="override peer address")
    p.add_argument("--socks", default=None, help="Tor SOCKS address, e.g. 127.0.0.1:9050")
    p.set_defaults(func=_cmd_send)

    p = sub.add_parser("send-file", help="send a file to one peer (chunked OTP envelopes)")
    p.add_argument("--dir", required=True)
    p.add_argument("--peer", required=True)
    p.add_argument("--path", required=True, help="local file to send")
    p.add_argument("--address", default=None, help="override peer address")
    p.add_argument("--socks", default=None, help="Tor SOCKS address, e.g. 127.0.0.1:9050")
    p.set_defaults(func=_cmd_send_file)

    p = sub.add_parser("group-send", help="send a text message to all group peers (separately encrypted)")
    p.add_argument("--dir", required=True)
    p.add_argument("--message", default="")
    p.add_argument("--message-file", default=None)
    p.add_argument("--socks", default=None, help="Tor SOCKS address, e.g. 127.0.0.1:9050")
    p.set_defaults(func=_cmd_group_send)

    p = sub.add_parser("inbox", help="list decrypted messages received by this token")
    p.add_argument("--dir", required=True)
    p.add_argument("--peer", default=None)
    p.set_defaults(func=_cmd_inbox)

    p = sub.add_parser("gui", help="launch the desktop application")
    p.add_argument("--dir", default=None, help="token directory to open on start")
    p.set_defaults(func=_cmd_gui)

    p = sub.add_parser("torrc", help="generate a torrc for SOCKS + hidden service")
    p.add_argument("--output", default="torrc.schat")
    p.add_argument("--data-dir", required=True)
    p.add_argument("--hidden-dir", required=True)
    p.add_argument("--socks-port", type=int, default=9050)
    p.add_argument("--hidden-port", type=int, default=7777)
    p.add_argument("--target-host", default="127.0.0.1")
    p.add_argument("--target-port", type=int, default=7777)
    p.set_defaults(func=_cmd_torrc)

    p = sub.add_parser("tor-onion", help="print our onion address from a hidden-service dir")
    p.add_argument("--hidden-dir", required=True)
    p.set_defaults(func=_cmd_tor_onion)

    p = sub.add_parser("tor-check", help="check whether a Tor SOCKS listener is reachable")
    p.add_argument("--socks", default="127.0.0.1:9050")
    p.set_defaults(func=_cmd_tor_check)

    p = sub.add_parser("renew", help="renew message pools with a peer using the reserve")
    p.add_argument("--dir", required=True)
    p.add_argument("--peer", required=True)
    p.add_argument("--address", default=None)
    p.add_argument("--socks", default=None, help="Tor SOCKS address, e.g. 127.0.0.1:9050")
    p.set_defaults(func=_cmd_renew)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except SchatError as exc:
        print(f"schat: error: {exc}", file=sys.stderr)
        return 1
    except (ConnectionError, OSError) as exc:
        print(f"schat: transport error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
