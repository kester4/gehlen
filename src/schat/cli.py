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
from .node import (
    make_server,
    ping_peer,
    send_file_to_peer,
    send_group_text,
    send_revoke_to_peer,
    send_text_to_peer,
)
from .outbox import delete_outbox_item, enqueue_group_text, enqueue_text, flush_outbox, list_outbox
from .pool import ceremony_plan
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
    text = _message_text(args)
    msg_id = send_text_to_peer(
        token, entry["peer_id"], text, address=args.address, socks=args.socks, ttl_seconds=args.ttl
    )
    token.save_sent_message(entry["peer_id"], msg_id, text.encode("utf-8"), ttl_seconds=args.ttl)
    print(f"sent to {entry.get('name')} (msg_id={msg_id})")
    return 0


def _cmd_send_file(args) -> int:
    token = Token(args.dir)
    entry = token.get_peer(args.peer)
    result = send_file_to_peer(
        token,
        entry["peer_id"],
        args.path,
        address=args.address,
        socks=args.socks,
        progress=lambda done, total: print(f"file progress: {done}/{total}", flush=True),
    )
    token.save_sent_message(
        entry["peer_id"],
        result["msg_ids"][0],
        f"[file: {args.path}]".encode("utf-8"),
        kind="file",
        path=str(args.path),
    )
    print(f"file sent to {entry.get('name')} ({result['chunks']} chunks, transfer={result['transfer_id']})")
    if result.get("sha256") is None:
        print("warning: V1 file format used (block too small for SHA-256 digest)")
    return 0


def _cmd_group_send(args) -> int:
    token = Token(args.dir)
    text = _message_text(args)
    targets = [e["peer_id"] for e in (token.group_members(args.group) if args.group else token.group_peers())]
    results = send_group_text(token, text, socks=args.socks, group=args.group, ttl_seconds=args.ttl)
    names = {pid: token.peers[pid].get("name", pid[:8]) for pid in results}
    for peer_id, msg_id in results.items():
        token.save_sent_message(peer_id, msg_id, text.encode("utf-8"), ttl_seconds=args.ttl)
        print(f"sent to {names[peer_id]} (msg_id={msg_id})")
    for peer_id in targets:
        if peer_id not in results:
            enqueue_text(token, peer_id, text, ttl_seconds=args.ttl)
            print(f"queued for {token.peers[peer_id].get('name', peer_id[:8])}")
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


def _cmd_budget(args) -> int:
    token = Token(args.dir)
    peer_id = token.get_peer(args.peer)["peer_id"] if args.peer else None
    print(json.dumps(token.pool_budget(peer_id), indent=2, ensure_ascii=False))
    return 0


def _cmd_ceremony_plan(args) -> int:
    plan = ceremony_plan(args.block_size, args.messages_per_day, args.days, renewals=args.renewals)
    print(json.dumps(plan, indent=2))
    return 0


def _cmd_ping(args) -> int:
    token = Token(args.dir)
    entry = token.get_peer(args.peer)
    print(json.dumps(ping_peer(token, entry["peer_id"], address=args.address, socks=args.socks), indent=2))
    return 0


def _cmd_revoke(args) -> int:
    token = Token(args.dir)
    entry = token.get_peer(args.peer)
    send_revoke_to_peer(token, entry["peer_id"], address=args.address, socks=args.socks)
    token.remove_peer(entry["peer_id"])
    print(f"revoked {entry.get('name')}")
    return 0


def _cmd_outbox(args) -> int:
    token = Token(args.dir)
    if args.action == "list":
        for item in list_outbox(token, status=args.status):
            print(f"{item['id']} {item['status']} attempts={item['attempts']} peer={item['peer_id'][:8]} text={item['text']!r} error={item.get('error')}")
        return 0
    if args.action == "enqueue":
        if args.peer:
            entry = token.get_peer(args.peer)
            item = enqueue_text(token, entry["peer_id"], _message_text(args), ttl_seconds=args.ttl)
            print(f"queued {item['id']} for {entry.get('name')}")
        else:
            items = enqueue_group_text(token, _message_text(args), group=args.group, ttl_seconds=args.ttl)
            print(f"queued {len(items)} group message(s)")
        return 0
    if args.action == "flush":
        results = flush_outbox(token, socks=args.socks)
        for item in results.values():
            print(f"{item['id']} {item['status']} msg_id={item.get('msg_id')} error={item.get('error')}")
        return 0 if all(i["status"] == "acked" for i in results.values()) else 1
    if args.action == "delete":
        if not args.item_id:
            raise SchatError("--item-id is required for outbox delete")
        print(f"deleted={delete_outbox_item(token, args.item_id)}")
        return 0
    raise SchatError(f"unknown outbox action {args.action}")


def _cmd_groups(args) -> int:
    token = Token(args.dir)
    if args.action == "list":
        for group in token.list_groups():
            print(f"{group['name']}: {len(group['peer_ids'])} member(s)")
        return 0
    if args.action == "create":
        if not args.name:
            raise SchatError("--name is required for groups create")
        peer_ids = []
        for selector in args.peers:
            peer_ids.append(token.get_peer(selector)["peer_id"])
        group = token.create_group(args.name, peer_ids)
        print(f"created group {group['name']} with {len(group['peer_ids'])} member(s)")
        return 0
    if args.action in ("add", "remove"):
        if not args.name or not args.peer:
            raise SchatError("--name and --peer are required")
        entry = token.get_peer(args.peer)
        if args.action == "add":
            token.add_peer_to_group(args.name, entry["peer_id"])
            print(f"added {entry.get('name')} to {args.name}")
        else:
            token.remove_peer_from_group(args.name, entry["peer_id"])
            print(f"removed {entry.get('name')} from {args.name}")
        return 0
    if args.action == "delete":
        if not args.name:
            raise SchatError("--name is required for groups delete")
        token.delete_group(args.name)
        print(f"deleted group {args.name}")
        return 0
    raise SchatError(f"unknown groups action {args.action}")


def _cmd_devices(args) -> int:
    token = Token(args.dir)
    if args.action == "list":
        for device in token.list_devices():
            print(f"{device['alias']}: {device['device_id']}")
        return 0
    if args.action == "register":
        if not args.alias or not args.device_id:
            raise SchatError("--alias and --device-id are required for devices register")
        token.register_device(args.alias, args.device_id)
        print(f"registered {args.alias} -> {args.device_id}")
        return 0
    raise SchatError(f"unknown devices action {args.action}")


def _cmd_history(args) -> int:
    token = Token(args.dir)
    peer_id = token.get_peer(args.peer)["peer_id"] if args.peer else None
    if args.action == "search":
        if not args.query:
            raise SchatError("--query is required for history search")
        for item in token.search_history(args.query, peer_id):
            print(f"[{item['ts']}] {item['direction']} {item['peer_id'][:8]} {item['text']}")
        return 0
    if args.action == "pin":
        if not args.msg_id:
            raise SchatError("--msg-id is required for history pin")
        token.set_message_meta(args.msg_id, pinned=not args.unpin)
        print(f"pinned={not args.unpin} msg_id={args.msg_id}")
        return 0
    if args.action == "delete":
        if not args.msg_id:
            raise SchatError("--msg-id is required for history delete")
        print(f"deleted={token.delete_message(args.msg_id)}")
        return 0
    if args.action == "ttl":
        if not args.msg_id or args.seconds is None:
            raise SchatError("--msg-id and --seconds are required for history ttl")
        token.set_message_meta(args.msg_id, ttl_seconds=args.seconds)
        print(f"ttl set for {args.msg_id}: {args.seconds}s (local copy only)")
        return 0
    if args.action == "purge":
        print(f"purged {len(token.purge_expired())} expired message(s)")
        return 0
    if args.action == "unread":
        print(json.dumps(token.unread_counts(), indent=2))
        return 0
    if args.action == "mark-read":
        if not args.peer:
            raise SchatError("--peer is required for history mark-read")
        token.mark_peer_read(peer_id)
        print(f"marked {args.peer} as read")
        return 0
    raise SchatError(f"unknown history action {args.action}")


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
    p.add_argument("--ttl", type=float, default=None, help="local disappearing-message TTL in seconds")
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
    p.add_argument("--group", default=None, help="named group to send to (default: all group-flagged peers)")
    p.add_argument("--ttl", type=float, default=None, help="local disappearing-message TTL in seconds")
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

    p = sub.add_parser("budget", help="show remaining pool budget per peer (JSON)")
    p.add_argument("--dir", required=True)
    p.add_argument("--peer", default=None)
    p.set_defaults(func=_cmd_budget)

    p = sub.add_parser("ceremony-plan", help="suggest ceremony sizing for a traffic forecast")
    p.add_argument("--block-size", type=int, default=4096)
    p.add_argument("--messages-per-day", type=int, required=True)
    p.add_argument("--days", type=int, required=True)
    p.add_argument("--renewals", type=int, default=2)
    p.set_defaults(func=_cmd_ceremony_plan)

    p = sub.add_parser("ping", help="probe a peer's node")
    p.add_argument("--dir", required=True)
    p.add_argument("--peer", required=True)
    p.add_argument("--address", default=None)
    p.add_argument("--socks", default=None)
    p.set_defaults(func=_cmd_ping)

    p = sub.add_parser("revoke", help="revoke a peer (ask it to destroy its pools, then remove locally)")
    p.add_argument("--dir", required=True)
    p.add_argument("--peer", required=True)
    p.add_argument("--address", default=None)
    p.add_argument("--socks", default=None)
    p.set_defaults(func=_cmd_revoke)

    p = sub.add_parser("outbox", help="persistent queue for failed text deliveries")
    p.add_argument("--dir", required=True)
    p.add_argument("action", choices=["list", "enqueue", "flush", "delete"])
    p.add_argument("--status", default=None)
    p.add_argument("--peer", default=None)
    p.add_argument("--group", default=None)
    p.add_argument("--message", default="")
    p.add_argument("--message-file", default=None)
    p.add_argument("--ttl", type=float, default=None)
    p.add_argument("--socks", default=None)
    p.add_argument("--item-id", default=None)
    p.set_defaults(func=_cmd_outbox)

    p = sub.add_parser("groups", help="named groups")
    p.add_argument("--dir", required=True)
    p.add_argument("action", choices=["list", "create", "add", "remove", "delete"])
    p.add_argument("--name", default=None)
    p.add_argument("--peers", nargs="*", default=[])
    p.add_argument("--peer", default=None)
    p.set_defaults(func=_cmd_groups)

    p = sub.add_parser("devices", help="multi-device alias registry (bookkeeping)")
    p.add_argument("--dir", required=True)
    p.add_argument("action", choices=["list", "register"])
    p.add_argument("--alias", default=None)
    p.add_argument("--device-id", default=None)
    p.set_defaults(func=_cmd_devices)

    p = sub.add_parser("history", help="search, pin, delete, TTL and unread state")
    p.add_argument("--dir", required=True)
    p.add_argument("action", choices=["search", "pin", "delete", "ttl", "purge", "unread", "mark-read"])
    p.add_argument("--peer", default=None)
    p.add_argument("--query", default="")
    p.add_argument("--msg-id", default=None)
    p.add_argument("--seconds", type=float, default=None)
    p.add_argument("--unpin", action="store_true")
    p.set_defaults(func=_cmd_history)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except SchatError as exc:
        print(f"schat: error: {exc}", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"schat: invalid argument: {exc}", file=sys.stderr)
        return 1
    except (ConnectionError, OSError) as exc:
        print(f"schat: transport error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
