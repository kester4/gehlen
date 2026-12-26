"""schat desktop application (Tkinter, standard library only).

Launch with ``schat gui``, ``schat-gui``, or ``python -m schat.gui [token-dir]``.

The GUI is a thin shell over the same core used by the CLI: one token per
window, an in-process node server thread (loopback; publish it through Tor
with the Tor panel), pairwise/group sending with per-recipient OTP
encryption, file transfer, ceremony wizard with SAS confirmation, and pool
renewal.  All long operations run on worker threads; Tk widgets are only
touched from the main thread (via ``after``).
"""

from __future__ import annotations

import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog

from . import __version__
from .ceremony import CeremonyParams, TcpChannel, run_ceremony, tcp_listen
from .node import (
    ping_peer,
    send_file_to_peer,
    send_group_text,
    send_revoke_to_peer,
    send_text_to_peer,
    serve_in_thread,
)
from .outbox import enqueue_group_text, enqueue_text, flush_outbox
from .renewal import renew_with_peer
from .token import Token
from .tor_manager import TorProcess, find_tor_executable
from .transport import connect_direct

GROUP_ITEM = "★ Group (all members)"


class SchatApp:
    def __init__(self, root: tk.Tk, token_dir: str | None = None):
        self.root = root
        self.root.title(f"Gehlen {__version__}")
        self.root.configure(bg="#f7f6f3")
        self.root.geometry("1020x640")
        self.token: Token | None = None
        self._lock_cm = None
        self._server = None
        self._tor = TorProcess()
        self._selected_peer: str | None = None  # None = group/all view
        self._selected_group: str | None = None
        self._contact_rows: list[tuple[str, str | None]] = []
        self._last_conv_count = -1
        self._last_search_query = ""

        self.listen_var = tk.StringVar(value="127.0.0.1:7777")
        self.socks_var = tk.StringVar(value="127.0.0.1:9050")
        self.ttl_var = tk.StringVar(value="")
        self.search_var = tk.StringVar(value="")
        self.status_var = tk.StringVar(value="No token open. Create or open one to begin.")

        self._build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self.close)
        if token_dir:
            self._open_token(token_dir)
        self._poll_inbox()

    # -- layout -----------------------------------------------------------

    def _build_ui(self) -> None:
        """Minimal layout: slim header, contacts left, chat right, one
        status line.  Network/Tor settings live in one dialog (gear)."""
        bg = "#f7f6f3"
        header = tk.Frame(self.root, bg=bg)
        header.pack(side="top", fill="x", padx=14, pady=(10, 4))
        tk.Label(header, text="Gehlen", bg=bg, font=("TkDefaultFont", 15, "bold")).pack(side="left")
        tk.Label(header, text="one-time-pad messenger", bg=bg, fg="#8a877f").pack(side="left", padx=(8, 0))
        tk.Button(header, text="Settings", command=self._open_settings).pack(side="right")
        self.node_btn = tk.Button(header, text="Start node", command=self._toggle_node)
        self.node_btn.pack(side="right", padx=(0, 6))
        tk.Button(header, text="Open token", command=self._open_token_dialog).pack(side="right", padx=(0, 6))
        tk.Button(header, text="New token", command=self._new_token).pack(side="right", padx=(0, 6))

        body = tk.Frame(self.root, bg=bg)
        body.pack(side="top", fill="both", expand=True, padx=14, pady=4)

        left = tk.Frame(body, width=230, bg=bg)
        left.pack(side="left", fill="y")
        left.pack_propagate(False)
        self.contacts = tk.Listbox(left, height=18, relief="flat", highlightthickness=1,
                                   highlightbackground="#ddd8ce", bg="#ffffff")
        self.contacts.pack(fill="both", expand=True)
        self.contacts.bind("<<ListboxSelect>>", lambda _e: self._on_contact_selected())
        for label, cmd in [
            ("Ceremony — host…", lambda: self._ceremony_dialog(host=True)),
            ("Ceremony — join…", lambda: self._ceremony_dialog(host=False)),
            ("Renew pools", self._renew_selected),
            ("Peer address…", self._set_address_selected),
            ("Pool budget", self._show_budget),
            ("Flush outbox", self._flush_outbox_clicked),
            ("Ping peer", self._ping_selected),
            ("Revoke peer", self._revoke_selected),
        ]:
            tk.Button(left, text=label, command=cmd, relief="flat", bg=bg, anchor="w").pack(fill="x", pady=1)

        right = tk.Frame(body, bg=bg)
        right.pack(side="right", fill="both", expand=True, padx=(12, 0))
        self.chat_title = tk.Label(right, text="No conversation selected", bg=bg,
                                   font=("TkDefaultFont", 11, "bold"))
        self.chat_title.pack(anchor="w")
        search_row = tk.Frame(right, bg=bg)
        search_row.pack(fill="x", pady=(4, 0))
        tk.Entry(search_row, textvariable=self.search_var).pack(side="left", fill="x", expand=True)
        tk.Button(search_row, text="Search", command=lambda: self._refresh_conversation(force=True)).pack(side="left", padx=6)
        chat_frame = tk.Frame(right, bg=bg)
        chat_frame.pack(fill="both", expand=True, pady=6)
        self.chat = tk.Text(chat_frame, wrap="word", state="disabled", relief="flat",
                            highlightthickness=1, highlightbackground="#ddd8ce", bg="#ffffff", padx=8, pady=8)
        scroll = tk.Scrollbar(chat_frame, command=self.chat.yview)
        self.chat.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.chat.pack(side="left", fill="both", expand=True)

        send_row = tk.Frame(right, bg=bg)
        send_row.pack(fill="x")
        self.msg_entry = tk.Text(send_row, height=3, relief="flat", highlightthickness=1,
                                 highlightbackground="#ddd8ce", bg="#ffffff", padx=6, pady=4)
        self.msg_entry.pack(side="left", fill="x", expand=True)
        self.msg_entry.bind("<Control-Return>", lambda _e: self._send_clicked())
        tk.Button(send_row, text="Attach", command=self._attach_file).pack(side="left", padx=6)
        tk.Button(send_row, text="Send", command=self._send_clicked).pack(side="left")

        tk.Label(self.root, textvariable=self.status_var, bg=bg, fg="#8a877f",
                 wraplength=950, justify="left").pack(side="bottom", fill="x", padx=14, pady=(2, 8))

    def _open_settings(self) -> None:
        """All network settings in one quiet dialog."""
        dlg = tk.Toplevel(self.root)
        dlg.title("Settings")
        dlg.geometry("420x300")
        dlg.transient(self.root)
        pad = {"padx": 14, "pady": (10, 2)}
        tk.Label(dlg, text="Node listen address").pack(anchor="w", **pad)
        tk.Entry(dlg, textvariable=self.listen_var).pack(fill="x", padx=14)
        tk.Label(dlg, text="Tor SOCKS (empty = direct TCP)").pack(anchor="w", **pad)
        tk.Entry(dlg, textvariable=self.socks_var).pack(fill="x", padx=14)
        tk.Label(dlg, text="Disappearing-message TTL (seconds, empty = keep)").pack(anchor="w", **pad)
        tk.Entry(dlg, textvariable=self.ttl_var).pack(fill="x", padx=14)
        tk.Label(dlg, text="Tor").pack(anchor="w", **pad)
        row = tk.Frame(dlg)
        row.pack(fill="x", padx=14)
        tk.Button(row, text="Start Tor", command=self._start_tor).pack(side="left", expand=True, fill="x")
        tk.Button(row, text="Stop Tor", command=self._stop_tor).pack(side="left", expand=True, fill="x", padx=6)
        tor_exe = find_tor_executable()
        tk.Label(dlg, text=f"tor: {tor_exe or 'not found (docs/TOR.md)'}", fg="#8a877f",
                 wraplength=380, justify="left").pack(anchor="w", **pad)
        tk.Label(dlg, text="Publish the node via a Tor hidden service pointing at the listen address.",
                 fg="#8a877f", wraplength=380, justify="left").pack(anchor="w", **pad)
        tk.Button(dlg, text="Close", command=dlg.destroy).pack(pady=12)

    # -- token handling ---------------------------------------------------

    def _set_status(self, text: str) -> None:
        self.status_var.set(text)

    def _require_token(self) -> Token | None:
        if self.token is None:
            messagebox.showinfo("schat", "Open or create a token first.")
            return None
        return self.token

    def _release_lock(self) -> None:
        if self._lock_cm is not None:
            try:
                self._lock_cm.__exit__(None, None, None)
            except Exception:
                pass
            self._lock_cm = None

    def _open_token(self, directory: str) -> bool:
        try:
            self._stop_node(silent=True)
            self._release_lock()
            token = Token(Path(directory))
            self._lock_cm = token.locked()
            self._lock_cm.__enter__()
            self.token = token
        except Exception as exc:
            messagebox.showerror("schat", str(exc))
            return False
        self._refresh_contacts()
        self._set_status(f"Token {token.name} ({token.device_id[:8]}…) open at {directory}")
        self._refresh_conversation()
        return True

    def _open_token_dialog(self) -> None:
        directory = filedialog.askdirectory(title="Open schat token directory")
        if directory:
            self._open_token(directory)

    def _new_token(self) -> None:
        directory = filedialog.askdirectory(title="Choose location for NEW token directory")
        if not directory:
            return
        name = simpledialog.askstring("New token", "Display name for this token:")
        if not name:
            return
        try:
            Token.create(Path(directory) / name.strip().lower().replace(" ", "-"), name.strip())
        except Exception as exc:
            messagebox.showerror("schat", str(exc))
            return
        self._open_token(str(Path(directory) / name.strip().lower().replace(" ", "-")))

    def close(self) -> None:
        self._stop_node(silent=True)
        self._stop_tor(silent=True)
        self._release_lock()
        self.root.destroy()

    # -- contacts / conversation ------------------------------------------

    def _refresh_contacts(self) -> None:
        self._selected_peer = None
        self._selected_group = None
        self._last_conv_count = -1
        self.contacts.delete(0, "end")
        self._contact_rows = [("all", None)]
        self.contacts.insert("end", GROUP_ITEM)
        if self.token:
            for group in self.token.list_groups():
                self._contact_rows.append(("group", group["name"]))
                self.contacts.insert("end", f"★ {group['name']} ({len(group['peer_ids'])} members)")
            for entry in sorted(self.token.peers.values(), key=lambda e: e.get("name", "")):
                self._contact_rows.append(("peer", entry["peer_id"]))
                marker = "" if entry.get("group", True) else " (not in group)"
                self.contacts.insert("end", f"{entry.get('name')}  [{entry['peer_id'][:8]}]{marker}")
        if self.contacts.size():
            self.contacts.selection_set(0)

    def _peer_entries(self) -> list[dict]:
        if not self.token:
            return []
        return sorted(self.token.peers.values(), key=lambda e: e.get("name", ""))

    def _on_contact_selected(self) -> None:
        sel = self.contacts.curselection()
        if not sel or sel[0] >= len(self._contact_rows):
            return
        kind, value = self._contact_rows[sel[0]]
        self._selected_peer = None
        self._selected_group = None
        if kind == "all":
            self.chat_title.configure(text="Group conversation")
        elif kind == "group":
            self._selected_group = value
            self.chat_title.configure(text=f"Group: {value}")
        elif kind == "peer" and self.token and value in self.token.peers:
            self._selected_peer = value
            self.chat_title.configure(text=f"Chat with {self.token.peers[value].get('name')}")
            self.token.mark_peer_read(value)
        self._refresh_conversation(force=True)

    def _peer_name(self, peer_id: str) -> str:
        if self.token and peer_id in self.token.peers:
            return str(self.token.peers[peer_id].get("name", peer_id[:8]))
        return peer_id[:8]

    def _refresh_conversation(self, force: bool = False) -> None:
        if self.token is None:
            return
        if self._selected_peer is not None:
            items = self.token.conversation(self._selected_peer)
        elif self._selected_group:
            try:
                group_ids = {e["peer_id"] for e in self.token.group_members(self._selected_group)}
            except Exception:
                group_ids = set()
            items = [i for i in self.token.conversation() if i["peer_id"] in group_ids]
        else:
            group_ids = {e["peer_id"] for e in self.token.group_peers()}
            items = [i for i in self.token.conversation() if i["peer_id"] in group_ids]
        query = self.search_var.get().strip().casefold()
        if query:
            items = [i for i in items if query in str(i.get("text", "")).casefold()]
        if not force and len(items) == self._last_conv_count and query == self._last_search_query:
            return
        self._last_conv_count = len(items)
        self._last_search_query = query
        lines = []
        for item in items:
            who = "me" if item["direction"] == "out" else self._peer_name(item["peer_id"])
            when = str(item.get("ts", ""))[11:19]
            pin = "★ " if item.get("pinned") else ""
            lines.append(f"[{when}] {pin}{who}: {item.get('text', '')}")
        self.chat.configure(state="normal")
        self.chat.delete("1.0", "end")
        self.chat.insert("end", "\n".join(lines))
        self.chat.configure(state="disabled")
        self.chat.see("end")

    def _poll_inbox(self) -> None:
        try:
            if self.token is not None:
                try:
                    self.token.purge_expired()
                except Exception:
                    pass
            self._refresh_conversation()
        finally:
            self.root.after(1000, self._poll_inbox)

    # -- background helpers ------------------------------------------------

    def _run_bg(self, fn, done):
        def worker():
            try:
                result = fn()
            except Exception as exc:  # noqa: BLE001 - surfaced in UI
                self.root.after(0, lambda exc=exc: self._bg_error(exc))
            else:
                self.root.after(0, lambda: done(result))

        threading.Thread(target=worker, daemon=True).start()

    def _bg_error(self, exc: Exception) -> None:
        self._set_status(f"Error: {exc}")
        messagebox.showerror("schat", str(exc))

    def _socks(self) -> str | None:
        value = self.socks_var.get().strip()
        return value or None

    # -- node ---------------------------------------------------------------

    def _toggle_node(self) -> None:
        if self._server is not None:
            self._stop_node()
        else:
            self._start_node()

    def _start_node(self) -> None:
        token = self._require_token()
        if token is None:
            return
        try:
            server, address = serve_in_thread(token, self.listen_var.get().strip())
        except Exception as exc:
            self._bg_error(exc)
            return
        self._server = server
        self.node_btn.configure(text="Stop node")
        self._set_status(f"Node serving at {address} (publish via Tor hidden service → this address)")
        socks = self._socks()

        def _flush_done(results):
            acked = sum(1 for item in results.values() if item.get("status") == "acked")
            failed = sum(1 for item in results.values() if item.get("status") == "failed")
            self._set_status(f"Outbox flushed: {acked} acked, {failed} failed")

        self._run_bg(lambda: flush_outbox(token, socks=socks), _flush_done)

    def _stop_node(self, silent: bool = False) -> None:
        if self._server is None:
            return
        server, self._server = self._server, None
        self.node_btn.configure(text="Start node")

        def _shutdown():
            server.shutdown()
            server.server_close()

        threading.Thread(target=_shutdown, daemon=True).start()
        if not silent:
            self._set_status("Node stopped")

    # -- tor ----------------------------------------------------------------

    def _start_tor(self) -> None:
        socks = self._socks()
        listen = self.listen_var.get().strip()
        token_root = self.token.root if self.token else Path(".")

        def work():
            from .tor_manager import TorConfig, wait_for_onion_address

            cfg = TorConfig(
                data_dir=str(token_root / "tor-data"),
                hidden_service_dir=str(token_root / "tor-hidden"),
                socks_port=int(socks.rsplit(":", 1)[-1]) if socks else 9050,
                hidden_port=7777,
                target_port=int(listen.rsplit(":", 1)[-1]),
            )
            torrc = cfg.write_torrc(token_root / "torrc.schat")
            self._tor.start(torrc)
            return wait_for_onion_address(cfg.hidden_service_dir, timeout=120)

        self._run_bg(work, lambda addr: self._set_status(f"Tor onion address: {addr} (give this to your peers)"))

    def _stop_tor(self, silent: bool = False) -> None:
        was = self._tor.running
        self._tor.stop()
        if was and not silent:
            self._set_status("Tor stopped")

    # -- sending ------------------------------------------------------------

    def _ttl_seconds(self) -> float | None:
        value = self.ttl_var.get().strip()
        if not value:
            return None
        ttl = float(value)
        if ttl <= 0:
            raise ValueError("TTL must be positive")
        return ttl

    def _send_clicked(self) -> None:
        token = self._require_token()
        if token is None:
            return
        text = self.msg_entry.get("1.0", "end").strip()
        if not text:
            return
        try:
            ttl = self._ttl_seconds()
        except ValueError as exc:
            messagebox.showerror("schat", str(exc))
            return
        self.msg_entry.delete("1.0", "end")
        socks = self._socks()
        group_name = self._selected_group
        if self._selected_peer is None:
            def work():
                try:
                    targets = [e["peer_id"] for e in (token.group_members(group_name) if group_name else token.group_peers())]
                    results = send_group_text(token, text, socks=socks, group=group_name, ttl_seconds=ttl)
                except Exception:
                    enqueue_group_text(token, text, group=group_name, ttl_seconds=ttl)
                    return ("queued", 0, 0)
                for peer_id, msg_id in results.items():
                    token.save_sent_message(peer_id, msg_id, text.encode("utf-8"), ttl_seconds=ttl)
                missing = [pid for pid in targets if pid not in results]
                for peer_id in missing:
                    enqueue_text(token, peer_id, text, ttl_seconds=ttl)
                return ("partial" if missing else "sent", len(results), len(missing))

            def _done(r):
                self._set_status(f"Group message {r[0]} ({r[1]} peer(s), {r[2]} queued)")
                self._refresh_conversation(force=True)

            self._run_bg(work, _done)
        else:
            peer_id = self._selected_peer

            def work():
                try:
                    msg_id = send_text_to_peer(token, peer_id, text, socks=socks, ttl_seconds=ttl)
                except Exception:
                    enqueue_text(token, peer_id, text, ttl_seconds=ttl)
                    return "queued"
                token.save_sent_message(peer_id, msg_id, text.encode("utf-8"), ttl_seconds=ttl)
                return "sent"

            self._run_bg(work, lambda r: (self._set_status(f"Message {r}"), self._refresh_conversation(force=True)))

    def _attach_file(self) -> None:
        token = self._require_token()
        if token is None:
            return
        path = filedialog.askopenfilename(title="Choose file to send")
        if not path:
            return
        socks = self._socks()
        try:
            if self._selected_peer is not None:
                targets = [self._selected_peer]
            elif self._selected_group:
                targets = [e["peer_id"] for e in token.group_members(self._selected_group)]
            else:
                targets = [e["peer_id"] for e in token.group_peers()]
        except Exception as exc:
            messagebox.showerror("schat", str(exc))
            return
        if not targets:
            messagebox.showinfo("schat", "No peer selected for file transfer.")
            return

        def work():
            out = []
            failures = []
            for peer_id in targets:
                try:
                    result = send_file_to_peer(
                        token,
                        peer_id,
                        path,
                        socks=socks,
                        progress=lambda done, total: self.root.after(
                            0, lambda d=done, t=total: self._set_status(f"Sending file {d}/{t} chunks")
                        ),
                    )
                except Exception as exc:  # noqa: BLE001 - record and continue
                    failures.append((peer_id, str(exc)))
                    continue
                token.save_sent_message(
                    peer_id,
                    result["msg_ids"][0],
                    f"[file: {Path(path).name}]".encode("utf-8"),
                    kind="file",
                    path=str(path),
                )
                out.append((peer_id, result))
            return out, failures

        def _done(result):
            out, failures = result
            self._set_status(f"File sent to {len(out)} peer(s), {len(failures)} failed")
            self._refresh_conversation(force=True)

        self._run_bg(work, _done)

    def _renew_selected(self) -> None:
        token = self._require_token()
        if token is None or not self._selected_peer:
            if token is not None:
                messagebox.showinfo("schat", "Select a single peer to renew pools with.")
            return
        peer_id = self._selected_peer
        socks = self._socks()
        self._run_bg(
            lambda: renew_with_peer(token, peer_id, socks=socks),
            lambda _r: (self._set_status("Pools renewed"), self._refresh_contacts()),
        )

    def _show_budget(self) -> None:
        token = self._require_token()
        if token is None:
            return
        if self._selected_peer and self._selected_peer not in token.peers:
            messagebox.showerror("schat", "Selected peer no longer exists")
            return
        budget = token.pool_budget(self._selected_peer)
        lines = []
        for peer_id, info in budget.items():
            for name, pool in info["pools"].items():
                lines.append(f"{info.get('name')} {name}: {pool['remaining_blocks']}/{pool['total_blocks']} blocks")
            lines.extend(info["warnings"])
        messagebox.showinfo("Pool budget", "\n".join(lines) or "No pools yet")

    def _flush_outbox_clicked(self) -> None:
        token = self._require_token()
        if token is None:
            return
        socks = self._socks()

        def _done(results):
            acked = sum(1 for item in results.values() if item.get("status") == "acked")
            failed = sum(1 for item in results.values() if item.get("status") == "failed")
            self._set_status(f"Outbox flushed: {acked} acked, {failed} failed")

        self._run_bg(lambda: flush_outbox(token, socks=socks), _done)

    def _ping_selected(self) -> None:
        token = self._require_token()
        if token is None or not self._selected_peer:
            messagebox.showinfo("schat", "Select a single peer to ping.")
            return
        peer_id = self._selected_peer
        socks = self._socks()
        self._run_bg(lambda: ping_peer(token, peer_id, socks=socks), lambda r: self._set_status(f"Ping OK: {r.get('device_id', '')[:8]}"))

    def _revoke_selected(self) -> None:
        token = self._require_token()
        if token is None or not self._selected_peer:
            messagebox.showinfo("schat", "Select a single peer to revoke.")
            return
        peer_id = self._selected_peer
        if not messagebox.askyesno("Revoke peer", "Destroy local pools and ask the peer to destroy theirs?"):
            return
        socks = self._socks()

        def work():
            send_revoke_to_peer(token, peer_id, socks=socks)
            token.remove_peer(peer_id)
            return peer_id

        self._run_bg(work, lambda _r: (self._set_status("Peer revoked"), self._refresh_contacts()))

    def _set_address_selected(self) -> None:
        token = self._require_token()
        if token is None or not self._selected_peer:
            if token is not None:
                messagebox.showinfo("schat", "Select a single peer first.")
            return
        entry = token.peers[self._selected_peer]
        value = simpledialog.askstring(
            "Peer address",
            f"Address for {entry.get('name')} (host:port or onion.onion:7777):",
            initialvalue=entry.get("address") or "",
            parent=self.root,
        )
        if value is not None:
            token.set_peer_address(self._selected_peer, value.strip() or None)
            self._set_status("Peer address updated")

    # -- ceremony wizard ----------------------------------------------------

    def _ceremony_dialog(self, *, host: bool) -> None:
        token = self._require_token()
        if token is None:
            return
        dlg = tk.Toplevel(self.root)
        dlg.title("Key ceremony (host)" if host else "Key ceremony (join)")
        dlg.geometry("420x360")
        dlg.transient(self.root)

        fields = {}
        def add_field(label, default):
            tk.Label(dlg, text=label).pack(anchor="w", padx=10, pady=(8, 0))
            var = tk.StringVar(value=default)
            tk.Entry(dlg, textvariable=var).pack(fill="x", padx=10)
            fields[label] = var
            return var

        if host:
            port_var = add_field("Port", "7801")
            blocks_var = add_field("Message blocks per direction", "128")
            block_var = add_field("Block size (bytes)", "4096")
            renew_var = add_field("Renewals covered by reserve", "2")
        else:
            host_var = add_field("Ceremony host", "127.0.0.1")
            port_var = add_field("Port", "7801")

        sas_label = tk.Label(dlg, text="SAS code will appear here", font=("TkDefaultFont", 14, "bold"))
        sas_label.pack(pady=12)
        confirm_state: dict = {"event": threading.Event(), "result": False}

        def confirm_clicked():
            confirm_state["result"] = True
            confirm_state["event"].set()

        def cancel_clicked():
            confirm_state["result"] = False
            confirm_state["event"].set()

        btn_row = tk.Frame(dlg)
        btn_row.pack(pady=6)
        tk.Button(btn_row, text="Codes match — confirm", command=confirm_clicked).pack(side="left", padx=4)
        tk.Button(btn_row, text="Cancel", command=cancel_clicked).pack(side="left", padx=4)
        progress = tk.Label(dlg, text="Compare the code with the other token, then confirm.", wraplength=380)
        progress.pack(pady=6)

        def confirm(sas: str) -> bool:
            try:
                self.root.after(0, lambda: sas_label.configure(text=f"SAS: {sas[:4]} {sas[4:]}"))
            except tk.TclError:
                pass
            confirm_state["event"].wait(timeout=600)
            return confirm_state["result"]

        def start():
            start_btn.configure(state="disabled")
            if host:
                block_size = int(block_var.get())
                msg_blocks = int(blocks_var.get())
                renewals = int(renew_var.get())
                port = int(port_var.get())
                guest_host = None
            else:
                block_size = msg_blocks = renewals = None
                port = int(port_var.get())
                guest_host = host_var.get().strip()

            def work():
                if host:
                    params = CeremonyParams(block_size=block_size, msg_blocks=msg_blocks, renewals=renewals)
                    listener = tcp_listen("127.0.0.1", port)
                    listener.settimeout(600)
                    conn, _addr = listener.accept()
                    listener.close()
                    with conn:
                        return run_ceremony(TcpChannel(conn), token, is_host=True, confirm=confirm, params=params)
                with connect_direct(f"{guest_host}:{port}", timeout=600) as conn:
                    return run_ceremony(TcpChannel(conn), token, is_host=False, confirm=confirm)

            def done(result):
                self._refresh_contacts()
                self._set_status(f"Ceremony complete with {self._peer_name(result['peer_id'])}")
                dlg.destroy()

            def failed(exc):
                self._bg_error(exc)
                dlg.destroy()

            def worker():
                try:
                    result = work()
                except Exception as exc:  # noqa: BLE001
                    self.root.after(0, lambda exc=exc: failed(exc))
                else:
                    self.root.after(0, lambda: done(result))

            threading.Thread(target=worker, daemon=True).start()

        start_btn = tk.Button(dlg, text="Start ceremony", command=start)
        start_btn.pack(pady=10)

        def _on_close():
            confirm_state["result"] = False
            confirm_state["event"].set()
            dlg.destroy()

        dlg.protocol("WM_DELETE_WINDOW", _on_close)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    root = tk.Tk()
    SchatApp(root, token_dir=argv[0] if argv else None)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
