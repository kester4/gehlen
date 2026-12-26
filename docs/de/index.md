# Dokumentation (Deutsch, Ergänzung)

Die kanonische Dokumentation liegt auf Englisch unter
[docs/ARCHITECTURE.md](../ARCHITECTURE.md),
[docs/PROTOCOL.md](../PROTOCOL.md),
[docs/KEY_CEREMONY.md](../KEY_CEREMONY.md),
[docs/TOR.md](../TOR.md),
[docs/THREAT_MODEL.md](../THREAT_MODEL.md) und
[docs/RELEASING.md](../RELEASING.md). Diese Seite fasst sie auf Deutsch zusammen;
[README.de.md](../../README.de.md) ist die vollständige deutsche Anleitung.

## Architektur in Kürze

Schichten: GUI/CLI → Node (Serve-Loop, Gruppen-Fan-out) → Protocol
(Envelopes) → Ceremony/Renewal → Token+Pools → Crypto (Vernam + One-Time-MAC)
→ Transport (TCP/SOCKS5-Tor) mit Tor-Manager. Es gibt **keinen Gruppen-
schlüssel**: Jede Gruppennachricht wird pro Empfänger separat unter dem
paarweisen Pool verschlüsselt. Token-Verzeichnisse enthalten verschlüsselte
Pools; Master-Key (auf Windows DPAPI-versiegelt), Anker-Datei und OS-Zähler
liegen **außerhalb** des Token-Verzeichnisses.

## Protokoll in Kürze

Jeder Envelope verbraucht genau einen Pool-Stride (Block-Pad + 32 Byte
MAC-Key). Der Sender persistiert den Cursor, *bevor* das Segment ausgegeben
wird; der Empfänger prüft den MAC und verbrennt dann bis einschließlich des
Indexes (Lücken inklusive). Replays werden abgelehnt, Fälschungen
verbrennen nichts. ACKs tragen Peer-witnessed Checkpoints (Cursor + Hash-
Kette) für den Anti-Rollback-Anker.

## Sicherheit in Kürze

Inhalt: informationstheoretisch vertraulich, *wenn* Pools zufällig, geheim
und einwegig sind. Nicht garantiert: Metadaten trotz Tor, kompromittierte
Endpunkte, Insider-Lecks, gelöschte Zähler-Namespaces. Volle Analyse:
[THREAT_MODEL.md](../THREAT_MODEL.md).

## Plattformen in Kürze

Windows (x86_64) — primär, hier vollständig verifiziert. Linux/macOS
werden vom Code unterstützt (XDG-Zähler statt Registry/DPAPI,
Tkinter-GUI, CLI); vollständige Prüfung unter Linux:
`bash scripts/linux_check.sh` (Tests + echter Onion-Austausch). Auf
dieser Entwicklungsmaschine wartet WSL2 noch auf Reboot und
Firmware-Virtualisierung.

## Tor in Kürze

Anwendung findet/bundelt ein echtes `tor` (Expert Bundle), erzeugt eine
Loopback-torrc (SOCKS + Hidden Service) und liest die Onion-Adresse.
`scripts/onion_e2e.py` beweist Text+Datei+Austausch ausschließlich über
`.onion` mit zwei Hidden Services. Details: [TOR.md](../TOR.md).
