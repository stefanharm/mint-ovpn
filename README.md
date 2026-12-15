# VPN-Profile – OpenVPN-Profile auf Linux Mint verwalten

Kleines Programm im Stil der OpenVPN-Connect-App: Profil wählen, ggf.
Benutzer/Passwort eintragen, „Importieren“, Schalter umlegen – fertig.
Die Verbindungen landen ganz normal im NetworkManager und erscheinen
auch im Netzwerk-Symbol unten rechts.

## Installation

```bash
git clone https://github.com/stefanharm/mint-ovpn.git
cd mint-ovpn
./install.sh
```

Das Skript installiert bei Bedarf `network-manager-openvpn-gnome` und
`python3-gi` (fragt dafür nach dem sudo-Passwort) und legt das Programm
unter `~/.local/bin` sowie den Menüeintrag **Internet → VPN-Profile** an.
`.ovpn`-Dateien lassen sich danach auch per Doppelklick öffnen.

## Benutzung

- **+** oben links: `.ovpn`-Datei wählen. Server und Anmeldeart werden
  angezeigt. Name anpassen, Benutzer/Passwort eintragen,
  **Importieren**.
  - „Passwort speichern“ aus → das Passwort wird bei jedem Verbinden abgefragt.
  - „Schlüssel-Passwort“ nur ausfüllen, wenn der private Schlüssel bzw. die
    PKCS12-Datei (.p12) passwortgeschützt ist.
- **Schalter**: verbinden / trennen.
- **Papierkorb**: Verbindung löschen. Die dafür kopierten Zertifikate in
  `~/.cert/nm-openvpn/` werden mit entfernt (nur, wenn keine andere
  Verbindung sie benutzt).

## Was das Tool beim Import automatisch richtig macht

- Inline-Blöcke `<ca>`, `<cert>`, `<key>`, `<tls-auth>`, `<tls-crypt>`,
  `<pkcs12>` und separate Dateien (`ca ca.crt` usw., relativ zur .ovpn);
  separate Dateien werden nach `~/.cert/nm-openvpn/` kopiert.
- `auth-user-pass` (auch mit Datei oder inline `<auth-user-pass>`):
  Benutzer/Passwort werden übernommen bzw. abgefragt.
- Sophos: Zeile `route remote_host 255.255.255.255 net_gateway` wird
  entfernt (bricht sonst den Import).
- Daten-Cipher werden auf `AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305`
  plus den Cipher aus dem Profil (z. B. `AES-128-CBC`) als Fallback gesetzt.
  Nur CBC führt bei Sophos SFOS zu AUTH_FAILED.
- Windows-/Skript-Zeilen (`block-outside-dns`, `route-method`,
  `script-security`, `up`/`down` …) werden entfernt; DNS übernimmt
  NetworkManager.
- Lehnt NetworkManager trotzdem eine Zeile ab, wird sie entfernt und erneut
  importiert. Was entfernt wurde, steht in der Meldung nach dem Import.
- Automatisch verbinden beim Start ist aus.

## Wenn etwas nicht klappt

```bash
journalctl -u NetworkManager --since "-5min" | grep -i vpn
```

Entfernen: `./uninstall.sh` (vorher die Verbindungen im Tool löschen).
