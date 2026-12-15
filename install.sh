#!/bin/bash
# Installiert "VPN-Profile" für den aktuellen Benutzer.
set -e
cd "$(dirname "$0")"

PKGS="python3-gi gir1.2-gtk-3.0 network-manager-openvpn network-manager-openvpn-gnome"
MISSING=""
for p in $PKGS; do
    dpkg -s "$p" >/dev/null 2>&1 || MISSING="$MISSING $p"
done
if [ -n "$MISSING" ]; then
    echo "Installiere fehlende Pakete:$MISSING"
    sudo apt-get install -y $MISSING
fi

install -Dm755 ovpn-manager.py "$HOME/.local/bin/ovpn-manager"
install -Dm644 vpn-profile.desktop "$HOME/.local/share/applications/vpn-profile.desktop"
sed -i "s|^Exec=ovpn-manager|Exec=$HOME/.local/bin/ovpn-manager|" \
    "$HOME/.local/share/applications/vpn-profile.desktop"

# .ovpn-Dateien per Doppelklick mit dem Tool öffnen
mkdir -p "$HOME/.local/share/mime/packages"
cat > "$HOME/.local/share/mime/packages/openvpn-profile.xml" <<'XML'
<?xml version="1.0" encoding="UTF-8"?>
<mime-info xmlns="http://www.freedesktop.org/standards/shared-mime-info">
  <mime-type type="application/x-openvpn-profile">
    <comment>OpenVPN-Profil</comment>
    <glob pattern="*.ovpn"/>
  </mime-type>
</mime-info>
XML
update-mime-database "$HOME/.local/share/mime" >/dev/null 2>&1 || true
update-desktop-database "$HOME/.local/share/applications" >/dev/null 2>&1 || true
xdg-mime default vpn-profile.desktop application/x-openvpn-profile 2>/dev/null || true

echo "Fertig. Start über Menü → Internet → VPN-Profile (oder Doppelklick auf eine .ovpn-Datei)."
