#!/bin/bash
# Entfernt nur das Programm. VPN-Verbindungen bleiben (vorher im Tool löschen).
rm -f "$HOME/.local/bin/ovpn-manager" \
      "$HOME/.local/share/applications/vpn-profile.desktop" \
      "$HOME/.local/share/mime/packages/openvpn-profile.xml"
update-mime-database "$HOME/.local/share/mime" >/dev/null 2>&1 || true
update-desktop-database "$HOME/.local/share/applications" >/dev/null 2>&1 || true
echo "Entfernt."
