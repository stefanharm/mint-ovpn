#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""
VPN-Profile – kleines GTK-Tool für Linux Mint (Cinnamon / NetworkManager).

Angelehnt an die OpenVPN-Connect-App:
  * "+"           -> .ovpn-Datei wählen, ggf. Benutzer/Passwort, Importieren
  * Schalter      -> Verbinden / Trennen
  * Papierkorb    -> Verbindung löschen (inkl. kopierter Zertifikate)

Alles läuft über nmcli, die Verbindungen erscheinen also auch ganz normal
im Netzwerk-Applet von Cinnamon.
"""

import ipaddress
import os
import re
import shutil
import subprocess
import tempfile
import threading

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gio, GLib, Gtk, Pango  # noqa: E402

APP_TITLE = "VPN-Profile"
CERT_DIR = os.path.expanduser("~/.cert/nm-openvpn")

# Cipher-Liste, die moderne Server (u. a. Sophos SFOS 20+) erwarten.
# Nur "AES-128-CBC" führt dort zu AUTH_FAILED ("No common cipher").
DEFAULT_DATA_CIPHERS = ["AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"]

# Direktiven, die nur unter Windows/Server Sinn ergeben, Skripte starten
# oder den NetworkManager-Import stören. Werden vor dem Import entfernt.
DROP_DIRECTIVES = {
    "block-outside-dns", "register-dns", "dhcp-release", "dhcp-renew",
    "dhcp-pre-release", "ip-win32", "route-method", "route-delay",
    "tap-sleep", "win-sys", "service", "show-net-up", "dev-node",
    "script-security", "up", "down", "route-up", "route-pre-down",
    "ipchange", "client-connect", "client-disconnect", "learn-address",
    "tls-verify", "auth-user-pass-verify", "setenv", "setenv-safe",
    "setenv-opt", "ignore-unknown-option", "management",
    "management-hold", "management-query-passwords", "management-client",
    "daemon", "log", "log-append", "status", "writepid", "cd", "chroot",
    "user", "group", "auth-retry", "allow-compression",
    "explicit-exit-notify", "push-peer-info", "windows-driver",
}

# Direktiven, deren Argument ein Dateipfad ist.
FILE_DIRECTIVES = {
    "ca", "cert", "key", "pkcs12", "tls-auth", "tls-crypt", "tls-crypt-v2",
    "secret", "crl-verify", "dh", "extra-certs",
}

# Inline-Blöcke, die NetworkManager selbst versteht und auspackt.
INLINE_BLOCKS = {
    "ca", "cert", "key", "pkcs12", "tls-auth", "tls-crypt", "tls-crypt-v2",
    "secret", "crl-verify", "extra-certs", "dh", "http-proxy-user-pass",
}

# vpn.data-Schlüssel, die auf Dateien zeigen (zum Aufräumen beim Löschen).
NM_FILE_KEYS = ("ca", "cert", "key", "ta", "tls-crypt", "tls-crypt-v2",
                "static-key", "crl-verify-file", "extra-certs")


# --------------------------------------------------------------------------
# nmcli-Hilfen
# --------------------------------------------------------------------------

def run(cmd, timeout=90):
    """Startet ein Kommando, liefert (rc, stdout, stderr)."""
    env = dict(os.environ, LC_ALL="C")
    try:
        p = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout, env=env)
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", "%s nicht gefunden" % cmd[0]
    except subprocess.TimeoutExpired:
        return 124, "", "Zeitüberschreitung nach %d s" % timeout


def split_terse(line):
    """Zerlegt eine 'nmcli -t'-Zeile (':' getrennt, '\\:' escaped)."""
    parts, cur, esc = [], [], False
    for ch in line:
        if esc:
            cur.append(ch)
            esc = False
        elif ch == "\\":
            esc = True
        elif ch == ":":
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return parts


def parse_vpn_data(value):
    """'key = val, key2 = val2' -> dict"""
    out = {}
    if not value:
        return out
    for item in re.split(r",\s+(?=[\w-]+\s=\s)", value):
        if " = " in item:
            k, v = item.split(" = ", 1)
            out[k.strip()] = v.strip()
    return out


def list_vpn_connections():
    rc, out, _ = run(["nmcli", "-t", "-f", "NAME,UUID,TYPE", "connection",
                      "show"])
    if rc != 0:
        return []
    rc2, act, _ = run(["nmcli", "-t", "-f", "UUID,STATE", "connection",
                       "show", "--active"])
    states = {}
    for line in act.splitlines():
        p = split_terse(line)
        if len(p) >= 2:
            states[p[0]] = p[1]
    result = []
    for line in out.splitlines():
        p = split_terse(line)
        if len(p) < 3 or p[2] != "vpn":
            continue
        name, uuid = p[0], p[1]
        data = get_vpn_data(uuid)
        if data is None:
            continue
        result.append({
            "name": name,
            "uuid": uuid,
            "remote": data.get("remote", ""),
            "user": data.get("username", ""),
            "state": states.get(uuid, ""),
            "data": data,
        })
    result.sort(key=lambda c: c["name"].lower())
    return result


def get_vpn_data(uuid):
    """vpn.data einer OpenVPN-Verbindung, sonst None."""
    rc, out, _ = run(["nmcli", "-g", "vpn.service-type,vpn.data",
                      "connection", "show", "uuid", uuid])
    if rc != 0:
        return None
    lines = out.splitlines()
    if not lines or "openvpn" not in lines[0]:
        return None
    raw = "\n".join(lines[1:])
    # -g escaped ':' nicht in einzelnen Feldern? sicherheitshalber:
    raw = raw.replace("\\:", ":").replace("\\,", ",")
    return parse_vpn_data(raw)


def connection_names():
    rc, out, _ = run(["nmcli", "-t", "-f", "NAME", "connection", "show"])
    return {split_terse(l)[0] for l in out.splitlines()} if rc == 0 else set()


# --------------------------------------------------------------------------
# .ovpn analysieren und bereinigen
# --------------------------------------------------------------------------

class Profile:
    """Ergebnis der Analyse einer .ovpn-Datei."""

    def __init__(self):
        self.lines = []          # bereinigte Zeilen
        self.removed = []        # (Zeilentext, Grund)
        self.remote = ""
        self.needs_userpass = False
        self.username = ""
        self.password = ""
        self.has_cert = False    # Client-Zertifikat/PKCS12 vorhanden
        self.data_ciphers = []
        self.cipher = ""
        self.files = []          # (Direktive, absoluter Pfad) externer Dateien
        self.missing_files = []


def _tokenize(line):
    try:
        import shlex
        return shlex.split(line, comments=False, posix=True)
    except ValueError:
        return line.split()


def _is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def analyze_ovpn(path):
    """Liest eine .ovpn-Datei und erzeugt eine NM-taugliche Fassung."""
    with open(path, "rb") as f:
        raw = f.read()
    text = raw.decode("utf-8-sig", errors="replace")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    base = os.path.dirname(os.path.abspath(path))

    prof = Profile()
    in_block = None
    block_lines = []

    for line in text.split("\n"):
        stripped = line.strip()

        # ---- Inline-Blöcke <ca> ... </ca> ----
        if in_block:
            if stripped.lower() == "</%s>" % in_block:
                if in_block == "auth-user-pass":
                    prof.needs_userpass = True
                    creds = [l for l in block_lines if l.strip()]
                    if creds:
                        prof.username = creds[0].strip()
                    if len(creds) > 1:
                        prof.password = creds[1].strip()
                    prof.removed.append(("<auth-user-pass>…</auth-user-pass>",
                                         "Zugangsdaten übernommen"))
                elif in_block in INLINE_BLOCKS:
                    prof.lines.append("<%s>" % in_block)
                    prof.lines.extend(block_lines)
                    prof.lines.append(line.strip())
                else:
                    prof.removed.append(("<%s>…</%s>" % (in_block, in_block),
                                         "nicht unterstützter Block"))
                in_block = None
                block_lines = []
            else:
                block_lines.append(line.rstrip())
            continue

        m = re.match(r"^<([a-z0-9-]+)>$", stripped, re.I)
        if m:
            in_block = m.group(1).lower()
            if in_block in ("cert", "pkcs12"):
                prof.has_cert = True
            continue

        if not stripped or stripped[0] in "#;":
            prof.lines.append(stripped)
            continue

        tok = _tokenize(stripped)
        if not tok:
            continue
        d = tok[0].lower()
        args = tok[1:]

        if d in DROP_DIRECTIVES:
            prof.removed.append((stripped, "unter Linux/NetworkManager unnötig"))
            continue

        if d == "route":
            # z. B. Sophos: "route remote_host 255.255.255.255 net_gateway"
            if not args or not _is_ip(args[0]) or \
               (len(args) > 1 and not _is_ip(args[1])) or \
               (len(args) > 2 and args[2] not in ("vpn_gateway",)
                    and not _is_ip(args[2])):
                prof.removed.append((stripped,
                                     "Route mit Platzhalter, NM kann das nicht"))
                continue
            if len(args) > 2 and args[2] == "vpn_gateway":
                stripped = "route %s %s" % (args[0], args[1])

        if d == "remote" and args and not prof.remote:
            prof.remote = args[0] + (":" + args[1] if len(args) > 1 else "")

        if d == "auth-user-pass":
            prof.needs_userpass = True
            if args:
                cred = args[0] if os.path.isabs(args[0]) else \
                    os.path.join(base, args[0])
                try:
                    with open(cred, encoding="utf-8", errors="replace") as f:
                        c = [l.strip() for l in f if l.strip()]
                    if c:
                        prof.username = c[0]
                    if len(c) > 1:
                        prof.password = c[1]
                except OSError:
                    pass
                stripped = "auth-user-pass"

        if d in ("data-ciphers", "ncp-ciphers") and args:
            prof.data_ciphers = [c for c in args[0].split(":") if c]
            prof.removed.append((stripped, "wird neu gesetzt"))
            continue
        if d == "data-ciphers-fallback":
            prof.removed.append((stripped, "wird neu gesetzt"))
            continue
        if d == "cipher" and args:
            prof.cipher = args[0]

        if d in ("cert", "pkcs12"):
            prof.has_cert = True

        # Externe Dateien: relative Pfade auflösen
        if d in FILE_DIRECTIVES and args and args[0] != "[inline]":
            fpath = args[0] if os.path.isabs(args[0]) else \
                os.path.join(base, args[0])
            fpath = os.path.normpath(fpath)
            if os.path.isfile(fpath):
                prof.files.append((d, fpath))
                rest = " ".join(_quote(a) for a in args[1:])
                stripped = ("%s %s %s" % (d, _quote(fpath), rest)).strip()
            else:
                prof.missing_files.append(args[0])

        prof.lines.append(stripped)

    return prof


def _quote(s):
    if re.search(r"[\s\"'\\#;]", s):
        return '"%s"' % s.replace("\\", "\\\\").replace('"', '\\"')
    return s


def merged_ciphers(prof):
    """Server-taugliche Liste + was im Profil stand (ohne Duplikate)."""
    out = []
    for c in DEFAULT_DATA_CIPHERS + prof.data_ciphers + \
            ([prof.cipher] if prof.cipher else []):
        cu = c.upper()
        if cu not in (x.upper() for x in out) and cu != "BF-CBC" \
                and cu != "NONE":
            out.append(c)
    return out


# --------------------------------------------------------------------------
# Import / Löschen
# --------------------------------------------------------------------------

def safe_basename(name):
    s = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._")
    return s or "vpn"


def import_profile(path, name, username, password, save_password,
                   key_password, log):
    """Importiert eine .ovpn-Datei in NetworkManager. Liefert UUID."""
    prof = analyze_ovpn(path)
    if prof.missing_files:
        raise RuntimeError(
            "Folgende Dateien aus dem Profil wurden nicht gefunden:\n  " +
            "\n  ".join(prof.missing_files) +
            "\n\nSie müssen im selben Ordner wie die .ovpn-Datei liegen.")

    os.makedirs(CERT_DIR, mode=0o700, exist_ok=True)
    base = safe_basename(name)

    # Externe Zertifikatsdateien dauerhaft nach ~/.cert/nm-openvpn kopieren,
    # damit die Verbindung nicht kaputtgeht, wenn "Downloads" aufgeräumt wird.
    new_lines = []
    for line in prof.lines:
        tok = _tokenize(line) if line and line[0] not in "#;<" else []
        if tok and tok[0].lower() in FILE_DIRECTIVES and len(tok) > 1 \
                and os.path.isfile(tok[1]):
            src = tok[1]
            dst = os.path.join(CERT_DIR, "%s-%s" % (base, os.path.basename(src)))
            shutil.copyfile(src, dst)
            os.chmod(dst, 0o600)
            line = " ".join([tok[0], _quote(dst)] + [_quote(a) for a in tok[2:]])
        new_lines.append(line)
    prof.lines = new_lines

    tmpdir = tempfile.mkdtemp(prefix="ovpn-import-")
    try:
        tmpfile = os.path.join(tmpdir, base + ".ovpn")
        lines = list(prof.lines)
        uuid = None
        for _attempt in range(15):
            with open(tmpfile, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
            os.chmod(tmpfile, 0o600)
            rc, out, err = run(["nmcli", "connection", "import", "type",
                                "openvpn", "file", tmpfile])
            if rc == 0:
                m = re.search(r"\(([0-9a-f-]{36})\)", out)
                if m:
                    uuid = m.group(1)
                break
            # Fehlerhafte Zeile entfernen und erneut versuchen
            m = re.search(r"\(line (\d+)\)", err)
            if not m:
                raise RuntimeError("Import fehlgeschlagen:\n" + err.strip())
            idx = int(m.group(1)) - 1
            if idx < 0 or idx >= len(lines) or lines[idx].startswith("<") \
                    or lines[idx].split()[:1] in (["remote"], ["client"]):
                raise RuntimeError("Import fehlgeschlagen:\n" + err.strip())
            prof.removed.append((lines[idx], "vom NM-Import abgelehnt"))
            del lines[idx]
        else:
            raise RuntimeError("Import fehlgeschlagen (zu viele Fehler).")
        if not uuid:
            raise RuntimeError("Import lief, aber UUID unbekannt:\n" + out)
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)

    for line, why in prof.removed:
        log("entfernt: %s  (%s)" % (line, why))

    # ---- Nachbearbeitung ----
    ciphers = merged_ciphers(prof)
    mods = ["connection.id", name,
            "connection.autoconnect", "no",
            "+vpn.data", "data-ciphers=" + ":".join(ciphers)]
    # "data-ciphers-fallback" NICHT setzen: network-manager-openvpn < 1.12
    # (z. B. 1.10.x in Mint 22) lehnt den Schlüssel mit "BadArguments" ab,
    # die Verbindung startet dann gar nicht. Als Fallback dient "cipher".

    use_userpass = prof.needs_userpass or bool(username)
    if use_userpass:
        ctype = "password-tls" if prof.has_cert else "password"
        mods += ["+vpn.data", "connection-type=" + ctype]
        if username:
            mods += ["+vpn.data", "username=" + username]
        if save_password and password:
            mods += ["+vpn.data", "password-flags=0",
                     "+vpn.secrets", "password=" + nm_escape(password)]
        else:
            mods += ["+vpn.data", "password-flags=2"]  # jedes Mal fragen
    if key_password:
        mods += ["+vpn.data", "cert-pass-flags=0",
                 "+vpn.secrets", "cert-pass=" + nm_escape(key_password)]

    rc, _, err = run(["nmcli", "connection", "modify", "uuid", uuid] + mods)
    if rc != 0:
        run(["nmcli", "connection", "delete", "uuid", uuid])
        raise RuntimeError("Nachbearbeitung fehlgeschlagen:\n" + err.strip())
    log("Daten-Cipher: " + ":".join(ciphers))
    return uuid


def nm_escape(value):
    """Komma/Backslash für nmcli vpn.data/vpn.secrets maskieren."""
    return value.replace("\\", "\\\\").replace(",", "\\,")


def delete_connection(uuid):
    data = get_vpn_data(uuid) or {}
    files = set()
    for k in NM_FILE_KEYS:
        v = data.get(k)
        if v:
            files.add(os.path.realpath(v))
    rc, _, err = run(["nmcli", "connection", "delete", "uuid", uuid])
    if rc != 0:
        raise RuntimeError(err.strip() or "Löschen fehlgeschlagen")

    # Nur Dateien in ~/.cert/nm-openvpn löschen, die keine andere
    # Verbindung mehr verwendet.
    still_used = set()
    for c in list_vpn_connections():
        for k in NM_FILE_KEYS:
            v = c["data"].get(k)
            if v:
                still_used.add(os.path.realpath(v))
    certdir = os.path.realpath(CERT_DIR) + os.sep
    removed = []
    for f in files:
        if f.startswith(certdir) and f not in still_used and os.path.isfile(f):
            try:
                os.remove(f)
                removed.append(f)
            except OSError:
                pass
    return removed


def connect(uuid, password=None, cert_pass=None):
    cmd = ["nmcli", "--wait", "60", "connection", "up", "uuid", uuid]
    pfile = None
    if password is not None or cert_pass is not None:
        fd, pfile = tempfile.mkstemp(prefix="ovpn-pw-")
        with os.fdopen(fd, "w") as f:
            if password is not None:
                f.write("vpn.secrets.password:%s\n" % password)
            if cert_pass is not None:
                f.write("vpn.secrets.cert-pass:%s\n" % cert_pass)
        cmd += ["passwd-file", pfile]
    try:
        rc, out, err = run(cmd, timeout=75)
    finally:
        if pfile:
            os.remove(pfile)
    if rc != 0:
        raise RuntimeError((err or out).strip())


def disconnect(uuid):
    rc, out, err = run(["nmcli", "connection", "down", "uuid", uuid])
    if rc != 0:
        raise RuntimeError((err or out).strip())


# --------------------------------------------------------------------------
# GUI
# --------------------------------------------------------------------------

def in_thread(work, done):
    """work() im Hintergrund, done(result, error) im GTK-Thread."""
    def runner():
        try:
            res, error = work(), None
        except Exception as e:  # noqa: BLE001
            res, error = None, e
        GLib.idle_add(done, res, error)
    threading.Thread(target=runner, daemon=True).start()


def error_dialog(parent, title, text):
    d = Gtk.MessageDialog(transient_for=parent, modal=True,
                          message_type=Gtk.MessageType.ERROR,
                          buttons=Gtk.ButtonsType.OK, text=title)
    d.format_secondary_text(text)
    d.run()
    d.destroy()


class ImportDialog(Gtk.Dialog):
    def __init__(self, parent, preset_file=None):
        super().__init__(title="Profil importieren", transient_for=parent,
                         modal=True)
        self.set_default_size(460, -1)
        self.add_button("Abbrechen", Gtk.ResponseType.CANCEL)
        self.ok = self.add_button("Importieren", Gtk.ResponseType.OK)
        self.ok.get_style_context().add_class("suggested-action")
        self.ok.set_sensitive(False)
        self.set_default_response(Gtk.ResponseType.OK)

        grid = Gtk.Grid(column_spacing=12, row_spacing=10, margin=18)
        self.get_content_area().add(grid)

        def label(text, row):
            l = Gtk.Label(label=text, xalign=1)
            grid.attach(l, 0, row, 1, 1)

        label("Profil (.ovpn)", 0)
        self.chooser = Gtk.FileChooserButton(
            title="OpenVPN-Profil wählen", action=Gtk.FileChooserAction.OPEN)
        flt = Gtk.FileFilter()
        flt.set_name("OpenVPN-Profile (*.ovpn, *.conf)")
        for pat in ("*.ovpn", "*.OVPN", "*.conf"):
            flt.add_pattern(pat)
        self.chooser.add_filter(flt)
        allf = Gtk.FileFilter()
        allf.set_name("Alle Dateien")
        allf.add_pattern("*")
        self.chooser.add_filter(allf)
        self.chooser.set_current_folder(os.path.expanduser("~/Downloads")
                                        if os.path.isdir(os.path.expanduser(
                                            "~/Downloads"))
                                        else os.path.expanduser("~"))
        self.chooser.set_hexpand(True)
        self.chooser.connect("file-set", self.on_file)
        grid.attach(self.chooser, 1, 0, 1, 1)

        self.info = Gtk.Label(xalign=0, wrap=True)
        self.info.get_style_context().add_class("dim-label")
        grid.attach(self.info, 1, 1, 1, 1)

        label("Name", 2)
        self.name = Gtk.Entry(activates_default=True)
        self.name.connect("changed", self.validate)
        grid.attach(self.name, 1, 2, 1, 1)

        label("Benutzername", 3)
        self.user = Gtk.Entry(activates_default=True)
        grid.attach(self.user, 1, 3, 1, 1)

        label("Passwort", 4)
        self.pw = Gtk.Entry(visibility=False, activates_default=True)
        grid.attach(self.pw, 1, 4, 1, 1)

        self.save = Gtk.CheckButton(label="Passwort speichern")
        self.save.set_active(True)
        grid.attach(self.save, 1, 5, 1, 1)

        self.keypw_label = Gtk.Label(label="Schlüssel-Passwort", xalign=1)
        grid.attach(self.keypw_label, 0, 6, 1, 1)
        self.keypw = Gtk.Entry(visibility=False, activates_default=True,
                               placeholder_text="nur falls Schlüssel/PKCS12 "
                                                "geschützt ist")
        grid.attach(self.keypw, 1, 6, 1, 1)

        self.show_all()
        if preset_file:
            self.chooser.set_filename(preset_file)
            self.on_file(self.chooser)

    def on_file(self, _btn):
        path = self.chooser.get_filename()
        if not path:
            return
        try:
            prof = analyze_ovpn(path)
        except OSError as e:
            self.info.set_text("Kann Datei nicht lesen: %s" % e)
            return
        if not self.name.get_text():
            self.name.set_text(os.path.splitext(os.path.basename(path))[0])
        bits = []
        bits.append("Server: %s" % (prof.remote or "?"))
        bits.append("mit Benutzer/Passwort" if prof.needs_userpass
                    else "nur Zertifikat")
        if prof.missing_files:
            bits.append("FEHLT: " + ", ".join(prof.missing_files))
        self.info.set_text(" · ".join(bits))
        if prof.username:
            self.user.set_text(prof.username)
        if prof.password:
            self.pw.set_text(prof.password)
        for w in (self.user, self.pw, self.save):
            w.set_sensitive(prof.needs_userpass)
        self.validate()

    def validate(self, *_):
        self.ok.set_sensitive(bool(self.chooser.get_filename()) and
                              bool(self.name.get_text().strip()))

    def values(self):
        return dict(path=self.chooser.get_filename(),
                    name=self.name.get_text().strip(),
                    username=self.user.get_text().strip(),
                    password=self.pw.get_text(),
                    save_password=self.save.get_active(),
                    key_password=self.keypw.get_text())


class ConnRow(Gtk.ListBoxRow):
    def __init__(self, win, conn):
        super().__init__()
        self.win = win
        self.uuid = conn["uuid"]
        self.busy = False

        box = Gtk.Box(spacing=12, margin=10)
        self.add(box)

        icon = Gtk.Image.new_from_icon_name("network-vpn-symbolic",
                                            Gtk.IconSize.DND)
        box.pack_start(icon, False, False, 0)

        vb = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        self.title = Gtk.Label(xalign=0, ellipsize=Pango.EllipsizeMode.END)
        self.sub = Gtk.Label(xalign=0, ellipsize=Pango.EllipsizeMode.END)
        self.sub.get_style_context().add_class("dim-label")
        vb.pack_start(self.title, False, False, 0)
        vb.pack_start(self.sub, False, False, 0)
        box.pack_start(vb, True, True, 0)

        self.spinner = Gtk.Spinner()
        box.pack_start(self.spinner, False, False, 0)

        self.switch = Gtk.Switch(valign=Gtk.Align.CENTER)
        self.switch_handler = self.switch.connect("state-set", self.on_switch)
        box.pack_start(self.switch, False, False, 0)

        delete = Gtk.Button.new_from_icon_name("user-trash-symbolic",
                                               Gtk.IconSize.BUTTON)
        delete.set_relief(Gtk.ReliefStyle.NONE)
        delete.set_tooltip_text("Verbindung löschen")
        delete.connect("clicked", self.on_delete)
        box.pack_start(delete, False, False, 0)

        self.update(conn)

    def update(self, conn):
        self.conn = conn
        self.title.set_markup("<b>%s</b>" % GLib.markup_escape_text(
            conn["name"]))
        st = conn["state"]
        status = {"activated": "Verbunden", "activating": "Verbinde …",
                  "deactivating": "Trenne …"}.get(st, "Getrennt")
        sub = [status]
        if conn["remote"]:
            sub.append(conn["remote"])
        if conn["user"]:
            sub.append(conn["user"])
        self.sub.set_text(" · ".join(sub))
        if not self.busy:
            on = st in ("activated", "activating")
            self.switch.handler_block(self.switch_handler)
            self.switch.set_active(on)
            self.switch.set_state(on)
            self.switch.handler_unblock(self.switch_handler)
            if st in ("activating", "deactivating"):
                self.spinner.start()
            else:
                self.spinner.stop()

    def set_busy(self, busy):
        self.busy = busy
        self.switch.set_sensitive(not busy)
        if busy:
            self.spinner.start()
        else:
            self.spinner.stop()

    def on_switch(self, _sw, want_on):
        if want_on:
            password = None
            d = self.conn["data"]
            if d.get("connection-type", "").startswith("password") and \
                    d.get("password-flags", "0") == "2":
                password = self.ask_password()
                if password is None:
                    return True  # abgebrochen, Schalter bleibt aus
            self.set_busy(True)
            in_thread(lambda: connect(self.uuid, password), self.done)
        else:
            self.set_busy(True)
            in_thread(lambda: disconnect(self.uuid), self.done)
        return True  # Zustand setzt die Aktualisierung

    def ask_password(self):
        d = Gtk.Dialog(title="Passwort", transient_for=self.win, modal=True)
        d.add_button("Abbrechen", Gtk.ResponseType.CANCEL)
        d.add_button("Verbinden", Gtk.ResponseType.OK)
        d.set_default_response(Gtk.ResponseType.OK)
        box = d.get_content_area()
        box.set_spacing(8)
        box.set_margin_start(18)
        box.set_margin_end(18)
        box.set_margin_top(12)
        box.add(Gtk.Label(label="Passwort für %s (%s):" % (
            self.conn["name"], self.conn["user"] or "?"), xalign=0))
        e = Gtk.Entry(visibility=False, activates_default=True)
        box.add(e)
        d.show_all()
        r = d.run()
        pw = e.get_text()
        d.destroy()
        return pw if r == Gtk.ResponseType.OK else None

    def done(self, _res, err):
        self.set_busy(False)
        self.win.refresh()
        if err:
            error_dialog(self.win, "Aktion fehlgeschlagen",
                         "%s\n\nDetails: journalctl -u NetworkManager "
                         "--since '-5min' | grep -i vpn" % err)

    def on_delete(self, _btn):
        d = Gtk.MessageDialog(
            transient_for=self.win, modal=True,
            message_type=Gtk.MessageType.QUESTION,
            buttons=Gtk.ButtonsType.NONE,
            text="„%s“ löschen?" % self.conn["name"])
        d.format_secondary_text("Die Verbindung und die dazu kopierten "
                                "Zertifikate werden entfernt.")
        d.add_button("Abbrechen", Gtk.ResponseType.CANCEL)
        b = d.add_button("Löschen", Gtk.ResponseType.OK)
        b.get_style_context().add_class("destructive-action")
        r = d.run()
        d.destroy()
        if r != Gtk.ResponseType.OK:
            return
        self.set_busy(True)
        in_thread(lambda: delete_connection(self.uuid), self.done)


class MainWindow(Gtk.ApplicationWindow):
    def __init__(self, app):
        super().__init__(application=app, title=APP_TITLE)
        self.set_default_size(520, 420)
        self.set_icon_name("network-vpn")

        hb = Gtk.HeaderBar(show_close_button=True, title=APP_TITLE)
        self.set_titlebar(hb)
        add = Gtk.Button.new_from_icon_name("list-add-symbolic",
                                            Gtk.IconSize.BUTTON)
        add.set_tooltip_text("Profil importieren (.ovpn)")
        add.connect("clicked", lambda *_: self.on_import())
        hb.pack_start(add)

        self.stack = Gtk.Stack()
        self.add(self.stack)

        empty = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12,
                        valign=Gtk.Align.CENTER)
        img = Gtk.Image.new_from_icon_name("network-vpn-symbolic",
                                           Gtk.IconSize.DIALOG)
        img.set_pixel_size(64)
        empty.pack_start(img, False, False, 0)
        empty.pack_start(Gtk.Label(label="Noch keine VPN-Profile"),
                         False, False, 0)
        b = Gtk.Button(label="Profil importieren …", halign=Gtk.Align.CENTER)
        b.get_style_context().add_class("suggested-action")
        b.connect("clicked", lambda *_: self.on_import())
        empty.pack_start(b, False, False, 0)
        self.stack.add_named(empty, "empty")

        sc = Gtk.ScrolledWindow()
        self.listbox = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
        self.listbox.set_header_func(self._sep)
        sc.add(self.listbox)
        self.stack.add_named(sc, "list")

        self.rows = {}
        self._refreshing = False
        self.show_all()
        self.refresh()
        GLib.timeout_add_seconds(3, self._tick)

    @staticmethod
    def _sep(row, before):
        if before and not row.get_header():
            row.set_header(Gtk.Separator())

    def _tick(self):
        self.refresh()
        return True

    def refresh(self):
        if self._refreshing:
            return
        self._refreshing = True
        in_thread(list_vpn_connections, self._apply)

    def _apply(self, conns, err):
        self._refreshing = False
        if err or conns is None:
            return
        seen = set()
        for c in conns:
            seen.add(c["uuid"])
            row = self.rows.get(c["uuid"])
            if row:
                row.update(c)
            else:
                row = ConnRow(self, c)
                self.rows[c["uuid"]] = row
                self.listbox.add(row)
                row.show_all()
        for uuid in list(self.rows):
            if uuid not in seen:
                self.listbox.remove(self.rows.pop(uuid))
        self.listbox.invalidate_sort()
        self.stack.set_visible_child_name("list" if conns else "empty")

    def on_import(self, preset=None):
        dlg = ImportDialog(self, preset)
        while True:
            r = dlg.run()
            if r != Gtk.ResponseType.OK:
                break
            v = dlg.values()
            if v["name"] in connection_names():
                error_dialog(dlg, "Name schon vergeben",
                             "Es gibt bereits eine Verbindung „%s“. Bitte "
                             "einen anderen Namen wählen oder die alte "
                             "zuerst löschen." % v["name"])
                continue
            log = []
            try:
                import_profile(log=log.append, **v)
            except Exception as e:  # noqa: BLE001
                error_dialog(dlg, "Import fehlgeschlagen", str(e))
                continue
            dlg.destroy()
            dlg = None
            m = Gtk.MessageDialog(transient_for=self, modal=True,
                                  message_type=Gtk.MessageType.INFO,
                                  buttons=Gtk.ButtonsType.OK,
                                  text="„%s“ importiert" % v["name"])
            m.format_secondary_text(
                "Zum Verbinden einfach den Schalter umlegen.\n\n" +
                "\n".join(log))
            m.run()
            m.destroy()
            break
        if dlg:
            dlg.destroy()
        self.refresh()


class App(Gtk.Application):
    def __init__(self):
        super().__init__(application_id="at.harms.VpnProfile",
                         flags=Gio.ApplicationFlags.HANDLES_OPEN)
        self.win = None

    def do_activate(self):
        if not self.win:
            self.win = MainWindow(self)
        self.win.present()

    def do_open(self, files, _n, _hint):
        self.do_activate()
        for f in files:
            if f.get_path():
                self.win.on_import(f.get_path())


def preflight():
    if not shutil.which("nmcli"):
        return "nmcli wurde nicht gefunden (NetworkManager fehlt)."
    if not os.path.exists("/usr/lib/NetworkManager/VPN/"
                          "nm-openvpn-service.name"):
        return ("Das OpenVPN-Plugin für NetworkManager fehlt.\n\n"
                "Bitte installieren:\n"
                "sudo apt install network-manager-openvpn-gnome")
    return None


def main():
    import sys
    problem = preflight()
    if problem:
        d = Gtk.MessageDialog(message_type=Gtk.MessageType.ERROR,
                              buttons=Gtk.ButtonsType.OK, text=APP_TITLE)
        d.format_secondary_text(problem)
        d.run()
        return 1
    return App().run(sys.argv)


if __name__ == "__main__":
    raise SystemExit(main())
