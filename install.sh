#!/bin/bash
# Sets up the Swaipi server on this Linux computer, for the current user. Run it again to update.
# Without Tailscale: SWAIPI_URL=https://ai.example.com ./install.sh   (your own proxy or tunnel leads that address to 127.0.0.1:8793)
set -euo pipefail
cd "$(dirname "$0")"
die() { echo "ERROR: $*" >&2; exit 1; }
[ "$(id -u)" != 0 ] || die "run this as your own user, not as root"
URL="${SWAIPI_URL:-}"; TS=tailscale; [ -z "$URL" ] || TS=
for c in python3 tmux $TS; do command -v "$c" >/dev/null || die "$c is missing"; done
python3 -c 'import sys; sys.exit(sys.version_info < (3, 12))' || die "Python 3.12 or newer is needed"
APP="$HOME/.local/share/swaipi" CONF="${SWAIPI_DIR:-$HOME/.config/swaipi}"
mkdir -p "$APP" && mkdir -p -m 700 "$CONF"
cp agent.py server.py sessions.py requirements.txt "$APP/" && rm -rf "$APP/static" && cp -r static "$APP/static"
[ -d "$APP/venv" ] || python3 -m venv "$APP/venv" || die "python3-venv is missing (Ubuntu: sudo apt install python3-venv)"
"$APP/venv/bin/pip" -q install -r requirements.txt
if [ ! -e "$CONF/config.json" ]; then
  CONF="$CONF" APP="$APP" URL="$URL" python3 - <<'Y'
import json, os, socket, subprocess
def save(conf):
    fd = os.open(os.environ["CONF"] + "/config.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(conf, f, ensure_ascii=False, indent=1)
if os.environ["URL"]:
    save({"url": os.environ["URL"], "port": 8790, "hosts": {"server": {"label": socket.gethostname(), "cmd": ["python3", "-I", os.environ["APP"] + "/agent.py"]}}})
    raise SystemExit
st = json.loads(subprocess.run(["tailscale", "status", "--json"], capture_output=True, text=True, check=True).stdout)
me = st["Self"]
conf = {"name": me["DNSName"].rstrip("."), "bind": next(a for a in me["TailscaleIPs"] if "." in a), "port": 8790, "cert": os.environ["CONF"],
        "mine": True, "nodes": {}, "hosts": {"server": {"label": me["HostName"], "cmd": ["python3", "-I", os.environ["APP"] + "/agent.py"]}}}
save(conf)
Y
fi
NAME="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("name", ""))' "$CONF/config.json")"
if [ -n "$NAME" ] && [ ! -e "$CONF/cert.pem" ]; then
  tailscale cert --cert-file "$CONF/cert.pem" --key-file "$CONF/key.pem" "$NAME" || die "no certificate. Enable HTTPS in the Tailscale admin console, run once: sudo tailscale set --operator=$(id -un)  and run this again"
  chmod 600 "$CONF/key.pem"
fi
if [ -z "${SWAIPI_NO_SERVICE:-}" ]; then
  mkdir -p "$HOME/.config/systemd/user" && cp swaipi.service "$HOME/.config/systemd/user/"
  systemctl --user daemon-reload && systemctl --user enable swaipi.service && systemctl --user restart swaipi.service
  loginctl enable-linger "$(id -un)" 2>/dev/null || echo "Note: to keep it running after you log out: sudo loginctl enable-linger $(id -un)"
fi
PORT="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["port"])' "$CONF/config.json")"
if [ -n "$NAME" ]; then
  echo; echo "OK. Open https://$NAME:$PORT on any device of your Tailscale account. You get in without a password; set one there."
else
  echo; echo "OK. Point your proxy or tunnel to 127.0.0.1:$((PORT + 3)), open $(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["url"])' "$CONF/config.json") and enter this code (good for 10 minutes):"
  SW="$APP/venv/bin/python"; "$SW" "$APP/server.py" code
fi
echo "A new code, for another device or a forgotten password: $APP/venv/bin/python $APP/server.py code"
