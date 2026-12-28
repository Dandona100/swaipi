#!/bin/bash
# Joins this computer to swaipi. Installs only for the current user; needs no administrator.
#   uninstall:  bash ~/.local/share/swaipi/uninstall.sh
set -euo pipefail
SITE="@SITE@" CODE="@CODE@" LINK_HOST="@HOST@" LINK_PORT="@PORT@"
D="$HOME/.local/share/swaipi" S="$HOME/.config/swaipi-agent"
say() { printf '%s\n' "$*"; }
die() { say "ERROR: $*" >&2; exit 1; }
[ "$(id -u)" != 0 ] || die "run this as your own user, not as root"
for c in python3 tmux curl; do
  command -v "$c" >/dev/null 2>&1 || PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"
  command -v "$c" >/dev/null 2>&1 || die "$c is missing. Install it (Ubuntu: sudo apt install $c, Mac: brew install $c) and run this again."
done
python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' || die "Python 3.9 or newer is needed"
[ -e "$S/link.json" ] && die "this computer has already joined. To start over: bash $D/uninstall.sh"
export PATH="$HOME/.local/bin:$PATH"
if ! command -v claude >/dev/null 2>&1 && [ -z "${CW_NO_CLAUDE:-}" ]; then
  say "Installing Claude Code from claude.ai ..."
  curl -fsSL https://claude.ai/install.sh | bash || die "Claude Code did not install"
fi
umask 077
mkdir -p "$D" "$S" "$HOME/claude-work"
for f in agent.py sessions.py; do curl -fsS "$SITE/join/$CODE/$f" -o "$D/$f" || die "could not download $f. The code may have expired."; done
TOKEN="$(curl -fsS -X POST "$SITE/join/$CODE")" || die "the code was not accepted"
[ ${#TOKEN} -ge 40 ] || die "the code was not accepted"
printf '{"host": "%s", "port": %s, "token": "%s"}\n' "$LINK_HOST" "$LINK_PORT" "$TOKEN" > "$S/link.json"
PY="$(command -v python3)"
cat > "$D/uninstall.sh" <<'U'
#!/bin/bash
# Removes swaipi from this computer. Sessions, conversations and sign-ins stay.
systemctl --user disable --now swaipi-agent.service 2>/dev/null
launchctl bootout "gui/$(id -u)/app.swaipi.agent" 2>/dev/null
rm -f "$HOME/.config/systemd/user/swaipi-agent.service" "$HOME/Library/LaunchAgents/app.swaipi.agent.plist" "$HOME/.config/swaipi-agent/link.json"
rm -rf "$HOME/.local/share/swaipi"
echo "Removed. Remove the computer in the site too (Connections)."
U
if [ -n "${CW_NO_SERVICE:-}" ]; then say "OK: joined (no service)"; exit 0; fi
if [ "$(uname -s)" = Darwin ]; then
  P="$HOME/Library/LaunchAgents/app.swaipi.agent.plist"; mkdir -p "$(dirname "$P")"
  cat > "$P" <<X
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Label</key><string>app.swaipi.agent</string>
<key>ProgramArguments</key><array><string>$PY</string><string>-I</string><string>$D/agent.py</string><string>link</string></array>
<key>EnvironmentVariables</key><dict><key>LC_ALL</key><string>en_US.UTF-8</string></dict>
<key>RunAtLoad</key><true/><key>KeepAlive</key><true/><key>AbandonProcessGroup</key><true/></dict></plist>
X
  launchctl bootstrap "gui/$(id -u)" "$P" || die "the service did not start"
else
  mkdir -p "$HOME/.config/systemd/user"
  cat > "$HOME/.config/systemd/user/swaipi-agent.service" <<X
[Unit]
Description=swaipi agent - connects this computer's sessions to the site
[Service]
ExecStart=$PY -I $D/agent.py link
Restart=always
RestartSec=10
KillMode=process
[Install]
WantedBy=default.target
X
  systemctl --user daemon-reload && systemctl --user enable --now swaipi-agent.service || die "the service did not start"
  loginctl enable-linger "$(id -un)" 2>/dev/null || say "Note: to keep it running after you log out: sudo loginctl enable-linger $(id -un)"
fi
say "OK: this computer has joined. It appears in the site within a few seconds."
