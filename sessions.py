"""The Claude Code sessions on this computer, and the few tmux operations the agent needs. stdlib only."""
import glob
import json
import os
import re
import socket
import subprocess
import sys
import time

HOME = os.path.expanduser("~")
HOST = socket.gethostname()
KEYS_ARE_NAMES = True          # agent.py keeps the key of a session whose name changed
MAC = sys.platform == "darwin"
if MAC:                      # launchd gives no locale; tmux needs one to print UTF-8
    os.environ["LC_ALL"] = "en_US.UTF-8"


def tmux(*a):
    return subprocess.run(["tmux", *a], capture_output=True, encoding="utf-8", errors="replace", timeout=15)


def alive(pid):
    try:
        os.kill(int(pid), 0)
        return True
    except (OSError, TypeError, ValueError):
        return False


def sessions():
    """Live interactive sessions that run inside tmux. "key" is the session's name."""
    out, seen = [], set()
    for f in sorted(glob.glob(os.path.join(HOME, ".claude/sessions/*.json"))):
        try:
            with open(f) as h:
                s = json.load(h)
        except (OSError, ValueError):
            continue
        pane = (s.get("tmux") or "").rsplit(".", 1)[-1]
        if not alive(s.get("pid")) or not s.get("name") or not re.fullmatch(r"%\d+", pane):
            continue
        key = s["name"] if s["name"] not in seen else f"{s['name']}-{s['pid']}"
        seen.add(key)
        out.append({"pid": s["pid"], "name": s["name"], "key": key, "sid": s.get("sessionId"), "cwd": s.get("cwd"),
                    "status": s.get("status"), "pane": pane})
    return out


def transcript(sid):
    t = glob.glob(os.path.join(HOME, ".claude/projects/*", sid + ".jsonl")) if sid else []
    return t[0] if t else None


def box(pane):
    """What is typed in the input box, without spaces."""
    text, on = "", False
    for line in tmux("capture-pane", "-p", "-t", pane).stdout.splitlines():
        if line.startswith("❯"):
            text, on = "", True
        elif on and line.startswith("─"):
            on = False
        if on:
            text += line
    return re.sub(r"\s", "", text)


def type_line(pane, cmd):
    """Type a command and press Enter only when exactly it is in the box."""
    tmux("send-keys", "-t", pane, "-l", cmd)
    time.sleep(1)
    if box(pane) != "❯" + cmd.replace(" ", ""):
        for _ in range(len(cmd) + 2):
            tmux("send-keys", "-t", pane, "BSpace")
        return False
    tmux("send-keys", "-t", pane, "Enter")
    return True
