"""Example data for screenshots: answers like agent.py, touches nothing. Use it as a host's "cmd" in config.json."""
import json
import sys
import time

now = int(time.time() * 1000)
S = [("checkout", "waiting", "permission prompt", 1), ("website", "busy", None, 6), ("mobile-app", "busy", None, 2), ("docs", "idle", None, 14), ("billing", "idle", None, 70)]
LIST = [{"key": k, "name": k, "cwd": "~/projects/" + k, "status": s, "waitingFor": w, "since": now - m * 60000, "protected": False, "control": True,
         "kind": "codex" if k == "mobile-app" else "claude",
         "last": "Updated the install guide and added an example." if k == "docs" else None} for k, s, w, m in S]
CHAT = {"sig": "1", "model": "Opus 5.6", "mode": "manual", "more": False, "items": [
    {"k": "me", "id": "1", "text": "Add total refunds to the daily report, and check that the sums match the register."},
    {"k": "did", "id": "2", "tools": [{"name": "Read", "what": "reports/daily.py"}, {"name": "Edit", "what": "reports/daily.py"}, {"name": "Bash", "what": "Run the report tests"}]},
    {"k": "it", "id": "3", "text": "The report now has a **refunds** line. I compared three days with the register:\n\n| Day | Report | Register |\n|---|---|---|\n| Monday | 1,240 | 1,240 |\n| Tuesday | 985 | 985 |\n| Wednesday | 1,612 | 1,612 |\n\nAll 48 tests pass. Next I will push the branch."}],
    "ask": {"title": "Bash command\nPush the branch\nDo you want to proceed?", "code": "git push origin daily-report", "multi": False, "cut": False, "fp": "x",
            "options": [{"n": 1, "label": "Yes", "checked": None, "more": ""}, {"n": 2, "label": "Yes, and don't ask again for git push", "checked": None, "more": ""}, {"n": 3, "label": "No", "checked": None, "more": ""}]}}
E = "\x1b["
TERM = {"sig": "1", "width": 100, "cur": None, "text": f"{E}38;5;79m>{E}0m add total refunds to the daily report\n\n{E}38;5;79m●{E}0m Update(reports/daily.py)\n  Added 14 lines, removed 2 lines\n\n"
        f"{E}38;5;79m●{E}0m Bash(pytest tests/test_daily_report.py)\n  48 passed in 6.1s\n\n{E}33mBash command{E}0m\n  git push origin daily-report\n\nDo you want to proceed?\n{E}38;5;79m❯ 1. Yes{E}0m\n  2. Yes, and don't ask again for git push\n  3. No"}


QUEUE = []


def answer(m, a):
    if m == "list":
        return LIST
    if m in ("send", "now"):
        if a["key"] != "checkout":
            QUEUE[:] = [*QUEUE, a["text"]] if m == "send" else []
        return {}
    if m == "chat" and a["key"] == "billing":          # a long one, loaded in parts
        n, all_ = int(a.get("n") or 80), [x for i in range(40) for x in ({"k": "me", "id": f"m{i}", "text": f"Question {i + 1}"}, *({"k": "it", "id": f"a{i}-{j}", "text": f"Answer {i + 1}, part {j + 1}. " + "The invoices were checked against the bank. " * 12} for j in range(4)))]
        return {"same": True} if a.get("sig") == f"b{n}" else dict(CHAT, ask=None, items=all_[-n:], more=len(all_) > n, sig=f"b{n}")
    if m == "chat":
        if a["key"] != "checkout" and QUEUE:
            return dict(CHAT, ask=None, queue=list(QUEUE), sig="q" + str(len(QUEUE)))
        return {"same": True} if a.get("sig") == "1" else CHAT if a["key"] == "checkout" else dict(CHAT, ask=None)
    if m == "screen":
        return {"same": True} if a.get("sig") else TERM
    if m == "commands":
        return [{"name": n, "what": w} for n, w in (("compact", "מסכם את השיחה כדי לפנות מקום"), ("clear", "שיחה חדשה וריקה באותו סשן. הקודמת נשמרת"), ("context", "מה ממלא את חלון ההקשר"), ("code-review", "מחפש באגים בשינויים"), ("deploy", "Build the site and publish it"))]
    if m == "folders":
        return {"folders": ["/home/me/projects/shop", "/home/me/projects/website"], "closed": []}
    if m == "limits":
        now = time.time()
        return {"read": now - 70, "windows": [{"kind": "five", "name": None, "pct": 34, "at": now + 9000}, {"kind": "week", "name": None, "pct": 81, "at": now + 260000},
                {"kind": "model", "name": "Fable", "pct": 12, "at": now + 260000}], "context": {"used": 76800, "size": 1000000, "pct": 7.7, "model": "Opus 5.6"}}
    if m in ("usage", "usage_all"):
        u = {"in": 1200, "out": 84000, "read": 9200000, "write": 410000, "n": 212, "all": 9695200}
        if m == "usage_all":
            return {"from": "2026-12-23", "sessions": [{"key": k, "week": u, "total": u} for k in ("website", "checkout", "docs")]}
        return {"since": "2026-12-20", "total": u, "agents": 520000, "models": [{"model": "Opus 5.6", **u}], "days": [{"day": "2026-12-29", **u, "models": [{"model": "Opus 5.6", **u}]}]}
    if m == "agents":
        return []
    if m == "review_ready":
        return {"ok": True}
    if m == "helper":
        time.sleep(1.5)
        p = a["schema"]["properties"]
        if "parts" in p:
            return {"split": True, "why": "The plan and the search for risks can be done by different models.", "parts": [
                {"id": "a", "title": "Map the schema and plan the upgrade", "who": "claude", "files": True, "needs": [], "prompt": "Read schema.sql and propose an upgrade."},
                {"id": "b", "title": "Check what breaks in the reports", "who": "claude", "files": True, "needs": [], "prompt": "Find every query that reads the orders table."},
                {"id": "c", "title": "Look for risks and data loss", "who": "codex", "files": False, "needs": ["a"], "prompt": "Challenge the plan."}]}
        return {"answer": "Upgrade in two steps.", "disagreements": []} if "answer" in p else {"result": "Done."}
    return {}


for line in sys.stdin:
    q = json.loads(line)
    print(json.dumps({"id": q["id"], "ok": True, "r": answer(q["m"], q.get("a") or {})}), flush=True)
