"use strict";
/* Swaipi page. Everything that comes from a session is put in the page with textContent
   only: the server's Trusted Types policy makes the browser refuse any HTML string. */
const BRAND = "Swaipi";
const $ = i => document.getElementById(i), B = document.body;
function el(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === "class") e.className = v; else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k === "text") e.textContent = v; else e.setAttribute(k, v === true ? "" : v);
  }
  e.append(...kids.flat().filter(k => k != null && k !== false));
  return e;
}
const store = {get(k, d) { try { return JSON.parse(localStorage.getItem(k)) ?? d } catch { return d } },
               set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)) } catch {} }};
let toastT;
function toast(t) { $("toast").textContent = T(t); $("toast").hidden = false; clearTimeout(toastT); toastT = setTimeout(() => $("toast").hidden = true, 6000) }

/* ---- language: the page's own text is translated where it stands ---- */
{
  const walk = document.createTreeWalker(B, NodeFilter.SHOW_TEXT); let n;
  while ((n = walk.nextNode())) { const t = n.nodeValue.trim(); if (t) n.nodeValue = n.nodeValue.replace(t, () => T(t)) }
  for (const a of ["aria-label", "placeholder"]) document.querySelectorAll(`[${a}]`).forEach(e => e.setAttribute(a, T(e.getAttribute(a))));
  document.title = BRAND;
}
const langPick = () => { const s = el("select", {class: "lang", "aria-label": T("שפה")}, Object.entries(LANGS).map(([k, t]) => el("option", {value: k, text: t}))); s.value = LANG; s.addEventListener("change", async () => { await choose("lang", s.value).catch(() => {}); location.reload() }); return s };
const lookPick = () => { const s = el("select", {class: "lang", "aria-label": T("מראה")}, [["light", T("בהיר")], ["dark", T("כהה")], ["auto", T("כמו המכשיר")]].map(([k, t]) => el("option", {value: k, text: t}))); s.value = LOOK; s.addEventListener("change", () => { store.set("look", s.value); location.reload() }); return s };
$("doorLang").append(langPick());

/* ---- sign-in ---- */
async function api(path, body) {
  const r = await fetch(path, body === undefined ? {} : {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
  const d = await r.json().catch(() => ({err: T("אין גישה מהמכשיר הזה.")}));
  if (!r.ok) throw new Error(d.err || T("הפעולה נכשלה."));
  return d;
}
function doorErr(e) {
  $("doorErr").textContent = /[א-ת]/.test(e.message) ? T(e.message) : T("הכניסה נכשלה. אפשר לנסות שוב.");
  $("doorErr").hidden = false;
}
let me = null;
/* way: know = a device that this server does not know yet, at the owner's own address, in = the owner's account, new = the first account on this server, reset = a new password with a code, code = register this computer */
function doorShow(way) {
  const know = way === "know", acct = way !== "code", fresh = way === "new", reset = way === "reset", has = me.account;
  $("doorErr").hidden = true; $("door").dataset.way = way;
  $("doorTitle").textContent = T(know ? "מכשיר חדש" : fresh ? "יצירת החשבון שלך" : reset ? "סיסמה חדשה" : "כניסה");
  $("doorText").textContent = T(fresh ? "השרת הזה חדש. החשבון הראשון הוא של בעל השרת, והוא נשמר רק כאן." : know || reset || way === "code" ? "את הקוד מקבלים באתר, במחשב שכבר מחובר: הגדרות > חיבור טלפון, או בשרת עצמו עם server.py code." : has ? "" : "עוד לא הוגדרו כאן אימייל וסיסמה. אפשר להגדיר אותם אחרי הכניסה, בהגדרות.");
  $("acct").hidden = !(fresh || reset || way === "in" && me.password); $("codeRow").hidden = !reset; $("pcode").required = reset;
  $("acctGo").textContent = T(fresh ? "יצירת חשבון" : reset ? "שמירה וכניסה" : "כניסה"); $("pass").autocomplete = fresh || reset ? "new-password" : "current-password"; $("pass").minLength = fresh || reset ? 10 : 0;
  $("enrol").hidden = way !== "code" && !know; $("google").hidden = !(me.google && (fresh || way === "in" && has));
  $("forgot").hidden = !(way === "in" && me.password); $("useCode").hidden = way !== "in" || me.known === false; $("doorBack").hidden = !(way === "reset" || way === "code" && me.account);
}
async function door() {
  $("app").hidden = true;
  me = await api("/api/me").catch(e => (doorErr(e), null));
  if (me && !me.in && me.open) { try { await api("/api/open", {}); me.in = true } catch (e) { doorErr(e) } }
  if (me && me.in) { $("door").hidden = true; $("app").hidden = false; connect(); return }
  $("door").hidden = false; if (!me) return;
  if (me.known === false) return doorShow("know");
  doorShow(me.fresh ? "new" : me.account ? "in" : "code");
  const g = new URLSearchParams(location.search).get("g"); if (g) { history.replaceState(null, "", "/"); doorErr(new Error(g === "other" ? "חשבון Google הזה לא מחובר לשרת הזה." : "הכניסה עם Google לא הושלמה. אפשר לנסות שוב.")) }
}
const goGoogle = async link => { location.assign((await api("/api/google/start", {link})).url) };
$("acct").addEventListener("submit", async e => {
  e.preventDefault(); $("doorErr").hidden = true; const way = $("door").dataset.way; $("acctGo").disabled = true;
  try { await api(way === "in" ? "/api/account/login" : "/api/account/new", {email: $("mail").value, password: $("pass").value, code: $("pcode").value}); $("pass").value = $("pcode").value = ""; await door() } catch (x) { doorErr(x) }
  $("acctGo").disabled = false;
});
$("google").addEventListener("click", () => goGoogle(false).catch(doorErr));
$("forgot").addEventListener("click", () => doorShow("reset"));
$("useCode").addEventListener("click", () => doorShow("code"));
$("doorBack").addEventListener("click", () => doorShow("in"));
$("enrol").addEventListener("submit", async e => {
  e.preventDefault(); $("doorErr").hidden = true;
  try {
    if ($("door").dataset.way === "know") { await api("/api/know", {code: $("code").value}); $("code").value = ""; return await door() }
    await api("/api/code", {code: $("code").value}); $("code").value = "";
    door();
  } catch (x) { doorErr(x) }
});

/* ---- connection ---- */
let since = 0, sock, seq = 0, tries = 0, viewNo = 0;
const waiting = new Map();
function connect() {
  sock = new WebSocket(`wss://${location.host}/ws`);
  sock.onopen = () => { tries = 0; since = Date.now(); setTimeout(() => { listSig = ""; draw() }, 15500); $("off").hidden = true; watch(); quiet(ask("prefs", {}).then(followPrefs)); quiet(ask("account", {}).then(noPassword)) };
  sock.onmessage = e => {
    const d = JSON.parse(e.data);
    if (d.t === "res") { const w = waiting.get(d.n); waiting.delete(d.n); if (w) d.ok ? w[0](d.r) : w[1](new Error(d.err)) }
    else if (d.t === "hosts") { projects = d.projects || []; onHosts(d.hosts) }
    else if (d.v !== viewNo) return;
    else if (d.t === "chat") onChat(d.d);
    else if (d.t === "screen") onScreen(d.d);
    else if (d.t === "gone") { $("empty").textContent = T(d.err); $("empty").hidden = false; }
  };
  sock.onclose = async () => {
    for (const w of waiting.values()) w[1](new Error(T("החיבור נותק. כדאי לבדוק אם הפעולה בוצעה.")));
    waiting.clear();
    $("off").hidden = false;
    await new Promise(r => setTimeout(r, Math.min(15000, 800 * 2 ** tries++)));
    const m = await api("/api/me").catch(() => null);
    m && !m.in ? door() : connect();
  };
}
function ask(m, a, host = cur.host) {
  return new Promise((ok, no) => {
    if (!sock || sock.readyState !== 1) return no(new Error(T("אין חיבור לאתר.")));
    waiting.set(++seq, [ok, no]);
    sock.send(JSON.stringify({t: "do", n: seq, m, host, a}));
  });
}
const act = (m, a, host) => ask(m, a, host).catch(e => (toast(e.message), Promise.reject(e)));
const quiet = p => p.catch(() => {});

/* choices kept on the server, so every computer opens the same way */
function followPrefs(p) {
  for (const k of ["lang", "autoSplit"]) if (k in p) store.set(k, p[k]);
  if (p.lang && LANGS[p.lang] && p.lang !== LANG) location.reload();
}
function choose(k, v) { store.set(k, v); return ask("prefs", {set: {[k]: v}}) }

/* ---- projects, parents and usage of a session ---- */
let shut = store.get("shut", []);
const projectName = id => projects.find(p => p.id === id)?.name || (id || "").replace(/^dir:/, "").split("/").pop() || "~";
/* A choice of project; the last line makes a new one. empty: what "none" means here. */
function projectPick(now, empty) {
  const s = el("select", {class: "lang", "aria-label": T("פרויקט")}, el("option", {value: "", text: empty}), projects.map(p => el("option", {value: p.id, text: p.name + (p.folder && p.folder.split("/").pop() !== p.name ? ` (${p.folder})` : "")})), el("option", {value: "+", text: T("פרויקט חדש...")}));
  s.value = projects.some(p => p.id === now) ? now : ""; return s;
}
async function chosen(sel) {
  if (sel.value !== "+") return sel.value || null;
  const i = el("input", {type: "text", maxlength: 60, required: true}); if (!await box(T("פרויקט חדש"), null, T("יצירה"), [{label: T("שם"), el: i}])) return undefined;
  try { return (await act("proj_new", {name: i.value})).id } catch { return undefined }
}
async function editProject(id) {
  const p = projects.find(p => p.id === id); if (!p) return; const i = el("input", {type: "text", maxlength: 60, value: p.name});
  const del = p.folder ? null : el("button", {type: "button", class: "sm", text: T("מחיקת הפרויקט"), onclick: async () => { $("dlg").close(); if (await box(T(`למחוק את ${p.name}?`), T("הסשנים והשיחות לא נמחקים. הסשנים חוזרים לתיקייה שלהם."), T("מחיקה"))) try { await act("proj_del", {id}) } catch {} }});
  if (await box(T("ניהול הפרויקט"), p.folder ? T("הפרויקט הזה הוא התיקייה ") + p.folder + ". " + T("אם משאירים ריק, חוזר השם המקורי.") : null, T("שמירה"), [{label: T("שם"), el: i}], [del])) try { await act("proj_name", {id, name: i.value}) } catch {}
}
const FIXED = "גם אם Claude ישנה את השם, השם הקבוע יחזור מיד, כאן ובאפליקציה של Claude. ריק: Claude קובע את השם.";
async function manage(h, s) {
  const nm = el("input", {type: "text", maxlength: 40, value: s.label || "", placeholder: nameOf(s)}), claude = (s.kind || "claude") === "claude";
  const under = k => h.sessions.filter(x => x.parent === k).flatMap(x => [x.key, ...under(x.key)]), no = new Set([s.key, ...under(s.key)]);
  const pick = projectPick(s.project?.startsWith("dir:") && s.project === "dir:" + s.cwd ? "" : s.project, T("לפי התיקייה: ") + (s.cwd || "~").split("/").pop());
  const up = el("select", {class: "lang"}, el("option", {value: "", text: T("אין")}), h.sessions.filter(x => !no.has(x.key)).map(x => el("option", {value: x.key, text: nameOf(x)}))); up.value = s.parent || "";
  const was = [pick.value, up.value];
  const ok = await box(nameOf(s), claude ? T(FIXED) : null, T("שמירה"), [{label: T("שם קבוע"), el: nm}, {label: T("פרויקט"), el: pick}, {label: T("מתחת לסשן"), el: up}],
    (s.kind || "claude") === "claude" ? [el("button", {type: "button", class: "sm", text: T("שימוש"), onclick: () => { $("dlg").close(); usage(h, s) }})] : []);
  if (!ok) return;
  try {
    if (nm.value.trim() !== (s.label || "")) await act("label", {key: s.key, label: nm.value}, h.id);
    if (up.value !== was[1]) await act("parent_set", {key: s.key, parent: up.value || null}, h.id);
    if (pick.value !== was[0]) { const id = await chosen(pick); if (id !== undefined) await act("proj_put", {key: s.key, id}, h.id) }
  } catch {}
}
const big = n => new Intl.NumberFormat(LANG, {notation: "compact", maximumFractionDigits: 1}).format(n);
const USED = [["out", "פלט"], ["in", "קלט חדש"], ["write", "נכתב למטמון"], ["read", "נקרא מהמטמון"], ["all", "סך הכול"]];
const WHAT_USED = "טוקנים שנרשמו בקובצי השיחה, כולל סוכני המשנה. זו לא עלות ולא אחוז מהמכסה של המנוי.";
const usedTable = (first, rows) => el("div", {class: "tb"}, el("table", {class: "used"}, el("tr", {}, el("th", {text: T(first)}), USED.map(([, t]) => el("th", {text: T(t)}))), rows.map(([n, r]) => el("tr", {}, el("td", {}, n), USED.map(([k]) => el("td", {title: r[k].toLocaleString(LANG), text: big(r[k])}))))));
const dayOf = d => new Date(d + "T12:00").toLocaleDateString(LANG, {day: "numeric", month: "numeric", year: "2-digit"});
/* How much of the subscription is used, as in the Claude app: a ring at the top of the session, and the whole of it by a press. */
const LIM = new Map(), pctOf = n => Math.round(n) + "%", limName = w => w.kind === "five" ? T("5 השעות הנוכחיות") : w.kind === "week" ? T("כל המודלים") : w.name || "";
function whenOf(t) { const d = new Date(t * 1000), day = d.toDateString() === new Date().toDateString(); return d.toLocaleString(LANG, day ? {hour: "2-digit", minute: "2-digit"} : {weekday: "long", day: "numeric", month: "numeric", hour: "2-digit", minute: "2-digit"}) }
async function limits(h, s, force) {
  const k = h.id + "/" + s.key, was = LIM.get(k); if (!force && was && Date.now() - was.t < 120000) return was.r;
  LIM.set(k, {t: Date.now(), r: was?.r}); try { const r = await ask("limits", {key: s.key}, h.id); LIM.set(k, {t: Date.now(), r}); ring(); return r } catch (e) { if (force) throw e }
}
function ring() {
  const s = session(), b = $("lim"), r = s && LIM.get(cur.host + "/" + s.key)?.r, w = r?.windows.find(w => w.kind === "five"); b.hidden = !w || B.classList.contains("g") || other(); if (b.hidden) return;
  b.textContent = Math.round(w.pct); b.style.setProperty("--p", w.pct); b.dataset.high = w.pct >= 80; b.title = T("מכסה ושימוש"); b.setAttribute("aria-label", T(`מכסה ושימוש: ${pctOf(w.pct)}`));
}
const meter = (name, pct, more) => el("div", {class: "meter"}, el("p", {}, el("b", {}, el("bdi", {text: name})), el("span", {text: T(`${pctOf(pct)} בשימוש`)})), (el("div", {class: "bar2", role: "img", "aria-label": pctOf(pct), "data-high": String(pct >= 80)})), el("small", {text: more}));
function drawLimits(D, r) {
  const five = r.windows.filter(w => w.kind === "five"), week = r.windows.filter(w => w.kind !== "five"), c = r.context, one = w => { const m = meter(limName(w), w.pct, w.at ? T(`מתאפס: ${whenOf(w.at)}`) : ""); m.style.setProperty("--p", w.pct + "%"); return m }, out = [];
  out.push(...five.map(one)); if (week.length) out.push(el("h3", {text: T("מכסה שבועית")}), ...week.map(one));
  if (!r.windows.length) out.push(el("p", {class: "n", text: T("אין נתוני מכסה. הם קיימים רק במנוי של Claude.")})); else out.push(el("small", {class: "n", text: T("המכסה משותפת לכל הסשנים בחשבון. נקרא ") + ago(r.read * 1000)}));
  if (c) { out.push(el("h3", {text: T("חלון ההקשר")})); const m = meter(c.model, c.pct || 0, T(`${big(c.used)} מתוך ${big(c.size || 0)} טוקנים`)); m.style.setProperty("--p", (c.pct || 0) + "%"); out.push(m) }
  D.replaceChildren(...out);
}
async function usage(h, s) {
  const top = el("div", {}, el("p", {class: "n", text: T("בודקים את המכסה...")})), more = el("div", {}, el("p", {class: "n", text: T("סופרים...")})), fail = D => e => D.replaceChildren(el("p", {class: "n", text: T(e.message)}));
  const read = () => limits(h, s, true).then(r => drawLimits(top, r), fail(top)); read();
  ask("usage", {key: s.key}, h.id).then(r => more.replaceChildren(el("p", {text: T(`מאז ${dayOf(r.since)}: `) + big(r.total.all) + " · " + T(`תשובות: ${r.total.n}`) + (r.agents ? " · " + T(`מתוכם בסוכני משנה: ${big(r.agents)}`) : "")}),
    usedTable("מודל", r.models.map(m => [el("bdi", {text: m.model}), m])), usedTable("יום", r.days.map(d => [el("bdi", {text: dayOf(d.day), title: d.models.map(m => `${m.model}: ${big(m.all)}`).join("\n")}), d])), el("p", {class: "n", text: T(WHAT_USED)})), fail(more));
  await box(T("שימוש: ") + nameOf(s), null, null, [], [top, el("button", {type: "button", class: "sm", text: T("רענון"), onclick: read}), el("h3", {text: T("פירוט הסשן")}), more]);
}
async function heaviest() {
  const no = ++setNo, S = $("set"), D = el("div", {}, el("h2", {text: T("הסשנים הפתוחים, מהכבד לקל")}), el("p", {class: "n", text: T("לפי שבעת הימים האחרונים. ") + T(WHAT_USED)}), el("p", {class: "n", text: T("סופרים...")})); S.replaceChildren(D);
  const got = await Promise.all(hosts.filter(h => h.up).map(h => ask("usage_all", {}, h.id).then(r => r.sessions.map(x => ({...x, h})), () => []))); if (!here("use", no)) return;
  const all = got.flat().sort((a, b) => b.week.all - a.week.all || b.total.all - a.total.all); D.lastChild.remove();
  D.append(...all.map(x => { const s = x.h.sessions.find(s => s.key === x.key); return row(s ? nameOf(s) : x.key, `${T(x.h.label)} · ${T(`שבוע: ${big(x.week.all)}, מתוכם פלט ${big(x.week.out)}`)} · ${T(`סך הכול: ${big(x.total.all)}`)}`, s && el("button", {class: "sm", text: T("פירוט"), onclick: () => usage(x.h, s)})) }));
  if (!all.length) D.append(el("p", {class: "n", text: T("אין עדיין נתוני שימוש.")}));
}

/* ---- list ---- */
let hosts = [], projects = [], cur = {host: store.get("host", null), key: null}, count = 80, before = new Map();
const openOf = store.get("open", {});
/* how the list is arranged: chosen above it, and kept on this device */
let sortBy = store.get("sort", "project");
function dayName(t) {
  if (!t) return T("פנויים"); const d = new Date(t), n = new Date(); d.setHours(0, 0, 0, 0); n.setHours(0, 0, 0, 0);
  const ago = Math.round((n - d) / 864e5); return ago <= 0 ? T("היום") : ago === 1 ? T("אתמול") : d.toLocaleDateString(LANG, ago < 7 ? {weekday: "long"} : {day: "numeric", month: "long", ...(d.getFullYear() !== n.getFullYear() && {year: "numeric"})});
}
function drawSort() {
  $("sort").replaceChildren(...[["project", "פרויקטים"], ["day", "אחרונים"], ["host", "מכונות"]].filter(([k]) => k !== "host" || hosts.length > 1).map(([k, t]) =>
    el("button", {"aria-pressed": String(k === sortBy), text: T(t), onclick: () => { sortBy = k; store.set("sort", k); draw(); $("list").scrollTop = 0 }})));
}
const NICE = {"permission prompt": T("מבקש אישור לפעולה"), "input needed": T("שאל שאלה")};
function ago(t) {
  const m = Math.max(0, Math.round((Date.now() - t) / 60000));
  if (m < 1) return T("עכשיו"); if (m === 1) return T("לפני דקה"); if (m < 60) return T(`לפני ${m} דקות`);
  const h = Math.round(m / 60); if (h === 1) return T("לפני שעה"); if (h === 2) return T("לפני שעתיים"); if (h < 24) return T(`לפני ${h} שעות`);
  const d = Math.round(h / 24); return d === 1 ? T("אתמול") : d === 2 ? T("לפני יומיים") : T(`לפני ${d} ימים`);
}
const kind = s => s.status === "waiting" ? "wait" : s.status === "busy" ? "work" : "idle";
function line(s) {
  const k = kind(s);
  if (k === "wait") return NICE[s.waitingFor] || T("מחכה לתשובה");
  if (k === "work") { const m = s.since ? Math.round((Date.now() - s.since) / 60000) : 0; return m < 2 ? T("עובד") : T(`עובד כבר ${m} דקות`) }
  return s.since ? T("סיים ") + ago(s.since) : T("פנוי");
}
const nameOf = s => s.label || s.name;
const host = () => hosts.find(h => h.id === cur.host);
const other = () => (session()?.kind || "claude") !== "claude";
const session = () => host()?.sessions.find(s => s.key === cur.key);
function onHosts(h) {
  hosts = h;
  if (!host()) cur.host = (hosts.find(x => x.up) || hosts[0])?.id;
  if (!cur.key) pick();
  for (const x of hosts) for (const s of x.sessions) {
    const id = x.id + "/" + s.key, k = kind(s), was = before.get(id);
    if (was && was !== k) {
      if (k === "wait" && store.get("nWait", false)) notify(x, s, T("מחכה לתשובה שלך"));
      if (k === "idle" && was === "work" && store.get("nDone", false)) notify(x, s, T("סיים לעבוד"));
    }
    before.set(id, k);
  }
  draw();
}
function notify(h, s, text) {
  if (!("Notification" in window) || Notification.permission !== "granted" || (document.hasFocus() && h.id === cur.host && s.key === cur.key)) return;
  const n = new Notification(nameOf(s), {body: text, tag: h.id + "/" + s.key, icon: "/icon-192.png"});
  n.onclick = () => { window.focus(); cur.host = h.id; open(s.key); enter(); n.close() };
}
/* On a phone the list and the session are two screens; "in" shows the second one. */
$("back").addEventListener("click", () => { B.classList.remove("in"); history.state?.in && history.back() });
addEventListener("popstate", () => B.classList.remove("in"));
function enter() { if (!B.classList.contains("in")) { B.classList.add("in"); if (matchMedia("(max-width:700px)").matches) history.pushState({in: true}, "") } }
let install = null;
addEventListener("beforeinstallprompt", e => { e.preventDefault(); install = e });
addEventListener("appinstalled", () => { install = null; toast("האפליקציה הותקנה") });
function pick() {
  const h = host(); if (!h) return;
  const last = h.sessions.find(s => s.key === openOf[h.id]), all = hosts.flatMap(x => x.sessions.map(s => ({x, s}))), at = last ? {x: h, s: last} : all.find(a => kind(a.s) === "wait") || all[0];
  if (at) { cur.host = at.x.id; open(at.s.key) }
}
function open(key) {
  if (key !== cur.key) { drafts.set(cur.host + "/" + cur.key, $("tx").value) }
  if (key !== cur.key || !since0) since0 = seenAt[cur.host + "/" + key] || 0;
  cur.key = key; openOf[cur.host] = key; store.set("open", openOf); store.set("host", cur.host);
  $("tx").value = drafts.get(cur.host + "/" + key) || ""; $("cmds").hidden = true;
  B.classList.remove("g"); clearInterval(tick); setNo++; count = 80; clear(); draw(); showTray(); watch();
}
const drafts = new Map();
function clear() { shown = []; $("queue").replaceChildren(); $("now").hidden = $("toNew").hidden = $("toEnd").hidden = $("toPrev").hidden = true; $("msgs").replaceChildren(); $("ask").replaceChildren(); $("review").replaceChildren(); revSig = ""; $("split").replaceChildren(); splitSig = ""; askFp = null; $("older").hidden = true; rows = []; $("pre").replaceChildren(); $("empty").hidden = true; info = {} }
function watch() {
  viewNo++;
  const on = cur.key && !B.classList.contains("g") && !document.hidden;
  if (sock && sock.readyState === 1) sock.send(JSON.stringify({t: "view", view: on ? {host: cur.host, key: cur.key, view: B.classList.contains("t") || other() ? "term" : "chat", v: viewNo, n: count} : null}));
}
document.addEventListener("visibilitychange", watch);
let listSig = "";
/* Something was done there since it was last open on this computer. */
const seenAt = store.get("seen", {}), born = store.get("born", 0) || (store.set("born", Date.now()), Date.now());
const fresh = (h, s) => !!s.since && s.since > (seenAt[h.id + "/" + s.key] || born) && !(h.id === cur.host && s.key === cur.key);
function saw() { if (cur.key && !document.hidden && !B.classList.contains("g")) { const k = cur.host + "/" + cur.key; if (Date.now() - (seenAt[k] || 0) > 5000) { seenAt[k] = Date.now(); store.set("seen", seenAt) } } }
function draw() {
  saw();
  const g = B.classList.contains("g"), s = session(), h = host();
  const sig = JSON.stringify([sortBy, new Date().toDateString(), cur, g, projects, shut, hosts.map(h => [h.id, h.up, h.sessions.map(s => [s.key, nameOf(s), kind(s), line(s), s.last, fresh(h, s), s.project, s.parent])])]);
  if (sig !== listSig) {
    listSig = sig; drawSort();
    const focus = document.activeElement?.dataset?.at;
    const out = [], cell = (x, s, k) => el("button", {class: "s", "data-key": s.key, "data-at": x.id + "/" + s.key, "aria-current": String(x.id === cur.host && s.key === cur.key && !g), oncontextmenu: e => { e.preventDefault(); manage(x, s) }, onclick: () => { if (x.id !== cur.host) { cur.host = x.id; cur.key = null } open(s.key); enter() }},
      el("i", {class: "lamp " + k}), el("div", {}, el("div", {class: "nm"}, el("b", {text: nameOf(s)}), hosts.length > 1 && el("small", {class: "pcs", text: T(x.label)})), el("span", {text: (s.kind && s.kind !== "claude" ? (s.kind === "codex" ? "Codex" : "Grok") + " · " : "") + line(s)}),
        k === "idle" && s.last && fresh(x, s) ? flow(el("span", {class: "last", text: s.last})) : ""));
    /* those that wait come first, from every computer */
    const wait = hosts.flatMap(x => x.sessions.filter(s => kind(s) === "wait").map(s => cell(x, s, "wait")));
    if (wait.length) out.push(el("h2", {text: T("מחכים לכם")}), ...wait);
    const work = hosts.flatMap(x => x.sessions.filter(s => kind(s) === "work").map(s => ({x, s}))).sort((a, b) => nameOf(a.s).localeCompare(nameOf(b.s)));
    if (work.length) out.push(el("h2", {text: T("עובדים")}), ...work.map(a => cell(a.x, a.s, "work")));
    /* the rest by project, from all the computers together; a session under its parent */
    const order = (a, b) => (b.s.since || 0) - (a.s.since || 0) || nameOf(a.s).localeCompare(nameOf(b.s)), last = r => Math.max(...r.map(a => a.s.since || 0));          // the latest first
    const kids = ({x, s}) => x.sessions.filter(c => c.parent === s.key).map(s => ({x, s}));
    const show = a => kind(a.s) === "idle" || kids(a).some(show);          // one that waits or works is already at the top, and stays here only over its own
    const deep = a => kids(a).flatMap(c => [c, ...deep(c)]);
    const tree = a => {
      const {x, s} = a, mine = kids(a).filter(show).sort(order), id = x.id + "/" + s.key, closed = shut.includes(id), under = deep(a), busy = under.filter(c => kind(c.s) === "work").length;
      return [el("div", {class: "tr"}, cell(x, s, kind(s)), mine.length ? el("button", {class: "fold", "aria-expanded": String(!closed), "aria-label": T(closed ? "הצגת הסשנים שמתחת" : "הסתרת הסשנים שמתחת"), title: busy && closed ? T(`עובדים: ${busy}`) : null,
        text: closed ? `${under.length} ▸` : "▾", onclick: () => { shut = closed ? shut.filter(x => x !== id) : [...shut, id]; store.set("shut", shut); draw() }}) : null), ...(closed || !mine.length ? [] : [el("div", {class: "kids"}, mine.flatMap(tree))])];
    };
    const roots = hosts.flatMap(x => x.sessions.map(s => ({x, s})).filter((a, _, all) => show(a) && !(a.s.parent && all.some(p => p.s.key === a.s.parent && show(p))))), at = new Map();
    for (const a of roots) at.set(a.s.project, [...(at.get(a.s.project) || []), a]);
    if (sortBy === "day") {
      const days = new Map(), idle = hosts.flatMap(x => x.sessions.filter(s => kind(s) === "idle").map(s => ({x, s}))).sort(order);
      for (const a of idle) { const d = dayName(a.s.since); days.set(d, [...(days.get(d) || []), a]) }
      for (const [d, r] of days) out.push(el("h2", {text: d}), ...r.map(a => cell(a.x, a.s, "idle")));
    } else if (sortBy === "host") {
      for (const x of hosts) { const r = roots.filter(a => a.x === x).sort(order); if (r.length) out.push(el("h2", {text: T(x.label)}), ...r.flatMap(tree)) }
    } else {
      const plain = id => { const p = projects.find(p => p.id === id); return !p || p.folder && p.name === (p.folder.split("/").pop() || "~") }, lone = [];
      for (const [id, r] of [...at]) if ((r.length === 1 || id === "dir:~") && plain(id)) { lone.push(...r); at.delete(id) }          // a folder with one session needs no heading of its own, and a home folder is not a project
      for (const [id, r] of [...at].sort((a, b) => last(b[1]) - last(a[1]))) out.push(el("h2", {class: "proj"}, el("button", {title: T("ניהול הפרויקט"), onclick: () => editProject(id)}, el("bdi", {text: projectName(id)}))), ...r.sort(order).flatMap(tree));
      if (lone.length) out.push(el("h2", {text: T(at.size ? "סשנים אחרים" : "סשנים")}), ...lone.sort(order).flatMap(tree));
    }
    const off = hosts.filter(x => !x.up), soon = Date.now() - since < 15000;
    if (!out.length) out.push(el("h2", {text: T(off.length < hosts.length ? "אין סשנים פתוחים" : "מתחברים למחשב...")}));
    if (off.length && !soon) out.push(el("p", {class: "gone", text: T("אין חיבור: ") + off.map(x => T(x.label)).join(", ")}));
    $("list").replaceChildren(...out);
    if (focus) [...$("list").querySelectorAll(".s")].find(b => b.dataset.at === focus)?.focus();
  }
  for (const [id, p] of [["gear", "set"], ["goConn", "conn"], ["goAgents", "agents"]]) g && page === p ? $(id).setAttribute("aria-current", "page") : $(id).removeAttribute("aria-current");
  $("ttl").textContent = g ? T(PAGES[page]) : s ? nameOf(s) : cur.key ? T("הסשן לא פעיל כרגע") : "";
  $("ttl").classList.toggle("can", !g && !!s); $("ttl").title = !g && s ? T("שם, פרויקט וסשן אב") : "";
  $("sub").textContent = g ? "" : s ? (hosts.length > 1 ? T(h.label) + " · " : "") + line(s) : ""; ring(); if (s && h?.up && !g && !other() && !document.hidden) quiet(limits(h, s));
  $("stop").hidden = g || !s || s.status !== "busy";
  const waits = hosts.reduce((n, h) => n + h.sessions.filter(s => kind(s) === "wait").length, 0);
  try { waits ? navigator.setAppBadge?.(waits) : navigator.clearAppBadge?.() } catch {}
  document.title = waits ? `(${waits}) ${BRAND}` : BRAND;
  B.classList.toggle("x", !g && !!s && other());
  $("rev").hidden = g || !s || other(); $("rev").disabled = s?.review?.state === "run";
  drawReview(s?.review); drawSplit(s?.split);
  if (s && !$("empty").hidden) { $("empty").hidden = true; watch() }
  chips();
}
$("ttl").addEventListener("click", () => { const s = session(); if (s && !B.classList.contains("g")) manage(host(), s) });
setInterval(draw, 30000);

/* ---- conversation ---- */
let shown = [], info = {}, askFp = null;
function inline(t) {
  const out = [], re = /`([^`\n]+)`|\*\*([^*\n]+)\*\*|\[([^\]\n]+)\]\((https:\/\/[^\s)]+)\)|(https:\/\/[^\s<>()"']+[^\s<>()"'.,;:!?])/g;
  let at = 0, m;
  while ((m = re.exec(t))) {
    out.push(t.slice(at, m.index)); at = re.lastIndex;
    if (m[1]) out.push(el("code", {text: m[1]})); else if (m[2]) out.push(el("b", {}, inline(m[2])));
    else out.push(el("a", {href: m[4] || m[5], target: "_blank", rel: "noopener noreferrer", title: m[4], text: m[3] || m[5]}));
  }
  out.push(t.slice(at));
  return out.filter(x => x !== "").flatMap(x => typeof x === "string" ? x.split(/<br\s*\/?>/i).flatMap((y, n) => n ? [el("br"), y] : [y]) : [x]);
}
/* Direction by what the text mostly is, not by its first word: a Hebrew sentence may open with "Codex". */
function flow(e) {
  let t = ""; const w = document.createTreeWalker(e, NodeFilter.SHOW_TEXT); while (w.nextNode()) if (!w.currentNode.parentElement.closest("code")) t += w.currentNode.nodeValue;
  const he = (t.match(/[\u0590-\u05ff]/g) || []).length, la = (t.match(/[A-Za-z\u00c0-\u024f]/g) || []).length;
  if (he || la) e.dir = he >= la * .4 ? "rtl" : "ltr"; return e;
}
function rich(t) { const out = blocks(t); for (const e of out) if (e.tagName !== "PRE") { flow(e); e.querySelectorAll("td,th").forEach(flow) } return out }
function blocks(t) {
  const out = [], L = t.split("\n"); let i = 0;
  const cells = l => l.trim().replace(/^\||\|$/g, "").split("|").map(c => c.trim());
  while (i < L.length) {
    const l = L[i]; let m;
    if ((m = l.match(/^\s*(```+|~~~+)/))) {
      const b = []; for (i++; i < L.length && !L[i].trim().startsWith(m[1]); i++) b.push(L[i]);
      i++; out.push(el("pre", {}, el("code", {text: b.join("\n")})));
    } else if (/^\s*\|.*\|/.test(l) && /^\s*\|?[\s:|-]+$/.test(L[i + 1] || "") && (L[i + 1] || "").includes("-")) {
      const head = cells(l), body = []; for (i += 2; i < L.length && /^\s*\|/.test(L[i]); i++) body.push(cells(L[i]));
      out.push(el("div", {class: "tb"}, el("table", {}, el("tr", {}, head.map(c => el("th", {}, inline(c)))), body.map(r => el("tr", {}, r.map(c => el("td", {}, inline(c))))))));
    } else if ((m = l.match(/^#{1,6}\s+(.*)/))) { out.push(el("h3", {}, inline(m[1]))); i++ }
    else if (/^\s*>/.test(l)) { const b = []; for (; i < L.length && /^\s*>/.test(L[i]); i++) b.push(L[i].replace(/^\s*>\s?/, "")); out.push(el("blockquote", {}, rich(b.join("\n")))) }
    else if ((m = l.match(/^\s*([-*]|\d+[.)])\s+/))) {
      const num = /\d/.test(m[1]), it = [], from = parseInt(m[1]);
      for (; i < L.length && L[i].trim(); i++) { const x = L[i].match(/^\s*([-*]|\d+[.)])\s+(.*)/); if (x) { if (/\d/.test(x[1]) !== num && !/^\s/.test(L[i])) break; it.push(x[2]) } else it[it.length - 1] += " " + L[i].trim() }
      out.push(el(num ? "ol" : "ul", {start: num && from > 1 ? from : null}, it.map(x => el("li", {}, inline(x)))));
    } else if (!l.trim() || /^\s*<br\s*\/?>\s*$/i.test(l) || /^\s*([-*_])\1{2,}\s*$/.test(l)) i++;
    else { const b = []; for (; i < L.length && L[i].trim() && !/^\s*(```|~~~|#{1,6}\s|>|\||[-*]\s|\d+[.)]\s)/.test(L[i]); i++) b.push(L[i]); if (!b.length) b.push(L[i++]);
      const p = el("p"); b.forEach((x, n) => p.append(...(n ? [el("br")] : []), ...inline(x))); out.push(p) }
  }
  return out;
}
const KIND = {Edit: "e", Write: "e", MultiEdit: "e", NotebookEdit: "e", Bash: "c", Read: "r", Grep: "s", Glob: "s", WebSearch: "w", WebFetch: "w", Agent: "a", Task: "a"};
const SAY = {e: [T("עריכת קובץ אחד"), T("עריכת # קבצים")], c: [T("פקודה אחת"), T("# פקודות")], r: [T("קריאת קובץ אחד"), T("קריאת # קבצים")], s: [T("חיפוש אחד בקבצים"), T("# חיפושים בקבצים")], w: [T("פנייה אחת לאינטרנט"), T("# פניות לאינטרנט")], a: [T("סוכן משנה אחד"), T("# סוכני משנה")], o: [T("פעולה אחת נוספת"), T("# פעולות נוספות")]};
function did(tools) {
  const n = {}; for (const t of tools) { const k = KIND[t.name] || "o"; (n[k] ||= new Set()).add("er".includes(k) ? t.what : {}) }
  const text = Object.entries(n).map(([k, v]) => v.size === 1 ? SAY[k][0] : SAY[k][1].replace("#", v.size)).join(", ");
  return el("details", {class: "did"}, el("summary", {text}), el("ul", {}, tools.slice(-60).map(t => el("li", {}, el("b", {text: t.name + " "}), el("bdi", {text: t.what})))));
}
function node(i) {
  if (i.k === "me") return flow(el("div", {class: "me", text: i.text.replace(/(^|\n)(\[(?:תמונה|\d+ תמונות)\])$/, (_, a, b) => a + T(b))}));
  if (i.k === "it") return el("div", {class: "it"}, rich(i.text));
  if (i.k === "did") return did(i.tools);
  return el("div", {class: "note", text: T(i.text)});
}
function onChat(d) {
  const c = $("chat"), low = c.scrollHeight - c.scrollTop - c.clientHeight < 90, first = !shown.length, was = c.scrollHeight, M = $("msgs");
  M.querySelectorAll(".sending").forEach(e => e.remove());
  M.querySelectorAll(".new").forEach(e => e.remove());
  const sig = d.items.map(i => JSON.stringify(i)), ids = d.items.map(i => i.id);
  const cut = shown.length ? shown.findIndex(x => x.id === ids[0]) : -1;
  if (cut > 0) { for (let i = 0; i < cut; i++) M.firstChild.remove(); shown.splice(0, cut) }
  else if (cut < 0) { M.replaceChildren(); shown = [] }
  d.items.forEach((i, n) => {
    if (shown[n]?.sig === sig[n]) return;
    const e = node(i), old = M.children[n];
    if (old) { if (old.open) e.open = true; old.replaceWith(e) } else M.append(e);
    shown[n] = {id: i.id, sig: sig[n]};
  });
  while (M.children.length > d.items.length) M.lastChild.remove();
  shown.length = d.items.length;
  $("queue").replaceChildren(...(d.queue || []).map(t => el("div", {class: "wait"}, flow(el("div", {class: "me", text: t})), el("small", {text: T("בתור. Claude יקרא את ההודעה כשיסיים את השלב הנוכחי.")}))));
  waits = !!(d.queue || []).length; $("now").hidden = !waits || Date.now() < hurried;
  const at = d.items.findIndex(i => i.k !== "me" && Date.parse(i.t) > since0); if (since0 && at > 0) M.children[at].before(el("div", {class: "new", text: T("חדש")}));
  if (first) $("toNew").hidden = !(since0 && at > 0);
  info = d; $("older").hidden = !d.more || count >= 600;
  drawAsk(d.ask); chips();
  if (first && older) { c.scrollTop = c.scrollHeight - older; older = 0; if (seek) toPrev() } else if (low || first) c.scrollTop = c.scrollHeight;
}
let older = 0, since0 = 0;
const ends = () => { const c = $("chat"); $("toEnd").hidden = c.scrollHeight - c.scrollTop - c.clientHeight < 160; const n = c.querySelector(".new"); if (n && n.getBoundingClientRect().top > c.getBoundingClientRect().top - 20) $("toNew").hidden = true; $("toPrev").hidden = $("toEnd").hidden || !before1() && $("older").hidden };
/* The person's last message above the top of the window. */
const before1 = () => { const top = $("chat").getBoundingClientRect().top; return [...$("msgs").children].filter(e => e.classList.contains("me") && e.getBoundingClientRect().top < top + 58).pop() };
let seek = false;
function toPrev() { const e = before1(); if (e) { seek = false; return e.scrollIntoView({block: "start", behavior: "smooth"}) } seek = !$("older").hidden; if (seek) $("older").click() }          // not among those that were loaded: load more, and then go
$("toPrev").addEventListener("click", toPrev);
$("chat").addEventListener("scroll", ends, {passive: true});
$("toEnd").addEventListener("click", () => $("chat").scrollTo({top: $("chat").scrollHeight, behavior: "smooth"}));
$("toNew").addEventListener("click", () => { $("toNew").hidden = true; $("chat").querySelector(".new")?.scrollIntoView({block: "start", behavior: "smooth"}) });
$("now").addEventListener("click", () => sendNow());
let hurried = 0, waits = false;          // pressed: the button goes away at once, and comes back only if the messages still wait
async function sendNow() { hurried = Date.now() + 12000; $("now").hidden = true; setTimeout(() => { if (Date.now() >= hurried) $("now").hidden = !waits }, 12100); if ($("tx").value.trim() || files().all.length) return send("now"); $("now").disabled = true; try { await act("now", {key: cur.key}) } catch {} finally { $("now").disabled = false } }
$("older").addEventListener("click", () => { older = $("chat").scrollHeight - $("chat").scrollTop; count = Math.min(600, count * 3); shown = []; watch() });
const HEB = [[/^Yes$/, T("אישור")], [/^No$/, T("דחייה")], [/^Yes, and (don't ask again|always allow)/, T("אישור תמיד לפעולה הזו")], [/^Yes, and switch to auto mode/, T("אישור, ומעבר למצב אוטומטי")],
  [/^Submit answers$/, T("שליחת התשובות")], [/^Cancel$/, T("ביטול")], [/^Type something else$/, T("תשובה אחרת, בטרמינל")]];
function drawAsk(q) {
  if ((q?.fp || null) === askFp) return;
  askFp = q?.fp || null;
  if (!q) return $("ask").replaceChildren();
  const perm = /Do you want to|Would you like to/.test(q.title), box = el("div", {class: "ask"});
  const go = extra => async () => {
    box.querySelectorAll("button").forEach(b => b.disabled = true);
    try { await act("answer", {key: cur.key, fp: q.fp, ...extra}) } catch { askFp = null; drawAsk(null); watch() }
  };
  if (perm) box.append(el("strong", {text: T("לאשר את הפעולה הזו?")}));
  const say = perm ? q.title.split("\n").filter(l => !/^(Do you want to|Would you like to) (proceed|continue)\?$/.test(l.trim())).join("\n") : q.title;
  if (say) box.append(flow(el("p", {text: say})));
  if (q.code) box.append(el("code", {text: q.code}));
  if (q.cut) box.append(el("p", {text: T("השאלה ארוכה ולא נכנסת כולה. כדאי לראות אותה בטרמינל לפני שעונים.")}));
  box.append(el("div", {class: "opts"}, q.options.slice(0, 9).map((o, n) => {
    const h = HEB.find(([r]) => r.test(o.label)), other = /^Type something else$/.test(o.label);
    return el("button", {class: n || q.multi ? "no" : "go", "aria-pressed": o.checked == null ? null : String(o.checked), onclick: other ? () => view(true) : go({n: o.n})},
      (o.checked ? "✓ " : "") + (h ? h[1] : o.label), h && !/^(Yes|No|Cancel|Submit answers|Type something else)$/.test(o.label) ? el("small", {text: o.label}) : null, o.more ? el("small", {text: o.more}) : null);
  })));
  box.append(el("div", {class: "more"}, q.multi ? el("button", {class: "go", onclick: go({nav: "next"}), text: T("המשך")}) : null,
    q.options.length ? null : el("button", {class: "go", onclick: () => view(true), text: T("פתיחה בטרמינל")})));
  $("ask").replaceChildren(box);
}
/* ---- code review ---- */
const SCOPE = {uncommitted: T("שינויים שעוד לא נשמרו ב-git"), last: T("השמירה האחרונה (commit)"), branch: T("כל מה שנוסף בענף")}, SEV = {high: T("חמור"), medium: T("בינוני"), low: T("קל")};
let revSig = "";
function drawReview(r) {
  const sig = JSON.stringify([cur, r]); if (sig === revSig) return; revSig = sig;
  const R = $("review"), at = {...cur}, c = $("chat"), low = c.scrollHeight - c.scrollTop - c.clientHeight < 90;
  if (!r) return R.replaceChildren();
  const close = text => el("button", {class: "no", text, onclick: () => quiet(act("review_close", {key: at.key}, at.host))}), b = el("div", {class: "rev"});
  if (r.state === "run") b.append(el("strong", {text: T("Codex בודק את הקוד")}), el("p", {text: T(`${SCOPE[r.scope]}. זה יכול לקחת כמה דקות, ואפשר להמשיך לעבוד.`)}), el("div", {class: "acts"}, close(T("עצירה"))));
  else if (r.state === "err") b.append(el("strong", {text: T("הבדיקה של Codex לא הושלמה")}), el("p", {text: T(r.err)}), el("div", {class: "acts"}, close(T("סגירה"))));
  else {
    const F = r.findings, picks = [];
    b.append(el("strong", {text: F.length ? F.length === 1 ? T("Codex מצא בעיה אחת") : T(`Codex מצא ${F.length} בעיות`) : T("Codex לא מצא בעיות")}), flow(el("p", {text: r.summary})));
    for (const f of F) {
      const i = el("input", {type: "checkbox", checked: f.severity !== "low"}); picks.push([i, f]);
      b.append(el("label", {class: "find"}, i, el("div", {}, el("b", {}, el("span", {class: "sev " + f.severity, text: SEV[f.severity]}), " " + f.title), flow(el("p", {text: f.detail})), el("code", {text: `${f.file}:${f.line}`}))));
    }
    const left = [r.held?.length ? T(`לא נשלחו קבצים שנראים כמו סודות: ${r.held.join(", ")}.`) : "", r.hidden ? (r.hidden === 1 ? T("הוסתרה שורה אחת שנראית כמו סוד.") : T(`הוסתרו ${r.hidden} שורות שנראות כמו סודות.`)) : ""].filter(Boolean).join(" ");
    if (left) b.append(el("p", {class: "n", text: left}));
    b.append(el("div", {class: "acts"}, F.length ? el("button", {class: "go", text: T("שליחה ל-Claude לתיקון"), onclick: async e => {
      const on = picks.filter(([i]) => i.checked).map(([, f]) => f); if (!on.length) return toast(T("לא נבחרה אף בעיה."));
      const btn = e.currentTarget; btn.disabled = true;
      const t = T(`Code Review של Codex על ${r.dir} (${SCOPE[r.scope]}). תבדוק כל ממצא מול הקוד לפני שאתה מתקן. מה שנכון - תתקן, ומה שלא נכון - תסביר בקצרה למה.\n\n`) + on.map((f, n) => `${n + 1}. [${SEV[f.severity]}] ${f.file}:${f.line} - ${f.title}\n${f.detail}`).join("\n\n");
      try { await act("send", {key: at.key, text: t}, at.host); await act("review_close", {key: at.key}, at.host) } catch { btn.disabled = false }
    }}) : null, close(T("סגירה"))));
  }
  R.replaceChildren(b); if (low) c.scrollTop = c.scrollHeight;
}
$("rev").addEventListener("click", async () => {
  const at = {...cur}; let r; $("rev").disabled = true;
  try { r = await act("review_scopes", {key: at.key}, at.host) } catch { return } finally { $("rev").disabled = false }
  if (!r.scopes.length) return toast(T("אין שינויים לבדוק בפרויקט הזה."));
  const sel = el("select", {}, r.scopes.map(s => el("option", {value: s.id, text: `${SCOPE[s.id]} (${s.files === 1 ? T("קובץ אחד") : s.files + T(" קבצים")})`})));
  if (await box(T("Code Review של Codex"), null, T("התחלה"), [{label: T("מה לבדוק"), el: sel}], [el("p", {}, T("תיקייה: "), el("bdi", {dir: "ltr", text: r.dir}), r.branch ? [el("br"), T("ענף: "), el("bdi", {dir: "ltr", text: r.branch})] : null),
    el("p", {text: T("השינויים נשלחים ל-OpenAI דרך חשבון ה-ChatGPT שמחובר ל-Codex, והבדיקה משתמשת במכסה שלו.")})])) quiet(act("review_start", {key: at.key, scope: sel.value, lang: LANG}, at.host));
});
/* ---- a task split between helpers ---- */
let splitSig = "";
const WHO = {claude: "Claude", codex: "Codex"}, STEP = {wait: T("ממתין"), run: T("עובד"), done: T("הסתיים"), err: T("נכשל")};
function drawSplit(r) {
  const sig = JSON.stringify([cur, r]); if (sig === splitSig) return; splitSig = sig;
  const S = $("split"), at = {...cur}, c = $("chat"), low = c.scrollHeight - c.scrollTop - c.clientHeight < 90;
  if (!r) return S.replaceChildren();
  const go = (m, a = {}) => act(m, {key: at.key, ...a}, at.host), b = el("div", {class: "rev"}), close = text => el("button", {class: "no", text, onclick: () => quiet(go("split_close"))});
  const head = (t, p) => b.append(el("strong", {text: t}), p ? flow(el("p", {text: p})) : "");
  const parts = pick => el("ol", {class: "parts"}, r.parts.map(p => {
    const needs = p.needs.map(n => r.parts.find(x => x.id === n)?.title).filter(Boolean);
    return el("li", {}, el("div", {class: "part"}, el("div", {}, el("b", {text: p.title}), el("small", {text: p.err ? T(p.err) : needs.length ? T(`אחרי: ${needs.join(", ")}`) : p.files ? T("קורא את קובצי הפרויקט") : T("עובד במקביל לאחרים")})),
      pick ? pick(p) : [el("span", {class: "sev", text: WHO[p.who]}), el("span", {class: "step " + p.state, text: STEP[p.state]})],
      p.state === "done" ? el("button", {class: "chip", text: T("תוצאה"), onclick: async () => { try { const x = await go("split_part", {id: p.id}); box(p.title, null, null, [], [el("div", {class: "it long"}, rich(x.text))]) } catch {} }}) : null),
      pick ? el("details", {}, el("summary", {text: T("מה הוא יקבל")}), flow(el("p", {text: p.prompt}))) : null);
  }));
  if (r.state === "plan") { head(T("בודקים איך לפצל את המשימה"), r.task.slice(0, 300)); b.append(el("div", {class: "acts"}, close(T("עצירה")))) }
  else if (r.state === "err") { head(T("המשימה המפוצלת לא הושלמה"), T(r.err)); if (r.parts.length) b.append(parts()); b.append(el("div", {class: "acts"}, close(T("סגירה")))) }
  else if (r.state === "ready" && !r.parts.length) {
    head(T("אין טעם לפצל את המשימה הזו"), r.why);
    b.append(el("div", {class: "acts"}, el("button", {class: "go", text: T("שליחה רגילה לסשן"), onclick: async e => { const x = e.currentTarget; x.disabled = true; try { await go("send", {text: r.task}); await go("split_close") } catch { x.disabled = false } }}), close(T("סגירה"))));
  } else if (r.state === "ready") {
    const who = {};
    head(T(`החלוקה המוצעת: ${r.parts.length} חלקים`), r.why);
    b.append(parts(p => { const s = el("select", {class: "lang", "aria-label": T("מי עושה")}, r.have.map(w => el("option", {value: w, text: WHO[w]}))); s.value = p.who; s.addEventListener("change", () => who[p.id] = s.value); return s }),
      el("p", {class: "n", text: T("העוזרים רק קוראים ומציעים, ולא משנים קבצים. Codex מקבל טקסט בלבד, והוא נשלח ל-OpenAI. כל חלק משתמש במכסה.")}),
      el("div", {class: "acts"}, el("button", {class: "go", text: T("התחלה"), onclick: e => { e.currentTarget.disabled = true; quiet(go("split_go", {who})) }}), close(T("ביטול"))));
  } else if (r.state !== "done") { head(r.state === "merge" ? T("מאחדים את התוצאות") : T("העוזרים עובדים"), T("אפשר להמשיך לעבוד בינתיים.")); b.append(parts(), el("div", {class: "acts"}, close(T("עצירה")))) }
  else {
    head(T("התוצאה המאוחדת")); b.append(el("div", {class: "it"}, rich(r.answer)));
    if (r.disagree.length) b.append(el("div", {class: "dis"}, el("b", {text: T("כאן העוזרים לא הסכימו")}), el("ul", {}, r.disagree.map(x => flow(el("li", {}, inline(x)))))));
    b.append(el("details", {}, el("summary", {text: T("החלקים")}), parts()), el("div", {class: "acts"}, el("button", {class: "go", text: T("שליחה לסשן לביצוע"), onclick: async e => {
      const x = e.currentTarget; x.disabled = true;
      const t = T(`כמה עוזרים עבדו על המשימה הזו וזו התוצאה המאוחדת. תבדוק אותה מול הקוד ותבצע. שינוי במסד נתונים חי - רק אחרי אישור שלי.\n\nהמשימה:\n${r.task}\n\nהתוצאה:\n${r.answer}`) + (r.disagree.length ? "\n\n" + T("כאן העוזרים לא הסכימו") + ":\n- " + r.disagree.join("\n- ") : "");
      try { await go("send", {text: t}); await go("split_close") } catch { x.disabled = false }
    }}), close(T("סגירה"))));
  }
  S.replaceChildren(b); if (low) c.scrollTop = c.scrollHeight;
}
$("doSplit").addEventListener("click", async () => {
  const t = $("tx").value.trim(); if (!t) { toast("כתבו קודם את המשימה, ואז לחצו על פיצול."); return $("tx").focus() }
  $("doSplit").disabled = true;
  try { await act("split_start", {key: cur.key, task: t, lang: LANG, auto: store.get("autoSplit", false)}); $("tx").value = "" } catch {} finally { $("doSplit").disabled = false }
});
const MODELS = ["Opus 5.6", "Opus 5.5", "Opus 5", "Opus 4.8", "Opus 4.7", "Opus 4.6", "Sonnet 5.6", "Sonnet 5.5", "Haiku 5.5", "Fable 5.2", "Fable 5.1"];
const MODES = [["manual", T("אישור לפני פעולות")], ["acceptEdits", T("עריכה בלי אישור")], ["auto", T("אוטומטי")], ["plan", T("תכנון בלבד")]];
let busyChip = null;
function fill(sel, opts, val, none) {
  const sig = JSON.stringify([opts, val]); if (sel.dataset.sig === sig || document.activeElement === sel && !busyChip) return;
  sel.dataset.sig = sig;
  if (!opts.some(o => o[0] === val)) opts = [[val || "", val ? none + val : none], ...opts];
  sel.replaceChildren(...opts.map(([v, t]) => el("option", {value: v, text: t}))); sel.value = val || "";
}
function chips() {
  if (busyChip) return;
  const s = session(), can = s && kind(s) === "idle";
  fill($("model"), MODELS.map(m => [m, m]), info.model, info.model ? "" : T("מודל"));
  fill($("mode"), MODES, info.mode === "bypass" ? "bypass" : info.mode, info.mode === "bypass" ? T("ללא אישורים: ") : T("הרשאות"));
  $("model").disabled = !can; $("mode").disabled = !s || kind(s) === "wait";
  $("model").title = can ? "" : T("אפשר להחליף מודל כשהסשן פנוי");
}
for (const [id, m, key] of [["model", "model", "label"], ["mode", "mode", "mode"]]) $(id).addEventListener("change", async e => {
  const v = e.target.value; busyChip = id; e.target.disabled = true;
  try { await act(m, {key: cur.key, [key]: v}); info[id] = v } catch {} finally { busyChip = null; e.target.dataset.sig = ""; e.target.blur(); chips(); watch() }
});
async function send(how = "send") {
  const words = $("tx").value.trim(), box = files(); if (!words && !box.all.length || $("send").disabled) return; if (!box.ready()) return toast("הקבצים עוד עולים. רגע אחד.");
  const sent = box.take(), t = [words, ...sent.map(f => f.path)].filter(Boolean).join("\n"), at = {...cur}, e = el("div", {class: "me sending", text: t});
  $("tx").value = ""; $("send").disabled = true; $("msgs").append(e); $("chat").scrollTop = $("chat").scrollHeight;
  try { await act(how, {key: at.key, text: t}, at.host) }
  catch { e.remove(); if (cur.key === at.key && cur.host === at.host) $("tx").value = words + ($("tx").value ? "\n" + $("tx").value : ""); else drafts.set(at.host + "/" + at.key, words); box.put(sent) }
  finally { $("send").disabled = false }
}
$("f").addEventListener("submit", e => { e.preventDefault(); send() });
/* "/" at the start opens the commands of the session. Choosing one writes it; nothing is sent. */
const COM = new Map(); let comAt = 0;
function comShow() {
  const m = /^\/([\w:.-]*)$/.exec($("tx").value), k = cur.host + "/" + cur.key, L = $("cmds"); if (!m || !cur.key) return void (L.hidden = true);
  if (!COM.has(k)) { COM.set(k, null); ask("commands", {key: cur.key}).then(r => { COM.set(k, r); comShow() }, () => COM.delete(k)) }
  const w = m[1].toLowerCase(), all = (COM.get(k) || []).filter(c => c.name.toLowerCase().includes(w)); all.sort((a, b) => !a.name.toLowerCase().startsWith(w) - !b.name.toLowerCase().startsWith(w));
  comAt = 0; L.replaceChildren(...all.slice(0, 60).map((c, n) => el("button", {type: "button", role: "option", "aria-selected": String(!n), onclick: () => comPick(c.name)}, el("b", {text: "/" + c.name}), c.what ? flow(el("span", {text: T(c.what)})) : null))); L.hidden = !all.length;
}
function comPick(n) { $("tx").value = "/" + n + " "; $("cmds").hidden = true; $("tx").focus() }
function comKey(e) {
  const L = $("cmds"), all = [...L.children]; if (L.hidden || e.isComposing) return false;
  if (e.key === "Escape") L.hidden = true;
  else if (e.key === "ArrowDown" || e.key === "ArrowUp") { all[comAt].setAttribute("aria-selected", "false"); comAt = (comAt + (e.key === "ArrowDown" ? 1 : all.length - 1)) % all.length; all[comAt].setAttribute("aria-selected", "true"); all[comAt].scrollIntoView({block: "nearest"}) }
  else if (e.key === "Tab" || e.key === "Enter" && !e.shiftKey && !e.ctrlKey && !e.metaKey && $("tx").value !== all[comAt].firstChild.textContent) all[comAt].click();
  else return false;
  e.preventDefault(); return true;
}
$("tx").addEventListener("input", comShow); $("tx").addEventListener("blur", () => setTimeout(() => $("cmds").hidden = true, 200));
$("tx").addEventListener("keydown", e => { if (comKey(e)) return; if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); return sendNow() } if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); send() } });
$("stop").addEventListener("click", () => quiet(act("stop", {key: cur.key})));
/* Files on their way: shown as chips with a small picture, sent with the message. "up" uploads one and returns {path}. */
function tray(up) {
  const E = el("div", {class: "tray", hidden: true}), all = []; let changed = () => {};
  const draw = () => { E.hidden = !all.length; E.replaceChildren(...all.map(f => el("div", {class: "file" + (f.path ? "" : " up")}, f.url ? Object.assign(new Image(), {src: f.url, alt: ""}) : el("span", {class: "ext", text: (f.name.split(".").pop() || "").slice(0, 4)}),
    el("bdi", {text: f.name}), f.path ? null : el("small", {text: T("מעלים...")}), el("button", {type: "button", class: "x", "aria-label": T(`הסרת ${f.name}`), text: "×", onclick: () => drop(f)})))); changed() };
  const drop = f => { const i = all.indexOf(f); if (i >= 0) all.splice(i, 1); f.url && URL.revokeObjectURL(f.url); draw() };
  const add = async files => { for (const x of files) {
    if (x.size > 10 << 20) { toast("הקובץ גדול מדי. אפשר לצרף עד 10MB."); continue } if (all.length >= 8) { toast("אפשר לצרף עד 8 קבצים בהודעה."); break }
    const name = x.name && x.name !== "image.png" ? x.name : `image-${new Date().toTimeString().slice(0, 8).replaceAll(":", "")}.png`, f = {name, url: /^image\/(png|jpe?g|gif|webp)$/.test(x.type) ? URL.createObjectURL(x) : null}; all.push(f); draw();
    const data = await new Promise(ok => { const r = new FileReader(); r.onload = () => ok(r.result.slice(r.result.indexOf(",") + 1)); r.onerror = () => ok(null); r.readAsDataURL(x) });
    try { if (data == null) throw 0; const r = await up(name, data); f.path = r.path; draw() } catch (e) { if (e === 0) toast("לא הצלחתי לקרוא את הקובץ."); drop(f) } } };
  return {E, add, all, ready: () => all.every(f => f.path), onchange: f => changed = f, take() { const t = all.splice(0); draw(); return t }, put(t) { all.unshift(...t); draw() }};
}
const trays = new Map();          // one for each session, as with drafts
function files() { const at = cur.host + "/" + cur.key, {host, key} = cur; if (!trays.has(at)) trays.set(at, tray((name, data) => act("upload", {name, data}, host))); return trays.get(at) }
function showTray() { $("tray").replaceChildren(...(cur.key ? [files().E] : [])) }
const picker = add => { const i = el("input", {type: "file", multiple: true}); i.addEventListener("change", () => add([...i.files])); i.click() };
/* Where a pasted or dropped file goes: the chat page, or the open session. */
const target = () => B.classList.contains("g") ? null : cur.key && !B.classList.contains("t") && !other() ? files() : null;
$("attach").addEventListener("click", () => picker(f => files().add(f)));
document.addEventListener("paste", e => { const f = [...e.clipboardData?.files || []], t = f.length && !$("dlg").open && target(); if (t) { e.preventDefault(); t.add(f) } });
for (const t of ["dragenter", "dragover", "dragleave", "drop"]) document.addEventListener(t, e => {
  if (![...e.dataTransfer?.types || []].includes("Files")) return; e.preventDefault(); const to = target();
  B.classList.toggle("dropping", !!to && t !== "drop" && !(t === "dragleave" && !e.relatedTarget)); if (t === "drop" && to) to.add([...e.dataTransfer.files]);
});

/* ---- terminal ---- */
/* Programs choose their colours for a dark window. In the light look, text colours are darkened until they
   can be read, and backgrounds are made pale. */
const C16 = (DARK ? [0x3a3a46, 0xf08a7b, 0x8fd0a8, 0xf3bd58, 0x86b8f0, 0xd3a3e6, 0x7fd3dc, 0xececef, 0x8a8a9c, 0xffab9e, 0xa3e6cd, 0xffd685, 0xaed0fa, 0xe5c3f2, 0xa8e6ec, 0xffffff]
  : [0x0a0a0b, 0xb3261e, 0x1a7a45, 0x8a5a00, 0x1f5fae, 0x8a3fa0, 0x0f7482, 0x5c5c6e, 0x6f6f82, 0xc23a2e, 0x1f8a4c, 0x96640a, 0x2a6cc0, 0x9a4db0, 0x15808f, 0x0a0a0b]).map(v => [v >> 16, v >> 8 & 255, v & 255]);
function c256(n) {
  if (n < 16) return C16[n]; if (n > 231) { const g = 8 + (n - 232) * 10; return [g, g, g] }
  n -= 16; const f = x => x ? 55 + x * 40 : 0; return [f(n / 36 | 0), f((n / 6 | 0) % 6), f(n % 6)];
}
const lum = c => c.reduce((s, x, i) => s + (x / 255) ** 2.2 * [.2126, .7152, .0722][i], 0), css = c => `rgb(${c.map(Math.round)})`;
const inkOf = c => { if (DARK) return css(c); const y = lum(c); return css(y > .75 && Math.max(...c) - Math.min(...c) < 26 ? [10, 10, 11] : y > .17 ? c.map(x => x * (.17 / y) ** (1 / 2.2)) : c) };
const paleOf = c => css(!DARK && lum(c) < .6 ? c.map(x => 255 - (255 - x) * .15) : c);
let st = {};
function sgr(p) {
  p = p.split(/[;:]/).map(Number);
  for (let i = 0; i < p.length; i++) {
    const n = p[i];
    if (!n) st = {}; else if (n === 1) st.b = 1; else if (n === 2) st.d = 1; else if (n === 3) st.i = 1; else if (n === 4) st.u = 1; else if (n === 7) st.r = 1; else if (n === 9) st.s = 1;
    else if (n === 22) st.b = st.d = 0; else if (n === 23) st.i = 0; else if (n === 24) st.u = 0; else if (n === 27) st.r = 0; else if (n === 29) st.s = 0;
    else if (n >= 30 && n < 38) st.f = inkOf(C16[n - 30]); else if (n >= 90 && n < 98) st.f = inkOf(C16[n - 82]); else if (n === 39) st.f = null;
    else if (n >= 40 && n < 48) st.g = paleOf(C16[n - 40]); else if (n >= 100 && n < 108) st.g = paleOf(C16[n - 92]); else if (n === 49) st.g = null;
    else if (n === 38 || n === 48) { const k = n === 38 ? "f" : "g"; const of = k === "f" ? inkOf : paleOf; if (p[i + 1] === 5) { st[k] = of(c256(p[i + 2])); i += 2 } else if (p[i + 1] === 2) { st[k] = of([p[i + 2], p[i + 3], p[i + 4]]); i += 4 } }
  }
}
const BOX = /[─-╿]/, HE = /[֐-׿]/g, LA = /[A-Za-z]/g;
/* A terminal has no notion of a line's direction. A line that is mostly Hebrew, or starts with it, reads from
   the right; code and English from the left. Table cells are kept apart, each with its own direction and width. */
function paint(l, after, at) {
  const d = el("div"), bare = l.replace(/\x1b(\[[\d;:?]*[A-Za-z]|\][^\x07\x1b]*(\x07|\x1b\\)|[@-Z\\-_])/g, "");
  const he = (bare.match(HE) || []).length, la = (bare.match(LA) || []).length, table = BOX.test(bare);
  if (he && !table && (after || he >= la || /^[^A-Za-z֐-׿]*[֐-׿]/.test(bare))) d.dir = "rtl";
  let cell = null, n = 0;
  const end = () => { if (cell) { cell.style.width = n + "ch"; cell = null } };
  let col = 0;
  if (at != null && bare.length <= at) l += " ".repeat(at + 1 - bare.length);
  l.split(/\x1b\[([\d;:]*)m/).forEach((t, i) => {
    if (i % 2) return sgr(t);
    t = t.replace(/\x1b(\][^\x07\x1b]*(\x07|\x1b\\)|[@-Z\\-_]|\[[\d;?]*[A-Za-z])/g, ""); if (!t) return;
    for (const part of table && he ? t.split(/([─-╿]+)/) : [t]) {
      if (!part) continue;
      const s = el("span"), here = at == null ? -1 : at - col, f = st.r ? st.g || (DARK ? "#0a0a0b" : "#fff") : st.f, g = st.r ? st.f || (DARK ? "#ececef" : "#0a0a0b") : st.g;
      if (f) s.style.color = f; if (g) s.style.backgroundColor = g; if (st.b) s.style.fontWeight = "700"; if (st.d) s.style.opacity = ".6"; if (st.i) s.style.fontStyle = "italic";
      if (st.u || st.s) s.style.textDecoration = st.u ? "underline" : "line-through";
      if (here >= 0 && here < part.length) s.append(part.slice(0, here), el("span", {class: "cur", text: part[here]}), part.slice(here + 1)); else s.textContent = part;
      col += part.length;
      if (!(table && he)) { d.append(s); continue }
      if (BOX.test(part)) { end(); d.append(s) }
      else { if (!cell) { cell = el("bdi", {class: "cell"}); n = 0; d.append(cell) } n += part.length; cell.append(s) }
    }
  });
  end();
  return d;
}
let rows = [];
function fit(cols) {          // the whole width of the terminal in view, down to a readable size
  const p = $("pre"), w = p.clientWidth - 52; if (w <= 0) return;
  p.style.fontSize = Math.max(10.5, Math.min(15, w / cols / .605)) + "px"; p.style.setProperty("--vis", w + "px");
}
let cols = 120;
addEventListener("resize", () => fit(cols));
function onScreen(d) {
  const p = $("pre"), low = p.scrollHeight - p.scrollTop - p.clientHeight < 60, L = d.text.split("\n"), first = !rows.length; st = {};
  cols = d.width; fit(cols);
  while (d.cur && L.length <= d.cur[0]) L.push("");
  let rtl = false;
  L.forEach((l, n) => {
    const at = d.cur && d.cur[0] === n ? d.cur[1] : null, k = JSON.stringify([st, rtl, at]) + l;
    if (rows[n] === k) for (const m of l.matchAll(/\x1b\[([\d;:]*)m/g)) sgr(m[1]);
    else { const e = paint(l, rtl, at); p.children[n] ? p.children[n].replaceWith(e) : p.append(e); rows[n] = k }
    rtl = p.children[n].dir === "rtl";
  });
  while (p.children.length > L.length) p.lastChild.remove(); rows.length = L.length;
  if (low || first) p.scrollTop = p.scrollHeight;
}
let queue = [], flying = false;
async function flush() {
  if (flying) return; flying = true;
  while (queue.length) {
    const at = queue[0].at, now = [queue.shift()];
    while (!now[0].paste && queue.length && queue[0].at === at && !queue[0].paste) now.push(queue.shift());
    const [h, k] = at.split("\n");
    try { now[0].paste ? await act("paste", {key: k, text: now[0].paste}, h) : await act("keys", {key: k, keys: now.map(({at, ...x}) => x)}, h) } catch { queue = [] }
  }
  flying = false;
}
function key(x) {
  if (!cur.key) return; const at = cur.host + "\n" + cur.key, last = queue[queue.length - 1];
  if (x.text && last?.text && last.at === at) last.text += x.text; else queue.push({...x, at});
  flush();
}
const MAP = {Escape: "Escape", Tab: "Tab", Enter: "Enter", ArrowUp: "Up", ArrowDown: "Down", ArrowLeft: "Left", ArrowRight: "Right", Backspace: "BSpace", Delete: "DC", Home: "Home", End: "End", PageUp: "PPage", PageDown: "NPage"};
$("pre").addEventListener("keydown", e => {
  if (e.isComposing || e.metaKey || e.altKey && !e.ctrlKey) return;
  const letter = /^Key([A-Y])$/.exec(e.code)?.[1].toLowerCase();
  if (e.ctrlKey && !e.altKey) { if (letter === "v" || !letter || e.shiftKey || letter === "c" && String(getSelection())) return; key({key: "C-" + letter}) }
  else if (e.key === "Tab" && e.shiftKey) key({key: "BTab"}); else if (MAP[e.key]) key({key: MAP[e.key]}); else if (e.key.length === 1) key({text: e.key}); else return;
  e.preventDefault();
});
$("pre").addEventListener("paste", e => { e.preventDefault(); const t = e.clipboardData.getData("text/plain"); if (t && cur.key) { queue.push({paste: t, at: cur.host + "\n" + cur.key}); flush() } });
$("keys").prepend(...[["Esc", "Escape"], ["Tab", "Tab"], ["Shift+Tab", "BTab"], ["Ctrl+C", "C-c"], ["↑", "Up"], ["↓", "Down"], ["Enter", "Enter"]].map(([t, k]) => el("button", {text: t, onclick: () => { key({key: k}); $("pre").focus({preventScroll: true}) }})));
function view(t) { B.classList.toggle("t", t); $("vt").setAttribute("aria-pressed", t); $("vc").setAttribute("aria-pressed", !t); store.set("term", t); rows = []; $("pre").replaceChildren(); watch(); if (t) $("pre").focus() }
$("vt").addEventListener("click", () => view(true)); $("vc").addEventListener("click", () => view(false));

/* ---- dialogs ---- */
function box(title, text, yes, fields = [], extra = []) {
  return new Promise(done => {
    const d = $("dlg"), f = el("form", {method: "dialog"}, el("h2", {text: title}), text && el("p", {text}), fields.map(x => el("label", {}, el("span", {text: x.label}), x.el)), extra,
      el("div", {class: "end"}, yes && el("button", {class: "go", value: "yes", text: yes}), el("button", {class: "no", value: "", text: yes ? T("ביטול") : T("סגירה"), formnovalidate: true})));
    d.replaceChildren(f); d.returnValue = ""; d.onclose = () => done(d.returnValue === "yes"); d.showModal();
  });
}
$("new").addEventListener("click", () => openNew(cur.host));
/* A new session, on the computer chosen in the form */
async function openNew(h) {
  if (!hosts.find(x => x.id === h)?.up) h = hosts.find(x => x.up)?.id; let r; try { r = await act("folders", {}, h) } catch { return }
  const pc = el("select", {onchange: e => { const to = e.target.value; $("dlg").close(); openNew(to) }}, hosts.filter(x => x.up).map(x => el("option", {value: x.id, text: T(x.label)}))); pc.value = h;
  const kindSel = el("select", {}, [["claude", "Claude"], ["codex", "Codex"], ["grok", "Grok Build"]].map(([v, t]) => el("option", {value: v, text: t})));
  const name = el("input", {type: "text", required: true, pattern: "[A-Za-z0-9][A-Za-z0-9_\\-]{0,40}", dir: "ltr", title: T("אותיות באנגלית, ספרות ומקף")}),
    dir = el("select", {dir: "ltr"}, r.folders.map(f => el("option", {value: f, text: f.replace(/^\/(home|Users)\/[^/]+/, "~")})));
  const old = r.closed.length ? [el("p", {text: T("או פתיחה מחדש של שיחה שנסגרה:")}), ...r.closed.slice(0, 6).map(c => el("div", {class: "row"}, el("div", {}, c.name, el("small", {text: T("נסגרה ") + ago(c.at * 1000)})),
    el("button", {type: "button", class: "sm", text: T("פתיחה"), onclick: async () => { $("dlg").close(); try { await act("reopen", {sid: c.sid}, h); toast(T("השיחה נפתחת. זה לוקח כמה שניות.")) } catch {} }})))] : [];
  if (await box(T("סשן חדש"), null, T("פתיחה"), [...(hosts.length > 1 ? [{label: T("מחשב"), el: pc}] : []), {label: T("עם מי"), el: kindSel}, {label: T("שם באנגלית"), el: name}, {label: T("תיקייה"), el: dir}], old)) try { await act("new", {name: name.value, cwd: dir.value, kind: kindSel.value}, h); toast(T("הסשן נפתח. זה לוקח כמה שניות.")) } catch {}
}

/* ---- the owner's account ---- */
function qrCode(rows) {
  const N = "http://www.w3.org/2000/svg", s = document.createElementNS(N, "svg"), p = document.createElementNS(N, "path"), n = rows.length;
  s.setAttribute("viewBox", `-3 -3 ${n + 6} ${n + 6}`); s.setAttribute("class", "qr"); s.setAttribute("role", "img"); s.setAttribute("aria-label", T("קוד לסריקה")); s.append(p);
  p.setAttribute("d", rows.flatMap((r, y) => [...r].map((c, x) => c === "1" ? `M${x} ${y}h1v1h-1z` : "")).join("")); return s;
}
/* out: for the owner's own address, where a computer needs a code too */
async function phone(out = false) {
  let r; try { r = await act("phone_code", {out}) } catch { return }
  await box(T(out ? "מכשיר חדש" : "חיבור טלפון"), T(out ? "בטלפון: סורקים את הקוד במצלמה ופותחים ב-Swaipi. במחשב: פותחים את הכתובת בדפדפן ומקלידים את הקוד." : "סורקים את הקוד במצלמה של הטלפון, פותחים ב-Swaipi ולוחצים על חיבור. הטלפון צריך להיות מחובר ל-Tailscale."), null, [], [qrCode(r.qr),
    el("p", {}, T("או מקלידים באפליקציה: ")), el("div", {class: "cmd", dir: "ltr", text: r.address + "\n" + r.code}), el("p", {class: "n", text: T(out ? "הקוד טוב ל-10 דקות ולמכשיר אחד." : "הקוד טוב ל-10 דקות ולטלפון אחד.")})]);
}
/* An address of the owner's own, for devices outside the private network. Off until it is set. */
async function setAddress(a) {
  const i = el("input", {type: "text", dir: "ltr", autocomplete: "off", inputmode: "url", required: true, placeholder: "https://ai.example.com", value: a.url || ""});
  if (!await box(T("כתובת משלך"), T(`הכתובת צריכה להוביל ל-127.0.0.1:${a.door} במחשב השרת, דרך פרוקסי או מנהרה שלך (Caddy, nginx, Cloudflare Tunnel). הם גם אחראים לתעודת ה-HTTPS.`), T("הפעלה"), [{label: T("כתובת"), el: i}],
    [el("p", {class: "n", text: T("כשהיא פועלת אפשר להגיע לשרת מחוץ לרשת הפרטית. מכשיר חדש נכנס רק עם קוד חד-פעמי.")})])) return false;
  return turnAddress(i.value.trim(), true);
}
async function turnAddress(url, on) { try { await act("address_set", {url, on}) } catch { return false } setTimeout(settings, 250); if (on) testAddress() }
async function testAddress() { toast("בודקים את הכתובת..."); try { toast((await act("address_test", {})).works ? "הכתובת עובדת" : "הכתובת עוד לא מובילה לשרת. כדאי לבדוק את הפרוקסי או המנהרה.") } catch {} }
/* A server without a password: a line with a button, until one is set */
function noPassword(a) {
  const n = $("noPass"); n.hidden = !!a.email || a.linked || store.get("passLater", false); if (n.hidden) return;
  n.replaceChildren(el("span", {text: T(a.open ? "עוד אין סיסמה: כל מכשיר שלך ברשת הפרטית נכנס ישר." : "עוד לא הוגדרו אימייל וסיסמה.") + " "}), el("button", {class: "sm", text: T("הגדרת אימייל וסיסמה"), onclick: () => setPassword(a)}),
    ...(a.open ? [] : [el("button", {class: "sm", text: T("לא עכשיו"), onclick: () => { store.set("passLater", true); n.hidden = true }})]));
}
async function setPassword(a) {
  const f = (t, ac) => el("input", {type: t, autocomplete: ac, dir: "ltr", required: true, minlength: ac === "new-password" ? 10 : null}), mail = f("email", "username"), old = f("password", "current-password"), one = f("password", "new-password"), two = f("password", "new-password");
  mail.value = a.email || "";
  if (!await box(T(a.password ? "שינוי אימייל או סיסמה" : "אימייל וסיסמה"), T("איתם נכנסים מכל מחשב או טלפון שלך. לפחות 10 תווים."), T("שמירה"), [{label: T("אימייל"), el: mail}, ...(a.password ? [{label: T("סיסמה נוכחית"), el: old}] : []), {label: T("סיסמה חדשה"), el: one}, {label: T("אותה סיסמה שוב"), el: two}])) return;
  if (one.value !== two.value) return toast("הסיסמאות לא זהות.");
  try { await act("account_set", {email: mail.value, old: old.value, password: one.value}); $("noPass").hidden = true; toast("נשמר"); settings() } catch {}
}
async function setGoogle(a) {
  const id = el("input", {type: "text", dir: "ltr", autocomplete: "off", value: a.google || ""}), sec = el("input", {type: "password", dir: "ltr", autocomplete: "off"});
  if (!await box(T("כניסה עם Google"), T("כל בעל שרת יוצר מפתח משלו אצל Google, פעם אחת: סוג Web application, ובשדה Authorized redirect URIs מדביקים את הכתובת הזו:"), T("שמירה"), [{label: "Client ID", el: id}, {label: "Client secret", el: sec}],
    [el("div", {class: "cmd", dir: "ltr", text: a.back}), el("p", {}, el("a", {href: "https://console.cloud.google.com/auth/clients", target: "_blank", rel: "noopener noreferrer", text: T("פתיחת הדף של Google")}))])) return;
  try { await act("google_set", {id: id.value, secret: sec.value}); toast("נשמר"); settings() } catch {}
}
async function drawAccount(S, no) {
  let a; try { a = await ask("account", {}) } catch { return } if (no !== setNo) return;
  const b = (t, fn) => el("button", {class: "sm", text: T(t), onclick: fn});
  S.replaceChildren(el("h2", {text: T("החשבון שלך")}), row(T("אימייל וסיסמה"), a.password ? a.email : T("עוד לא הוגדרו"), b(a.password ? "שינוי" : "הגדרה", () => setPassword(a))),
    row("Google", !a.google ? T("צריך מפתח של Google לשרת הזה") : a.linked ? T("מחובר") : T("המפתח מוגדר, החשבון עוד לא חובר"), a.google && !a.linked && b("חיבור החשבון שלי", () => goGoogle(true).catch(e => toast(e.message))), b(a.google ? "המפתח" : "הגדרה", () => setGoogle(a))),
    row(T("חיבור טלפון"), T("סריקה אחת, בלי להקליד כתובת או סיסמה"), b("הצגת קוד", () => phone(!a.inside))),
    ...(a.inside ? [row(T("כתובת משלך"), a.url || T("כניסה גם בלי Tailscale"), a.on && b("בדיקה", testAddress), a.on && b("מכשיר חדש", () => phone(true)), a.url && b("שינוי", () => setAddress(a)), sw(T("כתובת משלך"), a.on, v => v && !a.url ? setAddress(a) : turnAddress(a.url, v)))] : []));
}

/* ---- the tools: their settings, plans and API keys ---- */
const TOOL = {claude: ["Claude Code"], codex: ["Codex"], grok: ["Grok Build"]}, confAt = {tool: "claude", host: null}, CAT = new Map();
const out = (text, href) => el("a", {class: "sm", href, target: "_blank", rel: "noopener noreferrer", text: T(text) + " ↗"});
const GROUPS = [["model", "מודל ותשובות"], ["permissions", "הרשאות ואבטחה"], ["remote", "התראות ושליטה מרחוק"], ["look", "תצוגה ועריכה"], ["memory", "זיכרון ושיחות"], ["tools", "כלים ותוספים"], ["other", "שונות"], ["flags", "דגלים פנימיים, לניסויים"]];
/* What is kept only at the maker, and has no file here */
const AWAY = {claude: [["כללי", "https://claude.ai/settings/general"], ["חשבון", "https://claude.ai/settings/account"], ["פרטיות", "https://claude.ai/settings/data-privacy-controls"], ["יכולות", "https://claude.ai/settings/capabilities"], ["מחברים", "https://claude.ai/settings/connectors"], ["שימוש", "https://claude.ai/settings/usage"]],
  codex: [["ההגדרות של ChatGPT", "https://chatgpt.com/#settings"], ["ההגדרות של Codex", "https://chatgpt.com/codex/settings"], ["Daybreak בארגון", "https://help.openai.com/en/articles/20001531-openai-daybreak-set-up-access-for-your-team"]], grok: [["ההגדרות של Grok", "https://grok.com/"], ["החשבון ב-xAI", "https://accounts.x.ai/"]]};
const at = (d, k) => k.split(".").reduce((x, p) => x == null || typeof x !== "object" ? undefined : x[p], d);
async function toolConf() {
  const no = ++setNo, S = $("set"), tool = confAt.tool, h = hosts.find(x => x.id === confAt.host && x.up) || hosts.find(x => x.id === cur.host && x.up) || hosts.find(x => x.up);
  const pick = (label, list, v, fn) => el("select", {class: "sm", "aria-label": T(label), onchange: e => { fn(e.target.value); toolConf() }}, list.map(([a, b]) => el("option", {value: a, text: b, selected: a === v})));
  const find = el("input", {type: "search", placeholder: T("חיפוש הגדרה"), "aria-label": T("חיפוש הגדרה")}), list = el("div", {}, el("p", {class: "n", text: T("קוראים את ההגדרות...")})), where = el("p", {class: "n"});
  S.replaceChildren(el("div", {}, el("div", {class: "pickbar"}, pick("כלי", Object.entries(TOOL).map(([k, [n]]) => [k, n]), tool, v => confAt.tool = v), hosts.length > 1 && pick("מחשב", hosts.filter(x => x.up).map(x => [x.id, T(x.label)]), h?.id, v => confAt.host = v), find), where), list,
    el("div", {}, el("h2", {text: T("הגדרות שנמצאות רק באתר של הספק")}), el("div", {class: "outs"}, AWAY[tool].map(([t, u]) => out(t, u)))));
  if (!h) { list.firstChild.textContent = T("אין כרגע חיבור למחשב הזה"); return void setTimeout(() => here("conf", no) && toolConf(), 2500) }
  let c, d; try { if (!CAT.has(tool)) CAT.set(tool, await ask("catalog", {tool, lang: LANG})); c = CAT.get(tool); d = await ask("conf", {tool}, h.id) } catch (e) { if (here("conf", no)) list.firstChild.textContent = T(e.message); return }
  if (!here("conf", no)) return;
  where.textContent = d.on ? T(`נשמר בקובץ ${"\u2066" + d.path + "\u2069"} במחשב ${T(h.label)}. חלק מההגדרות חלות רק בסשן חדש.`) : T(`${TOOL[tool][0]} לא מותקן במחשב ${T(h.label)}.`); if (!d.on) return void list.replaceChildren();
  const values = d.values, set = async (x, value, clear = false) => { const r = await act("conf_set", {tool, key: x.k, value, clear}, h.id); let o = values; const p = x.k.split("."); for (const k of p.slice(0, -1)) o = o[k] = o[k] && typeof o[k] === "object" ? o[k] : {}; if (clear) delete o[p.at(-1)]; else o[p.at(-1)] = r.value; toast("נשמר") };
  const line = x => {
    const box = el("div", {class: "conf"}), draw = () => {
      const v = at(values, x.k), on = v !== undefined, name = x.name || x.k, save = async (nv, clear) => { try { await set(x, nv, clear) } catch {} draw() }; let ctl, wide = false;
      if (x.t === "bool") ctl = sw(name, on ? v === true : x.v === true, async nv => { await set(x, nv); setTimeout(draw) });
      else if (x.t === "enum") { ctl = el("select", {class: "sm", "aria-label": name, onchange: e => e.target.value === "" ? save(null, true) : save(e.target.value)}, el("option", {value: "", text: T("ברירת מחדל") + (x.v != null ? ` (${x.v})` : "")}), x.e.map(o => el("option", {value: o, text: o})), on && !x.e.includes(v) && el("option", {value: v, text: String(v)})); ctl.value = on ? v : "" }
      else if (x.t === "num" || x.t === "str") { ctl = el("input", {type: x.t === "num" ? "number" : "text", step: "any", dir: "ltr", "aria-label": name, value: on ? String(v) : "", placeholder: x.v != null ? String(x.v) : "", list: null, onchange: e => { const t = e.target.value.trim(); t === "" ? on && save(null, true) : save(x.t === "num" ? Number(t) : t) }}); wide = x.t === "str" }
      else { wide = true; const show = x.t === "list" && Array.isArray(v) ? v.join("\n") : x.t === "map" && v ? Object.entries(v).map(([a, b]) => a + "=" + b).join("\n") : on ? JSON.stringify(v, null, 2) : "";
        const ta = el("textarea", {dir: "ltr", rows: Math.min(8, Math.max(2, show.split("\n").length)), "aria-label": name, placeholder: T(x.t === "list" ? "ערך אחד בכל שורה" : x.t === "map" ? "שם=ערך, אחד בכל שורה" : "JSON"), text: show}); ta.value = show;
        const b = el("button", {class: "sm", text: T("שמירה"), hidden: true, onclick: () => { const L = ta.value.split("\n").map(l => l.trim()).filter(Boolean); if (!L.length) return void save(null, true);
          try { save(x.t === "list" ? L : x.t === "map" ? Object.fromEntries(L.map(l => { const i = l.indexOf("="); if (i < 1) throw 0; return [l.slice(0, i).trim(), l.slice(i + 1)] })) : JSON.parse(ta.value)) } catch { toast(x.t === "map" ? "כל שורה צריכה להיות שם=ערך." : "ה-JSON לא תקין.") } }});
        ta.addEventListener("input", () => b.hidden = false); ctl = el("div", {class: "area"}, ta, b) }
      box.className = "row conf" + (wide ? " wide" : ""); box.replaceChildren(el("div", {}, name, x.what && el("small", {text: x.what.replace(/`/g, "")}), x.name && el("small", {class: "key"}, el("bdi", {dir: "ltr", text: x.k}))), on && x.t !== "enum" ? el("button", {class: "sm quiet", text: T("ברירת מחדל"), onclick: () => save(null, true)}) : "", ctl);
    }; draw(); return box;
  };
  const paint = () => {
    const q = find.value.trim().toLowerCase(), hit = x => !q || [x.k, x.name, x.what].some(t => t?.toLowerCase().includes(q)), used = c.filter(x => at(values, x.k) !== undefined && hit(x)); list.replaceChildren();
    const group = (name, rows, open) => { if (!rows.length) return; const D = el("details", {open: open || null}, el("summary", {}, T(name) + " ", el("span", {class: "count", text: rows.length}))), fill = () => { if (D.open && !D.dataset.full) { D.dataset.full = 1; D.append(...rows.map(line)) } }; D.addEventListener("toggle", fill); if (open) { D.open = true; fill() } list.append(D) };
    if (!q) group("מה שכבר הוגדר כאן", used, false);
    for (const [g, name] of GROUPS) group(name, c.filter(x => x.g === g && hit(x)), !!q || g === "model");
    if (!list.children.length) list.append(el("p", {class: "n", text: T("לא נמצאה הגדרה כזאת.")}));
  };
  find.addEventListener("input", paint); paint();
}
/* Plans and payment. Paying, changing a plan and invoices are at the maker; here is what each account has, and the way there. */
async function billing() {
  const no = ++setNo, S = $("set"), A = el("div", {}, el("h2", {text: "Claude"}), el("p", {class: "n", text: T("קוראים את החשבונות...")})), O = el("div", {}, el("h2", {text: "ChatGPT, Codex"})), G = el("div", {}, el("h2", {text: "Grok"})), P = el("div", {}, el("h2", {text: T("API, לפי שימוש")}));
  S.replaceChildren(el("p", {class: "n", text: T("תשלום, שינוי מנוי וחשבוניות נעשים באתר של הספק. Swaipi פותח את הדף ולא רואה פרטי תשלום.")}), A, O, G, P);
  P.append(...[["anthropic", "Claude API", "https://platform.claude.com/settings/billing"], ["openai", "OpenAI API", "https://platform.openai.com/settings/organization/billing/overview"], ["xai", "xAI API", "https://console.x.ai/"]].map(([p, n, u]) => { const r = row(n, T("בודקים..."), out("חיוב", u)), say = t => { if (here("bill", no)) r.querySelector("small").textContent = t };
    ask("api", {do: "list"}).then(l => l[p] ? ask("api", {do: "cost", p}).then(x => say(T(`החודש: ${x.usd.toFixed(2)}$`))) : say(T("כדי לראות הוצאה מחברים מפתח ניהול במסך מפתחות API"))).catch(e => say(T(e.message))); return r }));
  const all = new Map(), gpt = new Map(); let grok = false;
  await Promise.all(hosts.filter(h => h.up).map(async h => {
    const [a, c] = await Promise.all([ask("accounts", {}, h.id).catch(() => null), ask("conn", {}, h.id).catch(() => null)]);
    for (const x of a?.accounts || []) { const e = all.get(x.email) || {...x, on: []}; if (x.active) e.on.push(T(h.label)); all.set(x.email, {...e, plan: e.plan || x.plan, paid: e.paid || x.paid}) }
    for (const x of c?.codexAccounts || []) gpt.set(x.email || "ChatGPT", 1); grok ||= !!c?.grokIn }));
  if (!here("bill", no)) return;
  A.lastChild.remove(); A.append(...[...all.values()].map(x => { const w = [...x.windows || []].sort((a, b) => b.pct - a.pct)[0];
    return row(el("bdi", {text: x.email}), [x.plan && T("מנוי ") + x.plan, x.org, x.paid === "active" ? T("בתוקף") : x.paid && T("לא בתוקף"), x.on.length ? T("בשימוש: ") + x.on.join(", ") : T("לא בשימוש"), w && T(`נוצל ${Math.round(w.pct)}%`)].filter(Boolean).join(" · ")) }),
    row(T("המנוי של Claude"), T("הדף נפתח בחשבון שמחובר בדפדפן"), out("חיוב", "https://claude.ai/settings/billing"), out("שימוש", "https://claude.ai/settings/usage")));
  O.append(...[...gpt.keys()].map(e => row(el("bdi", {text: e}), T("מחובר"))), row(T("המנוי של ChatGPT"), T("הדף נפתח בחשבון שמחובר בדפדפן"), out("חיוב", "https://chatgpt.com/#settings/Billing"), out("שימוש", "https://chatgpt.com/codex/settings/usage")));
  G.append(row(T("המנוי של Grok"), grok ? T("מחובר") : T("לא מחובר"), out("חיוב", "https://grok.com/#subscribe")));
}
/* Keys of organizations that have an API: with an admin key, kept on the server and never shown again */
async function apiKeys() {
  const no = ++setNo, S = $("set"), MAKER = [["anthropic", "Claude API", "https://platform.claude.com/settings/admin-keys", "לארגון ב-Claude Console. אין את זה במנויי Pro, ‏Max ו-Team."], ["openai", "OpenAI API", "https://platform.openai.com/settings/organization/admin-keys", "לבעלים של ארגון ב-OpenAI."], ["xai", "xAI API", "https://console.x.ai/", "מפתח מסוג Management key."]];
  let have; try { have = await ask("api", {do: "list"}) } catch (e) { return toast(e.message) } if (!here("api", no)) return;
  S.replaceChildren(el("p", {class: "n", text: T("מחברים מפתח ניהול של הארגון, ואז רואים את כל המפתחות ומכבים מפתח שלא צריך. המפתח נשמר רק בשרת שלך ולא מוצג שוב.")}), ...MAKER.map(([p, name, url, who]) => {
    const D = el("div"), again = () => here("api", no) && draw(), connect = async () => {
      const i = el("input", {type: "password", autocomplete: "off", dir: "ltr", required: true}); if (!await box(T("מפתח ניהול: ") + name, T(who), T("חיבור"), [{label: T("המפתח"), el: i}], [el("p", {}, out("יצירת מפתח אצל הספק", url))])) return;
      try { await act("api", {do: "set", p, key: i.value}); have[p] = true; toast("המפתח חובר"); again() } catch {} };
    const draw = async () => {
      D.replaceChildren(el("h2", {text: name})); if (!have[p]) return void D.append(row(T("לא מחובר"), T(who), el("button", {class: "sm", text: T("חיבור"), onclick: connect})));
      const cost = el("small", {text: T("בודקים...")}); D.append(row(T("מפתח ניהול"), null, cost, el("button", {class: "sm", text: T("ניתוק"), onclick: async () => { if (await box(T("לנתק את מפתח הניהול?"), T("הוא נמחק מהשרת שלך. אצל הספק הוא ממשיך להתקיים, ואפשר למחוק אותו שם."), T("ניתוק"))) try { await act("api", {do: "forget", p}); have[p] = false; again() } catch {} }})), el("p", {class: "n", text: T("קוראים את המפתחות...")}));
      ask("api", {do: "cost", p}).then(x => cost.textContent = T(`החודש: ${x.usd.toFixed(2)}$`), e => cost.textContent = T(e.message));
      let l; try { l = await ask("api", {do: "keys", p}) } catch (e) { D.lastChild.textContent = T(e.message); return } if (!here("api", no)) return; D.lastChild.remove();
      D.append(...(l.length ? l : [null]).map(k => !k ? el("p", {class: "n", text: T("אין מפתחות.")}) : row(el("bdi", {text: k.name || k.id}), [k.mask, k.group, k.used ? T("בשימוש לאחרונה ") + ago(k.used * 1000) : ""].filter(Boolean).join(" · "),
        k.can === "turn" ? sw(k.name || k.id, k.on, async v => { if (!v && !await box(T(`לכבות את ${k.name || k.id}?`), T("כל מה שמשתמש במפתח הזה יפסיק לעבוד, עד שמדליקים אותו שוב."), T("כיבוי"))) return false; await act("api", {do: "turn", p, id: k.id, on: v}) })
          : el("button", {class: "sm", text: T("מחיקה"), onclick: async () => { if (await box(T(`למחוק את ${k.name || k.id}?`), T("אי אפשר לשחזר. כל מה שמשתמש במפתח הזה יפסיק לעבוד."), T("מחיקה"))) try { await act("api", {do: "delete", p, id: k.id, project: k.project}); again() } catch {} }}))));
    }; draw(); return D }));
}

/* ---- settings ---- */
const row = (title, small, ...rest) => el("div", {class: "row"}, el("div", {}, title, small != null && small !== "" && el("small", {class: small === T("פעיל עכשיו") ? "now" : null, text: small})), ...rest);
const sw = (label, on, fn) => el("button", {class: "sw", role: "switch", "aria-checked": String(on), "aria-label": label, onclick: async e => { const b = e.currentTarget, v = b.getAttribute("aria-checked") !== "true"; b.disabled = true; try { if (await fn(v) !== false) b.setAttribute("aria-checked", String(v)) } catch {} b.disabled = false }});
let setNo = 0;
async function settings() {
  if (page !== "set") return; const no = ++setNo, h = host(), s = session(), S = $("set"), comp = el("div"), mine = el("div"), soft = el("div", {}, el("h2", {text: T("עדכוני תוכנה")}), el("p", {class: "n", text: T("בודקים גרסאות...")}));
  drawSoftware(soft, no); drawAccount(mine, no);
  comp.append(el("h2", {text: T("מכשירים מורשים")}), el("p", {class: "n", text: T("רק מחשבים וטלפונים מחשבון Tailscale שלך, ורק אחרי כניסה.")}));
  const own = s ? el("div", {}, el("h2", {text: T("הסשן הזה: ") + nameOf(s)}),
    row(T("שם קבוע"), s.label || T("נשאר גם אם Claude משנה את השם"), el("button", {class: "sm", text: T("שינוי"), onclick: async () => {
      const i = el("input", {type: "text", maxlength: 40, value: s.label || "", placeholder: nameOf(s)}); if (await box(T("שם קבוע"), T(FIXED), T("שמירה"), [{label: T("שם קבוע"), el: i}])) try { await act("label", {key: s.key, label: i.value}); setTimeout(settings, 100) } catch {} }})),
    row(T("שם, פרויקט וסשן אב"), projectName(s.project) + (s.parent ? " · " + T("מתחת ל-") + nameOf(h.sessions.find(x => x.key === s.parent) || {name: s.parent}) : ""), el("button", {class: "sm", text: T("שינוי"), onclick: () => manage(h, s)})),
    other() ? "" : row(T("שימוש"), T("טוקנים לפי מודל ולפי יום"), el("button", {class: "sm", text: T("הצגה"), onclick: () => usage(h, s)})),
    s.protected ? row(T("סגירה והפעלה מחדש"), T("הסשן הזה מוגן, ולא סוגרים אותו מכאן")) : [
      row(T("הפעלה מחדש"), T("השיחה ממשיכה מאותה נקודה"), el("button", {class: "sm", text: T("הפעלה מחדש"), onclick: async () => { if (await box(T(`להפעיל מחדש את ${nameOf(s)}?`), T("השיחה ממשיכה מאותה נקודה. משימות רקע של הסשן ייעצרו."), T("הפעלה מחדש"))) try { await act("restart", {key: s.key}); toast(T("הסשן מופעל מחדש. זה לוקח כמה שניות.")) } catch {} }})),
      row(T("סגירה"), T("השיחה נשמרת ואפשר לפתוח אותה שוב"), el("button", {class: "sm", text: T("סגירת הסשן"), onclick: async () => { if (await box(T(`לסגור את ${nameOf(s)}?`), T("השיחה נשמרת. אפשר לפתוח אותה שוב דרך \"סשן חדש\"."), T("סגירה"))) try { await act("close", {key: s.key}); cur.key = null; B.classList.remove("g"); clear(); toast(T("הסשן נסגר")) } catch {} }}))]) : null;
  const say = (label, k) => row(label, null, sw(label, store.get(k, false) && "Notification" in window && Notification.permission === "granted", async v => {
    if (v && (!("Notification" in window) || await Notification.requestPermission() !== "granted")) { toast(T("הדפדפן לא מרשה התראות מהאתר הזה.")); return false } store.set(k, v) }));
  const go = (name, what, p, fn) => row(T(name), T(what), el("button", {class: "sm", text: T("פתיחה"), onclick: () => { fn?.(); show(p) }}));
  const tools = el("div", {}, el("h2", {text: T("Claude, Codex ו-Grok")}), go("חשבונות וחיבורים", "הוספה, מעבר בין חשבונות, ניתוק", "conn"), go("חיובים ומנויים", "איזה מנוי יש בכל חשבון, וקישור לדף התשלום", "bill"), go("מפתחות API", "מפתחות והוצאה החודש, לארגונים שיש להם API", "api"),
    ...Object.entries(TOOL).map(([k, [n]]) => row(T("ההגדרות של ") + n, null, el("button", {class: "sm", text: T("פתיחה"), onclick: () => { confAt.tool = k; show("conf") }}))));
  S.replaceChildren(mine, tools, ...(own ? [own] : []), comp, el("div", {}, el("h2", {text: T("התראות במחשב")}), el("p", {class: "n", text: T("ההתראות מגיעות כשהאתר פתוח בדפדפן.")}), say(T("כשסשן מחכה לתשובה"), "nWait"), say(T("כשסשן מסיים"), "nDone")),
    soft, el("div", {}, el("h2", {text: T("כללי")}), row(T("שימוש בכל הסשנים"), T("מי השתמש הכי הרבה בשבוע האחרון"), el("button", {class: "sm", text: T("הצגה"), onclick: () => show("use")})), row(T("להריץ פיצול בלי לשאול"), T("החלוקה מתחילה מיד, בלי לחכות לאישור"), sw(T("להריץ פיצול בלי לשאול"), store.get("autoSplit", false), v => choose("autoSplit", v))), ...(matchMedia("(display-mode: standalone)").matches ? [] : [row(T("אפליקציה"), install ? T("Swaipi בחלון משלו, עם סמל במחשב") : T("ב-Chrome או Edge: תפריט הדפדפן ואז התקנה. ב-Safari: שיתוף ואז הוספה למסך הבית או ל-Dock"),
      install && el("button", {class: "sm", text: T("התקנה"), onclick: async () => { install.prompt(); await install.userChoice; install = null; settings() }}))]), row(T("מראה"), null, lookPick()), row(T("שפה"), null, langPick()), row(T("יציאה מהאתר"), T("בכניסה הבאה צריך להזדהות שוב"), el("button", {class: "sm", text: T("יציאה"), onclick: async () => { await api("/api/logout", {}).catch(() => {}); location.reload() }}))));
  quiet(ask("computers", {}).then(r => { if (no !== setNo) return; comp.append(...r.map(c => row(c.name, c.this ? T("המכשיר הזה") : c.seen ? T("נכנס לאחרונה ") + ago(c.seen * 1000) : T("עוד לא נרשם"),
    c.seen && !c.this && el("button", {class: "sm", text: T("הסרת גישה"), onclick: async () => { if (await box(T(`להסיר את הגישה של ${c.name}?`), T("כדי לחזור הוא יצטרך להיכנס שוב."), T("הסרה"))) try { await act("forget", {id: c.id}); settings() } catch {} }})))) }));
}
async function drawSoftware(S, no) {
  let r; try { r = await ask("software", {}) } catch (e) { if (no === setNo) S.lastChild.textContent = T(e.message); return }
  if (no !== setNo) return;
  S.replaceChildren(el("h2", {text: T("עדכוני תוכנה")}), el("p", {class: "n", text: T("עדכון לא עוצר סשנים פתוחים. כל סשן עובר לגרסה החדשה כשמפעילים אותו מחדש.")}), ...r.hosts.flatMap(h => !h.up ? [row(T(h.label), T("אין כרגע חיבור למחשב הזה"))] : h.tools.map(t =>
    row(`${{claude: "Claude Code", codex: "Codex", grok: "Grok Build"}[t.tool]} · ${T(h.label)}`, t.new ? T(`גרסה ${t.v}, יש גרסה חדשה ${t.new}`) + (t.can ? "" : ". " + T("העדכון דורש הרשאת מנהל במחשב הזה.")) : T(`גרסה ${t.v}, מעודכן`),
      t.new && t.can && el("button", {class: "sm", text: T("עדכון"), onclick: async e => { const b = e.currentTarget; b.disabled = true; b.textContent = T("מעדכן..."); try { const x = await act("update", {tool: t.tool}, h.id); toast(T(`עודכן לגרסה ${x.new}`)) } catch {} settings() }})))), row(BRAND, T(`גרסה ${r.site}`)));
}
/* ---- pages that are not one session: settings, connections, agents, chat ---- */
let page = "set", tick = null;
const PAGES = {set: "הגדרות", conn: "חיבורים", agents: "סוכנים שרצים", use: "שימוש", bill: "חיובים ומנויים", api: "מפתחות API", conf: "הגדרות הכלים"};
function show(p) {
  page = p; clearInterval(tick); setNo++; B.classList.add("g"); enter(); $("set").replaceChildren(); draw(); watch();
  ({set: settings, conn: connections, agents, use: heaviest, bill: billing, api: apiKeys, conf: toolConf})[p]();
}
const here = (p, no) => page === p && no === setNo && B.classList.contains("g");
$("lim").addEventListener("click", () => usage(host(), session()));
for (const [id, p] of [["gear", "set"], ["goConn", "conn"], ["goAgents", "agents"]]) $(id).addEventListener("click", () => show(p));

async function agents() {
  const no = ++setNo, S = $("set"); S.replaceChildren(el("p", {class: "n", text: T("בודקים מה רץ...")}));
  const load = async () => {
    if (!here("agents", no)) return clearInterval(tick); if (document.hidden) return;
    const got = await Promise.all(hosts.map(h => h.up ? ask("agents", {}, h.id).then(r => [h, r], () => [h, []]) : [h, null])); if (!here("agents", no)) return;
    const helpers = hosts.flatMap(h => h.sessions.flatMap(s => [...(s.split && ["plan", "run", "merge"].includes(s.split.state) ? s.split.parts.filter(p => p.state === "run").map(p => ({title: p.title, who: WHO[p.who], start: p.start * 1000, h, s})) : []),
      ...(s.review?.state === "run" ? [{title: T("Code Review של Codex"), who: "Codex", start: s.review.at * 1000, h, s}] : [])]));
    const all = got.flatMap(([h, r]) => (r || []).map(a => ({...a, h, s: h.sessions.find(s => s.key === a.session)}))), on = all.filter(a => a.on), off = all.filter(a => !a.on).slice(0, 30);
    const busy = hosts.flatMap(h => h.sessions.filter(s => s.status === "busy").map(s => ({h, s})));
    const jump = x => el("button", {class: "sm", text: T("פתיחה"), onclick: () => { cur.host = x.h.id; open(x.s?.key || x.session); enter() }}), from = x => `${x.s ? nameOf(x.s) : x.session} · ${T(x.h.label)}`;
    const mins = t => { const m = Math.max(0, Math.round((Date.now() - t) / 60000)); return m < 1 ? T("פחות מדקה") : m === 1 ? T("דקה") : T(`${m} דקות`) };
    S.replaceChildren(
      el("div", {}, el("h2", {text: T(`סוכנים שרצים עכשיו: ${on.length + helpers.length}`)}), el("p", {class: "n", text: T("סוכני משנה שהסשנים הפעילו, ועוזרים של פיצול ו-Code Review.")}),
        ...helpers.map(x => row(x.title, `${x.who} · ${from(x)} · ${mins(x.start)}`, jump(x))),
        ...on.map(x => row(x.title, [x.model, x.type, from(x), x.start && mins(Date.parse(x.start)), x.doing && T(`עכשיו: ${x.doing}`)].filter(Boolean).join(" · "), jump(x))),
        on.length + helpers.length ? null : row(T("אין כרגע סוכנים שרצים"), null)),
      el("div", {}, el("h2", {text: T(`סשנים שעובדים עכשיו: ${busy.length}`)}), ...busy.map(x => row(nameOf(x.s), `${T(x.h.label)} · ${line(x.s)}`, jump(x)))),
      off.length ? el("div", {}, el("h2", {text: T("הסתיימו בשעה האחרונה")}), ...off.map(x => row(x.title, [x.model, x.type, from(x), ago(x.last * 1000)].filter(Boolean).join(" · ")))) : "",
      ...got.filter(([, r]) => !r).map(([h]) => el("p", {class: "n", text: `${T(h.label)}: ${T("אין כרגע חיבור למחשב הזה")}`})));
  };
  await load(); clearInterval(tick); tick = setInterval(load, 4000);
}

async function connections() {
  const no = ++setNo, S = $("set");
  const boxes = hosts.map(h => el("div", {}, el("h2", {text: T(h.label)}), el("p", {class: "n", text: h.up ? T("בודקים...") : T("אין כרגע חיבור למחשב הזה")})));
  S.replaceChildren(el("div", {}, el("h2", {text: T("מחשבים במערכת")}), el("p", {class: "n", text: T("אחרי ההוספה הסשנים של המחשב מופיעים כאן, והשמות וההגדרות משותפים לכל המחשבים.")}),
    ...hosts.filter(h => h.joined).map(h => row(h.label, h.up ? T("מחובר") : T("אין כרגע חיבור למחשב הזה"), el("button", {class: "sm", text: T("הסרה"), onclick: async () => { if (await box(T(`להסיר את ${h.label}?`), T("הסשנים שלו ימשיכו לרוץ, אבל לא יופיעו כאן."), T("הסרה"))) try { await act("join_del", {id: h.id}); setTimeout(connections, 500) } catch {} }}))),
    row(T("מחשב חדש"), T("Linux, Mac או Windows שמחובר לרשת הפרטית שלך ב-Tailscale"), el("button", {class: "sm", text: T("הוספת מחשב"), onclick: addComputer}))), ...boxes);
  hosts.forEach((h, n) => h.up && machine(h, boxes[n], no));
}
async function addComputer() {
  const name = el("input", {type: "text", required: true, maxlength: 30}), enter = el("input", {type: "checkbox"});
  if (!await box(T("הוספת מחשב"), null, T("המשך"), [{label: T("שם"), el: name}], [el("label", {class: "tick"}, enter, el("span", {text: T("לאפשר למחשב הזה גם להיכנס לאתר")}))])) return;
  try { const r = await act("join_new", {name: name.value, enter: enter.checked});
    await box(T("פקודה אחת במחשב החדש"), T("פותחים בו טרמינל ומריצים את הפקודה. היא טובה לפעם אחת, ל-15 דקות. אם Claude Code לא מותקן, היא תתקין גם אותו."), null, [], [["Linux, Mac", r.cmd], ["Windows (PowerShell)", r.windows]].flatMap(([where, cmd]) => [el("h3", {dir: "ltr", text: where}), el("pre", {class: "cmd", dir: "ltr", text: cmd}), el("button", {type: "button", class: "sm", text: T("העתקה"), onclick: () => navigator.clipboard.writeText(cmd).then(() => toast("הפקודה הועתקה"), () => toast("לא הצלחתי להעתיק. אפשר לסמן את הפקודה ולהעתיק."))})])); connections() } catch {}
}
async function machine(h, D, no) {
  let c; try { c = await ask("conn", {}, h.id) } catch (e) { if (here("conn", no)) D.lastChild.textContent = T(e.message); return }
  if (!here("conn", no)) return;
  const again = () => here("conn", no) && machine(h, D, no), btn = (text, fn, cls = "sm") => el("button", {class: cls, text, onclick: async e => { const b = e.currentTarget; b.disabled = true; try { await fn() } catch {} if (b.isConnected) { b.disabled = false; again() } }});
  const install = tool => btn(T("התקנה"), async () => { if (!await box(T(`להתקין את ${tool === "codex" ? "Codex" : "Grok Build"}?`), T("ההתקנה היא מהאתר הרשמי של הספק, רק למשתמש שלך במחשב הזה."), T("התקנה"))) return; toast("מתקינים. זה יכול לקחת כמה דקות."); await act("install", {tool}, h.id); toast("ההתקנה הסתיימה") });
  D.replaceChildren(el("h2", {text: T(h.label)}));
  const cl = el("div"); D.append(cl); cl.append(row("Claude", c.claude ? T("קוראים את החשבונות...") : T("לא מותקן")));
  D.append(...(c.codex ? [...c.codexAccounts.map(a => row(el("span", {}, "Codex · ", el("bdi", {text: a.email || "ChatGPT"})), a.active ? T("פעיל עכשיו") : T("מחובר"),
      !a.active && btn(T("שימוש בחשבון הזה"), () => act("codex_use", {id: a.id}, h.id)), btn(T("ניתוק"), async () => { if (await box(T("לנתק את החשבון?"), a.email || "ChatGPT", T("ניתוק"))) await act("logout", {tool: "codex", id: a.id}, h.id) }))),
      row("Codex", c.codexAccounts.length ? T("אפשר לחבר עוד חשבון") : T("מותקן, לא מחובר"), btn(c.codexAccounts.length ? T("הוספת חשבון") : T("חיבור"), () => device("codex", h)))] : [row("Codex", T("לא מותקן"), install("codex"))]),
    c.grok ? row("Grok Build", c.grokIn ? T("מחובר") : T("מותקן, לא מחובר"), c.grokIn ? btn(T("ניתוק"), () => act("logout", {tool: "grok"}, h.id)) : btn(T("חיבור"), () => device("grok", h))) : row("Grok Build", T("לא מותקן. נדרש מנוי של Grok או X"), install("grok")));
  if (!c.claude) return;
  cl.replaceChildren(row("Claude", T("מותקן. נכנסים לחשבון מתוך Claude Code עצמו, בסשן חדש")));
}
async function device(tool, h) {          // the provider's own page does the sign-in; here only its link and code
  const r = await act("login_start", {tool}, h.id); let open = true;
  const say = el("p", {text: T("מחכים לאישור...")}), wait = (async () => { while (open) { await new Promise(r => setTimeout(r, 2500)); if (!open) return; const x = await ask("login_state", {tool}, h.id).catch(() => null); if (x && x.state !== "wait") { open = false; $("dlg").close(); toast(x.state === "ok" ? "החשבון חובר" : "החיבור לא הושלם. אפשר לנסות שוב."); return x.state === "ok" } } })();
  await box(T(`חיבור ${tool === "codex" ? "Codex" : "Grok"}`), T("פותחים את הקישור, נכנסים לחשבון שרוצים לחבר ומזינים שם את הקוד."), null, [], [el("p", {}, el("a", {class: "go link", href: r.url, target: "_blank", rel: "noopener noreferrer", text: T("פתיחת דף החיבור")})), r.code && el("p", {class: "bigcode", dir: "ltr", text: r.code}), say]);
  if (open) { open = false; quiet(ask("login_cancel", {tool}, h.id)) } await wait;
}
if (store.get("term", false)) { B.classList.add("t") }
$("vt").setAttribute("aria-pressed", B.classList.contains("t")); $("vc").setAttribute("aria-pressed", !B.classList.contains("t"));
door();
