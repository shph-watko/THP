import { DurableObject } from "cloudflare:workers";
import { connect } from "cloudflare:sockets";

const APP_NAME = "Deadline Hero";
const MAX_UPLOAD = 8 * 1024 * 1024;
const MAX_TASK_ATTACHMENT = 8 * 1024 * 1024;
const MAX_TASK_ATTACHMENTS = 10;
const MAX_TASK_ATTACHMENT_TOTAL = 40 * 1024 * 1024;
const APP_URL = "https://deadlinehero.mywebapp.website";
const DEADLINE_HERO_ICON = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512"><defs><linearGradient id="dh-bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#7664ed"/><stop offset="1" stop-color="#4c35bd"/></linearGradient><linearGradient id="dh-card" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#ffffff"/><stop offset="1" stop-color="#f5f2ff"/></linearGradient></defs><rect width="512" height="512" rx="112" fill="url(#dh-bg)"/><circle cx="391" cy="118" r="42" fill="#ffd76b"/><path d="M391 83v70M356 118h70M367 94l48 48M415 94l-48 48" stroke="#5a43bc" stroke-width="10" stroke-linecap="round"/><rect x="88" y="137" width="336" height="300" rx="48" fill="url(#dh-card)" stroke="#ded8ff" stroke-width="13"/><path d="M88 224h336" stroke="#ded8ff" stroke-width="13"/><path d="M176 111v68M336 111v68" stroke="#ffffff" stroke-width="25" stroke-linecap="round"/><path d="M176 111v68M336 111v68" stroke="#4c35bd" stroke-width="10" stroke-linecap="round"/><rect x="133" y="268" width="70" height="62" rx="16" fill="#e8e3ff"/><rect x="221" y="268" width="70" height="62" rx="16" fill="#e8e3ff"/><rect x="309" y="268" width="70" height="62" rx="16" fill="#e8e3ff"/><rect x="133" y="349" width="70" height="53" rx="16" fill="#e8e3ff"/><rect x="221" y="349" width="158" height="53" rx="17" fill="#6e5be1"/><path d="M256 370l20 19 40-43" fill="none" stroke="#ffffff" stroke-width="17" stroke-linecap="round" stroke-linejoin="round"/><path d="M98 94l9 24 24 9-24 9-9 24-9-24-24-9 24-9z" fill="#ffd76b"/><path d="M407 337l8 19 19 8-19 8-8 19-8-19-19-8 19-8z" fill="#c8c0ff"/></svg>';

function json(data, status = 200, extra = {}) {
  return new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...extra } });
}
function fail(message, status = 400) { return json({ error: message }, status); }
function rid() { return crypto.randomUUID(); }
function randomToken(bytes = 24) {
  const a = new Uint8Array(bytes); crypto.getRandomValues(a);
  return Array.from(a, x => x.toString(16).padStart(2, "0")).join("");
}
function b64url(bytes) {
  let s = ""; for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
function utf8(s) { return new TextEncoder().encode(s); }
function unb64url(s) {
  const v = s.replace(/-/g, "+").replace(/_/g, "/");
  const raw = atob(v + "=".repeat((4 - v.length % 4) % 4));
  return Uint8Array.from(raw, c => c.charCodeAt(0));
}
async function hmac(secret, value) {
  const key = await crypto.subtle.importKey("raw", utf8(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, utf8(value)));
}
async function makeSession(env, user) {
  if (!env.SESSION_SECRET) throw new Error("SESSION_SECRET is not configured");
  const payload = b64url(utf8(JSON.stringify({ sub: user.id, exp: Date.now() + 7 * 86400000 })));
  return payload + "." + b64url(await hmac(env.SESSION_SECRET, payload));
}
async function readSession(request, env) {
  try {
    if (!env.SESSION_SECRET) return null;
    const cookies = Object.fromEntries((request.headers.get("cookie") || "").split(";").map(v => v.trim()).filter(Boolean).map(v => {
      const i = v.indexOf("="); return [v.slice(0, i), decodeURIComponent(v.slice(i + 1))];
    }));
    const token = cookies.thp_session;
    if (!token) return null;
    const parts = token.split(".");
    if (parts.length !== 2) return null;
    const expected = await hmac(env.SESSION_SECRET, parts[0]);
    const actual = unb64url(parts[1]);
    if (expected.length !== actual.length) return null;
    const key = await crypto.subtle.importKey("raw", utf8(env.SESSION_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
    if (!(await crypto.subtle.verify("HMAC", key, actual, utf8(parts[0])))) return null;
    const p = JSON.parse(new TextDecoder().decode(unb64url(parts[0])));
    if (!p.sub || p.exp < Date.now()) return null;
    const users = await db(env).query("SELECT id,email,name,picture,points,created_at FROM users WHERE id=?", [p.sub]);
    return users[0] || null;
  } catch { return null; }
}
function cookie(name, value, maxAge) { return name + "=" + encodeURIComponent(value) + "; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=" + maxAge; }
function readCookie(request, name) {
  const item = (request.headers.get("cookie") || "").split(";").map(v => v.trim()).find(v => v.startsWith(name + "="));
  return item ? decodeURIComponent(item.slice(name.length + 1)) : "";
}
function db(env) { return env.DB.getByName("thp-main"); }
async function q(env, sql, params = []) { return db(env).query(sql, params); }
async function run(env, sql, params = []) { return db(env).run(sql, params); }
async function body(request) { try { return await request.json(); } catch { return {}; } }
function clean(value, max = 2000) { return String(value ?? "").trim().slice(0, max); }
function isoNow() { return new Date().toISOString(); }
function escapeHtml(value) { return String(value ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])); }
function pageHeaders() {
  return {
    "content-type": "text/html; charset=utf-8", "cache-control": "no-store",
    "x-content-type-options": "nosniff", "referrer-policy": "strict-origin-when-cross-origin",
    "x-frame-options": "DENY", "permissions-policy": "camera=(), microphone=(), geolocation=()",
    "content-security-policy": "default-src 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; script-src 'self' 'unsafe-inline' https://unpkg.com; connect-src 'self' https://accounts.google.com https://oauth2.googleapis.com https://www.googleapis.com"
  };
}

const PAGE = String.raw`<!doctype html><html lang="th"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="theme-color" content="#6d5ce8"><meta name="mobile-web-app-capable" content="yes"><meta name="apple-mobile-web-app-capable" content="yes"><meta name="apple-mobile-web-app-title" content="Deadline Hero"><link rel="canonical" href="https://deadlinehero.mywebapp.website/"><link rel="manifest" href="/manifest.webmanifest"><link rel="icon" type="image/svg+xml" href="/brand/deadline-hero.svg"><link rel="apple-touch-icon" href="/brand/deadline-hero.svg"><title>Deadline Hero — Homework Planner</title><link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin><link href="https://fonts.googleapis.com/css2?family=Anuphan:wght@300;400;500;600;700&display=swap" rel="stylesheet"><style>:root{--brand:#6d5ce8;--brand2:#8b7cf6;--bg:#f6f7fb;--surface:#fff;--text:#202238;--muted:#85899f;--line:#e9eaf2;--soft:#f0efff;--good:#159b76;--warn:#d28b26;--bad:#d65365;--shadow:0 18px 60px rgba(37,34,75,.11)}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font-family:Anuphan,system-ui,sans-serif;font-size:14px}button,input,select,textarea{font:inherit}button{cursor:pointer;border:0}.hidden{display:none!important}.muted{color:var(--muted)}.small{font-size:12px}.app{min-height:100vh;display:flex}.sidebar{width:248px;background:var(--surface);border-right:1px solid var(--line);padding:24px 16px;display:flex;flex-direction:column;gap:26px;position:fixed;inset:0 auto 0 0;z-index:5}.brand{display:flex;gap:11px;align-items:center;padding:0 10px}.brand-mark{width:38px;height:38px;border-radius:13px;background:linear-gradient(135deg,#7567ed,#a39aff);color:white;display:grid;place-items:center;font-weight:700;font-size:17px;box-shadow:0 8px 18px #7868e544}.brand strong{font-size:18px;letter-spacing:.3px}.brand small{display:block;color:var(--muted);font-size:11px;margin-top:-3px}.nav-title{font-size:10px;letter-spacing:1.1px;color:#a1a4b4;font-weight:700;padding:0 12px 8px;text-transform:uppercase}.nav{display:grid;gap:5px}.nav button{display:flex;gap:12px;align-items:center;padding:11px 13px;background:transparent;color:#777b91;border-radius:11px;text-align:left;width:100%;transition:.18s}.nav button:hover{background:#f7f6ff;color:var(--brand)}.nav button.active{background:var(--soft);color:var(--brand);font-weight:600}.nav svg{width:18px;height:18px}.sidebar-bottom{margin-top:auto;border-top:1px solid var(--line);padding:16px 6px 0}.mini-profile{display:flex;align-items:center;gap:10px}.avatar{width:36px;height:36px;border-radius:50%;object-fit:cover;background:#e9e6ff}.avatar-fallback{display:grid;place-items:center;font-weight:700;color:var(--brand);background:var(--soft)}.mini-profile strong{display:block;font-size:13px}.mini-profile span{display:block;font-size:11px;color:var(--muted);max-width:145px;overflow:hidden;text-overflow:ellipsis}.main{margin-left:248px;width:calc(100% - 248px);min-height:100vh}.topbar{height:78px;background:#ffffffc9;backdrop-filter:blur(14px);border-bottom:1px solid var(--line);display:flex;align-items:center;justify-content:space-between;padding:0 34px;position:sticky;top:0;z-index:4}.topbar h1{font-size:20px;margin:0;font-weight:650}.topbar-actions{display:flex;align-items:center;gap:12px}.icon-btn{width:38px;height:38px;border:1px solid var(--line);background:white;border-radius:11px;color:#777b91;display:grid;place-items:center;position:relative}.icon-btn svg{width:18px}.dot{position:absolute;width:7px;height:7px;border-radius:50%;background:#e65a73;right:8px;top:7px;border:1px solid white}.content{max-width:1280px;margin:auto;padding:30px 34px 60px}.hello{display:flex;justify-content:space-between;align-items:flex-start;margin-bottom:24px}.hello h2{font-size:23px;margin:0 0 5px}.hello p{margin:0;color:var(--muted)}.btn{padding:10px 15px;border-radius:10px;font-weight:600;display:inline-flex;gap:8px;align-items:center;justify-content:center;transition:.18s}.btn svg{width:16px;height:16px}.btn-primary{background:var(--brand);color:white;box-shadow:0 7px 16px #6d5ce833}.btn-primary:hover{background:#5948d7;transform:translateY(-1px)}.btn-soft{background:var(--soft);color:var(--brand)}.btn-outline{background:white;border:1px solid var(--line);color:#5e6276}.btn-danger{background:#fff0f1;color:var(--bad)}.btn-sm{padding:7px 10px;font-size:12px}.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:15px;margin-bottom:22px}.stat{background:var(--surface);border:1px solid var(--line);border-radius:15px;padding:17px 18px;min-height:112px}.stat-top{display:flex;align-items:center;justify-content:space-between;color:var(--muted);font-size:12px}.stat-icon{width:32px;height:32px;border-radius:10px;background:var(--soft);color:var(--brand);display:grid;place-items:center}.stat-icon svg{width:17px}.stat strong{display:block;font-size:26px;margin-top:8px;line-height:1.2}.grid-main{display:grid;grid-template-columns:minmax(0,1.55fr) minmax(260px,.9fr);gap:17px}.panel{background:var(--surface);border:1px solid var(--line);border-radius:16px;padding:19px}.panel-head{display:flex;align-items:center;justify-content:space-between;margin-bottom:15px}.panel-head h3{font-size:15px;margin:0;font-weight:650}.link-btn{background:transparent;color:var(--brand);font-weight:600;font-size:12px}.task-list{display:grid;gap:9px}.task-row{display:flex;align-items:center;gap:12px;padding:12px;border:1px solid var(--line);border-radius:12px}.task-mark{width:4px;align-self:stretch;border-radius:4px;background:var(--brand)}.task-main{min-width:0;flex:1}.task-main strong{display:block;font-size:13px;white-space:nowrap;text-overflow:ellipsis;overflow:hidden}.task-main span{display:block;font-size:11px;color:var(--muted);margin-top:3px}.pill{display:inline-flex;align-items:center;padding:4px 8px;border-radius:30px;font-size:10px;font-weight:600;white-space:nowrap;background:#f0f1f6;color:#74788d}.pill.pending{background:#fff4df;color:#a86e17}.pill.approved{background:#e5f7f0;color:#128562}.pill.rejected{background:#fff0f1;color:#c54b5b}.pill.overdue{background:#fff0f1;color:#c54b5b}.empty{padding:28px 16px;text-align:center;color:var(--muted);border:1px dashed var(--line);border-radius:12px}.empty svg{width:25px;height:25px;margin-bottom:8px;color:#a6a2d9}.quick{display:grid;gap:10px}.quick button{display:flex;gap:12px;align-items:center;padding:12px;border:1px solid var(--line);background:white;border-radius:12px;text-align:left}.quick button:hover{border-color:#d5d0ff;background:#fbfaff}.quick-icon{width:34px;height:34px;border-radius:10px;background:var(--soft);color:var(--brand);display:grid;place-items:center}.quick-icon svg{width:17px}.quick strong{display:block;font-size:12px}.quick span{font-size:11px;color:var(--muted)}.toolbar{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:16px}.field{display:grid;gap:6px;margin-bottom:13px}.field label{font-size:12px;color:#646981;font-weight:600}.input,.field input,.field select,.field textarea{width:100%;padding:10px 12px;border:1px solid #e4e5ef;border-radius:10px;background:#fff;color:var(--text);outline:0}.field textarea{min-height:90px;resize:vertical}.input:focus,.field input:focus,.field select:focus,.field textarea:focus{border-color:#a39af2;box-shadow:0 0 0 3px #8b7cf622}.search{min-width:220px;max-width:320px}.task-actions{display:flex;gap:6px;align-items:center}.task-actions .btn{padding:6px 8px}.review-card{display:grid;grid-template-columns:1fr auto;gap:12px;padding:15px;border:1px solid var(--line);border-radius:13px;margin-bottom:10px}.review-card h4{margin:0 0 5px;font-size:14px}.review-card p{margin:0;color:var(--muted);font-size:12px}.review-meta{font-size:11px;color:var(--muted);margin-top:7px}.group-card{padding:17px;border:1px solid var(--line);border-radius:14px;margin-bottom:10px}.group-card-head{display:flex;justify-content:space-between;gap:12px;align-items:center}.group-card h4{margin:0;font-size:15px}.code-box{background:#f7f7fb;border:1px dashed #d8d9e4;padding:9px 11px;border-radius:9px;display:flex;align-items:center;justify-content:space-between;margin-top:12px;font-size:12px}.themes{display:grid;grid-template-columns:repeat(3,1fr);gap:13px}.theme-card{border:1px solid var(--line);border-radius:14px;overflow:hidden;background:white}.theme-preview{height:104px;padding:13px;display:flex;gap:8px}.theme-sidebar{width:21%;border-radius:7px}.theme-content{flex:1;display:grid;gap:7px}.theme-line{height:12px;border-radius:5px}.theme-surface{height:48px;border-radius:7px}.theme-info{padding:13px}.theme-info strong{display:block}.theme-info p{font-size:11px;color:var(--muted);margin:4px 0 10px}.theme-info .btn{width:100%}.notification{display:flex;gap:12px;padding:14px 0;border-bottom:1px solid var(--line)}.notification:last-child{border-bottom:0}.notification-icon{width:34px;height:34px;border-radius:10px;background:var(--soft);color:var(--brand);display:grid;place-items:center;flex-shrink:0}.notification-icon svg{width:17px}.notification strong{font-size:13px}.notification p{margin:3px 0;color:var(--muted);font-size:12px}.notification time{font-size:10px;color:#a0a3b0}.setting-row{display:flex;justify-content:space-between;align-items:center;padding:13px 0;border-bottom:1px solid var(--line);gap:15px}.setting-row:last-child{border:0}.setting-row strong{display:block;font-size:13px}.setting-row span{display:block;color:var(--muted);font-size:11px}.switch{width:42px;height:24px;border-radius:20px;background:#d7d9e2;padding:3px;flex-shrink:0}.switch i{display:block;width:18px;height:18px;border-radius:50%;background:white;transition:.2s}.switch.on{background:var(--brand)}.switch.on i{transform:translateX(18px)}.calendar{display:grid;grid-template-columns:repeat(7,1fr);gap:6px}.cal-head{text-align:center;font-size:11px;color:var(--muted);padding:8px}.cal-day{border:1px solid var(--line);min-height:90px;border-radius:9px;padding:8px;background:white;text-align:left}.cal-day.today{border-color:var(--brand);background:#fbfaff}.cal-day.muted-day{opacity:.45}.cal-day strong{font-size:12px}.cal-dot{height:4px;border-radius:3px;background:var(--brand);margin-top:7px}.calendar-nav{display:flex;gap:9px;align-items:center}.calendar-nav strong{min-width:130px;text-align:center}.modal-root{position:fixed;inset:0;z-index:20;display:none;align-items:center;justify-content:center;padding:18px}.modal-root.open{display:flex}.overlay{position:absolute;inset:0;background:rgba(20,22,42,.42);backdrop-filter:blur(5px);animation:fade .18s}.modal-card{position:relative;background:white;width:min(560px,100%);max-height:90vh;overflow:auto;border-radius:18px;padding:22px;box-shadow:var(--shadow);animation:pop .2s}.modal-head{display:flex;justify-content:space-between;align-items:center;margin-bottom:17px}.modal-head h3{margin:0;font-size:17px}.modal-close{width:32px;height:32px;border-radius:9px;background:#f4f4f8;color:#777}.modal-actions{display:flex;justify-content:flex-end;gap:8px;margin-top:18px}.toast{position:fixed;z-index:40;left:50%;bottom:24px;transform:translate(-50%,18px);opacity:0;pointer-events:none;background:#24243a;color:white;padding:11px 16px;border-radius:11px;box-shadow:var(--shadow);transition:.2s;font-size:13px}.toast.show{opacity:1;transform:translate(-50%,0)}.login{min-height:100vh;display:grid;place-items:center;padding:22px;background:radial-gradient(circle at 15% 10%,#ece9ff,transparent 30%),radial-gradient(circle at 90% 85%,#e6f7f6,transparent 30%),#f7f8fc}.login-card{background:white;border:1px solid var(--line);width:min(430px,100%);padding:38px;border-radius:22px;box-shadow:var(--shadow);text-align:center}.login-logo{width:88px;height:88px;margin:0 auto 17px;border-radius:22px;display:block;overflow:hidden}.login-logo img{width:100%;height:100%;display:block;object-fit:contain}.login-card h1{font-size:24px;margin:0}.login-card p{color:var(--muted);line-height:1.7;margin:8px 0 24px}.google-btn{height:46px;width:100%;background:white;border:1px solid var(--line);border-radius:11px;font-weight:600;display:flex;gap:11px;align-items:center;justify-content:center}.google-btn:hover{background:#fafaff;border-color:#ccc6ff}.login-note{font-size:11px;color:var(--muted);margin-top:16px}.mobile-menu{display:none}@keyframes fade{from{opacity:0}to{opacity:1}}@keyframes pop{from{transform:translateY(8px) scale(.98);opacity:0}to{transform:none;opacity:1}}@media(max-width:1000px){.stats{grid-template-columns:repeat(2,1fr)}.grid-main{grid-template-columns:1fr}.themes{grid-template-columns:repeat(2,1fr)}}@media(max-width:720px){.sidebar{width:72px;padding:20px 9px}.brand{padding:0 7px}.brand strong,.brand small,.nav-title,.nav button span,.mini-profile div,.sidebar-bottom{display:none}.nav{margin-top:12px}.nav button{justify-content:center;padding:12px}.main{margin-left:72px;width:calc(100% - 72px)}.topbar{height:66px;padding:0 15px}.topbar h1{font-size:17px}.content{padding:22px 15px 45px}.hello{gap:10px;align-items:center}.hello h2{font-size:19px}.hello p{font-size:11px}.hello>.btn{font-size:11px;padding:8px}.stats{gap:9px}.stat{padding:13px;min-height:96px}.stat strong{font-size:22px}.stat-top{font-size:10px}.stat-icon{width:28px;height:28px}.panel{padding:14px}.task-row{gap:8px}.task-actions{flex-wrap:wrap}.themes{grid-template-columns:1fr}.review-card{grid-template-columns:1fr}.calendar{gap:3px}.cal-day{min-height:62px;padding:5px}.cal-head{font-size:9px}.calendar-nav strong{min-width:100px}.modal-card{padding:17px}.mobile-menu{display:grid}}@media(max-width:430px){.stats{grid-template-columns:repeat(2,1fr)}.hello>.btn{white-space:nowrap}.task-row{align-items:flex-start}.task-row>.pill{display:none}.topbar-actions .profile-name{display:none}}
.sidebar{display:none!important}.main{margin-left:0!important;width:100%!important}.content{padding-bottom:112px!important}
.bottom-nav{position:fixed;z-index:12;left:0;right:0;bottom:0;display:flex;align-items:stretch;justify-content:space-around;gap:0;min-height:74px;padding:8px 5px calc(8px + env(safe-area-inset-bottom));background:rgba(255,255,255,.96);border-top:1px solid var(--line);box-shadow:0 -8px 28px rgba(39,36,80,.08);backdrop-filter:blur(18px)}
.bottom-nav button{flex:1 1 0;min-width:0;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:4px;background:transparent;border-radius:12px;color:#85899f;padding:6px 1px;font-size:9px;line-height:1.15;font-weight:500;white-space:nowrap}
.bottom-nav button svg{width:19px;height:19px;stroke-width:1.9}.bottom-nav button.active{color:var(--brand);background:var(--soft);font-weight:700}.mobile-menu{display:none!important}
.notice-card{width:min(480px,calc(100vw - 32px));padding:30px 26px 24px;text-align:center;border-radius:24px}
.notice-icon{width:58px;height:58px;border-radius:18px;display:grid;place-items:center;margin:0 auto 15px;background:var(--soft);color:var(--brand)}.notice-icon svg{width:28px;height:28px}.notice-card h3{font-size:21px;margin:0 0 10px}.notice-card p{font-size:15px;line-height:1.75;color:#6e7186;margin:0 0 22px;overflow-wrap:anywhere}.notice-card .btn{width:100%;padding:13px 16px;font-size:14px;border-radius:12px}
.urgency-preview{display:flex;justify-content:space-between;align-items:center;padding:14px 15px;background:var(--soft);border:1px solid #e6e1ff;border-radius:12px;margin:4px 0 14px}.urgency-preview strong{font-size:25px;color:var(--brand)}.urgency-preview span{font-size:12px;color:#77738f;line-height:1.5}
.more-menu-root{display:none;position:fixed;inset:0;z-index:30}.more-menu-root.open{display:block}.more-menu-backdrop{position:absolute;inset:0;width:100%;height:100%;background:rgba(26,25,46,.28);backdrop-filter:blur(3px)}.more-menu-panel{position:absolute;right:12px;bottom:calc(86px + env(safe-area-inset-bottom));width:min(340px,calc(100vw - 24px));padding:17px;background:var(--surface);border:1px solid var(--line);border-radius:20px;box-shadow:0 18px 60px rgba(32,28,70,.2)}.more-menu-head{display:flex;align-items:center;justify-content:space-between;margin-bottom:12px}.more-menu-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}.more-menu-grid button{display:flex;align-items:center;gap:10px;min-width:0;padding:12px 10px;text-align:left;border:1px solid var(--line);border-radius:13px;background:var(--bg);color:var(--text);font-size:12px}.more-menu-grid button.selected{border-color:var(--brand);background:var(--soft);color:var(--brand)}.more-menu-icon{width:34px;height:34px;display:grid;place-items:center;flex:0 0 34px;border-radius:10px;background:var(--soft);color:var(--brand)}.more-menu-icon svg{width:18px;height:18px}.file-picker{display:flex;align-items:center;gap:10px;padding:13px;border:1px dashed #c9c4e9;border-radius:13px;background:#faf9ff}.file-picker input{width:100%;min-width:0;font-size:12px}.file-preview{display:grid;gap:7px;margin-top:9px}.file-preview-item,.task-file-row{display:flex;align-items:center;gap:9px;padding:9px 10px;border:1px solid var(--line);border-radius:10px;background:var(--bg);font-size:12px}.file-preview-item span,.task-file-row span{min-width:0;overflow-wrap:anywhere;flex:1}.task-file-row a{color:var(--brand);font-weight:600;text-decoration:none;white-space:nowrap}.task-file-info{font-size:11px;color:var(--muted);margin-top:2px}.task-files-empty{padding:16px;border:1px dashed var(--line);border-radius:12px;text-align:center;color:var(--muted);font-size:13px}.push-panel{margin-top:16px}.push-actions{display:flex;gap:9px;flex-wrap:wrap;margin-top:14px}.push-status{display:inline-flex;align-items:center;gap:6px;font-size:11px;padding:5px 9px;border-radius:30px;background:#f0f1f6;color:#73778c}.push-status.on{background:#e5f7f0;color:#128562}
@media(max-width:430px){.bottom-nav{min-height:70px;padding-left:2px;padding-right:2px}.bottom-nav button{font-size:8px;gap:3px}.bottom-nav button svg{width:18px;height:18px}.notice-card{padding:25px 20px 20px}}
</style></head><body><div id="app"></div><div id="modal" class="modal-root"></div><div id="toast" class="toast"></div><script src="https://unpkg.com/lucide@latest"></script><script>
const state={user:null,settings:{},view:"dashboard",tasks:[],groups:[],themes:[],notifications:[],reviews:[],points:[],month:new Date(),search:""};
const MAX_TASK_ATTACHMENT=8*1024*1024,MAX_TASK_ATTACHMENTS=10,MAX_TASK_ATTACHMENT_TOTAL=40*1024*1024;
const $=s=>document.querySelector(s);
const esc=v=>String(v??"").replace(/[&<>"\x27]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","\x27":"&#39;"}[c]));
const api=async(path,options={})=>{const r=await fetch(path,{credentials:"same-origin",...options});let d={};try{d=await r.json()}catch{}if(!r.ok)throw new Error(d.error||"เกิดข้อผิดพลาด");return d};
const post=(path,data)=>api(path,{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify(data||{})});
function toast(m){const root=$("#modal");root.innerHTML='<div class="overlay" data-close></div><section class="modal-card notice-card" role="dialog" aria-modal="true"><div class="notice-icon"><i data-lucide="bell-ring"></i></div><h3>แจ้งเตือน</h3><p>'+esc(m)+'</p><button class="btn btn-primary" data-close>รับทราบ</button></section>';root.classList.add("open");root.querySelectorAll("[data-close]").forEach(x=>x.onclick=closeModal);icons()}
function icons(){if(window.lucide)lucide.createIcons()}
function openModal(title,content,ready){const m=$("#modal");m.innerHTML='<div class="overlay" data-close></div><section class="modal-card"><div class="modal-head"><h3>'+title+'</h3><button class="modal-close" data-close><i data-lucide="x"></i></button></div><div class="modal-body">'+content+'</div></section>';m.classList.add("open");m.querySelectorAll("[data-close]").forEach(x=>x.onclick=closeModal);if(ready)ready(m);icons()}
function closeModal(){$("#modal").classList.remove("open");$("#modal").innerHTML=""}
function dateText(v){if(!v)return "ไม่ระบุกำหนดส่ง";return new Date(v).toLocaleString("th-TH",{dateStyle:"medium",timeStyle:"short"})}
function dueLabel(v){if(!v)return "ไม่ระบุวันส่ง";const n=new Date(v)-Date.now();if(n<0)return "เลยกำหนดแล้ว";if(n<86400000)return "ภายใน 24 ชั่วโมง";return dateText(v)}
function statusPill(s){const map={pending:["รอตรวจ","pending"],approved:["ผ่านการตรวจ","approved"],rejected:["ต้องแก้ไข","rejected"]};const x=map[s]||["ยังไม่ส่ง",""];return '<span class="pill '+x[1]+'">'+x[0]+'</span>'}
function empty(msg,ico="inbox"){return '<div class="empty"><i data-lucide="'+ico+'"></i><div>'+msg+'</div></div>'}
function loginView(config){$("#app").innerHTML='<div class="login"><div class="login-card"><div class="login-logo"><img src="/brand/deadline-hero.svg" alt="Deadline Hero"></div><h1>Deadline Hero</h1><p>จัดการการบ้าน ติดตามกำหนดส่ง<br>ส่งหลักฐาน ตรวจงาน และสะสมแต้มแลกธีม</p><button class="google-btn" id="googleLogin"><svg width="18" height="18" viewBox="0 0 48 48"><path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"/><path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.73 7.17l7.4 5.74c4.33-4 7.37-9.88 7.37-17.38z"/><path fill="#FBBC05" d="M10.53 28.59A14.4 14.4 0 0 1 9.75 24c0-1.6.27-3.15.76-4.59l-7.98-6.19A23.9 23.9 0 0 0 0 24c0 3.87.93 7.53 2.56 10.78l7.97-6.19z"/><path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.9-5.77l-7.4-5.74c-2.05 1.38-4.67 2.2-8.5 2.2-6.26 0-11.57-4.22-13.46-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"/></svg>เข้าสู่ระบบด้วย Google</button><div class="login-note">'+(config.googleEnabled?"ระบบนี้เป็นพื้นที่ส่วนตัว ต้องเข้าสู่ระบบก่อนใช้งาน":"ยังไม่ได้ตั้งค่า Google OAuth โปรดทำตามคู่มือ README.md")+'</div></div></div>';$("#googleLogin").onclick=()=>location.href="/api/auth/google"+(new URLSearchParams(location.search).get("invite")?"?invite="+encodeURIComponent(new URLSearchParams(location.search).get("invite")):"")}
const nav=[["dashboard","layout-dashboard","ภาพรวม"],["tasks","book-open-check","การบ้านของฉัน"],["calendar","calendar-days","ปฏิทิน"],["reviews","clipboard-check","ศูนย์ตรวจงาน"],["groups","users","กลุ่มของฉัน"],["points","wallet","แต้มและธีม"],["notifications","bell","การแจ้งเตือน"],["settings","settings","ตั้งค่า"]];
const titles=Object.fromEntries(nav.map(x=>[x[0],x[2]]));
function shell(content){
 const mainNav=nav.slice(0,3),moreNav=nav.slice(3),moreActive=moreNav.some(x=>x[0]===state.view);
 $("#app").innerHTML='<div class="app"><main class="main"><header class="topbar"><h1>'+titles[state.view]+'</h1><div class="topbar-actions"><button class="icon-btn" id="notificationTop" title="การแจ้งเตือน"><i data-lucide="bell"></i>'+(state.notifications.some(n=>!n.is_read)?'<b class="dot"></b>':'')+'</button><button class="icon-btn" id="logout" title="ออกจากระบบ"><i data-lucide="log-out"></i></button></div></header><div class="content">'+content+'</div></main><nav class="bottom-nav" aria-label="เมนูหลัก">'+mainNav.map(x=>'<button data-view="'+x[0]+'" class="'+(state.view===x[0]?"active":"")+'" aria-label="'+x[2]+'"><i data-lucide="'+x[1]+'"></i><span>'+x[2]+'</span></button>').join("")+'<button id="moreMenuBtn" class="'+(moreActive?"active":"")+'" aria-label="เมนูเพิ่มเติม" aria-expanded="false"><i data-lucide="ellipsis"></i><span>เพิ่มเติม</span></button></nav><div id="moreMenu" class="more-menu-root" aria-hidden="true"><button class="more-menu-backdrop" data-more-close aria-label="ปิดเมนู"></button><section class="more-menu-panel" role="dialog" aria-modal="true" aria-label="เมนูเพิ่มเติม"><div class="more-menu-head"><strong>เมนูเพิ่มเติม</strong><button class="icon-btn" data-more-close aria-label="ปิด"><i data-lucide="x"></i></button></div><div class="more-menu-grid">'+moreNav.map(x=>'<button data-more-view="'+x[0]+'" class="'+(state.view===x[0]?"selected":"")+'"><span class="more-menu-icon"><i data-lucide="'+x[1]+'"></i></span><span>'+x[2]+'</span></button>').join("")+'</div></section></div></div>';
 document.querySelectorAll("[data-view]").forEach(b=>b.onclick=()=>{state.view=b.dataset.view;render()});
 document.querySelectorAll("[data-more-view]").forEach(b=>b.onclick=()=>{state.view=b.dataset.moreView;render()});
 const more=$("#moreMenu"),moreBtn=$("#moreMenuBtn"),closeMore=()=>{if(more){more.classList.remove("open");more.setAttribute("aria-hidden","true")}if(moreBtn)moreBtn.setAttribute("aria-expanded","false")};
 if(moreBtn)moreBtn.onclick=()=>{const open=!more.classList.contains("open");more.classList.toggle("open",open);more.setAttribute("aria-hidden",String(!open));moreBtn.setAttribute("aria-expanded",String(open))};
 document.querySelectorAll("[data-more-close]").forEach(b=>b.onclick=closeMore);
 $("#notificationTop").onclick=()=>{state.view="notifications";render()};
 $("#logout").onclick=logout;
 icons();
}
function taskCard(t){const status=t.submission_status;const isOver=t.due_at&&new Date(t.due_at)<new Date()&&status!=="approved";return '<div class="task-row"><div class="task-mark" style="background:'+(t.priority==="สูง"?"#df6576":t.priority==="ต่ำ"?"#2aa783":"#7868e8")+'"></div><div class="task-main"><strong>'+esc(t.title)+'</strong><span>'+esc(t.subject||"ไม่ระบุวิชา")+' · '+(t.type==="group"?"งานกลุ่ม":"ส่วนตัว")+' · '+esc(dueLabel(t.due_at))+'</span></div>'+(status?statusPill(status):'<span class="pill '+(isOver?"overdue":"")+'">'+(isOver?"เลยกำหนด":"ยังไม่ส่ง")+'</span>')+'<div class="task-actions">'+(Number(t.attachment_count)>0?'<button class="btn btn-outline btn-sm" data-task-files="'+t.id+'"><i data-lucide="paperclip"></i> '+t.attachment_count+'</button>':'')+'<button class="btn btn-soft btn-sm" data-submit="'+t.id+'"><i data-lucide="upload"></i> ส่งงาน</button><button class="btn btn-outline btn-sm" data-edit="'+t.id+'"><i data-lucide="more-horizontal"></i></button></div></div>'}
async function dashboard(){const d=await api("/api/dashboard");state.tasks=d.tasks;return '<div class="hello"><div><h2>สวัสดี '+esc(state.user.name||"")+'</h2><p>มาดูว่าวันนี้มีงานอะไรที่ต้องจัดการบ้าง</p></div><button class="btn btn-primary" id="newTask"><i data-lucide="plus"></i> เพิ่มการบ้าน</button></div><div class="stats"><div class="stat"><div class="stat-top">การบ้านทั้งหมด <span class="stat-icon"><i data-lucide="book-open"></i></span></div><strong>'+d.stats.total+'</strong></div><div class="stat"><div class="stat-top">กำลังดำเนินการ <span class="stat-icon"><i data-lucide="clock-3"></i></span></div><strong>'+d.stats.active+'</strong></div><div class="stat"><div class="stat-top">รอตรวจสอบ <span class="stat-icon"><i data-lucide="clipboard-check"></i></span></div><strong>'+d.stats.pending+'</strong></div><div class="stat"><div class="stat-top">แต้มสะสม <span class="stat-icon"><i data-lucide="wallet"></i></span></div><strong>'+d.stats.points+'</strong></div></div><div class="grid-main"><section class="panel"><div class="panel-head"><h3>ใกล้ถึงกำหนดส่ง</h3><button class="link-btn" data-view="tasks">ดูทั้งหมด</button></div><div class="task-list">'+(d.tasks.length?d.tasks.slice(0,6).map(taskCard).join(""):empty("ยังไม่มีการบ้าน เพิ่มงานชิ้นแรกของคุณได้เลย","notebook-pen"))+'</div></section><section class="panel"><div class="panel-head"><h3>ทางลัด</h3></div><div class="quick"><button id="quickTask"><span class="quick-icon"><i data-lucide="plus"></i></span><div><strong>เพิ่มการบ้านใหม่</strong><span>บันทึกงานและกำหนดส่ง</span></div></button><button id="quickReview"><span class="quick-icon"><i data-lucide="clipboard-check"></i></span><div><strong>ตรวจการบ้านของเพื่อน</strong><span>ตรวจหลักฐานที่รออนุมัติ</span></div></button><button id="quickGroup"><span class="quick-icon"><i data-lucide="users"></i></span><div><strong>จัดการกลุ่ม</strong><span>สร้างกลุ่มหรือเข้าร่วมกลุ่ม</span></div></button><button id="quickTheme"><span class="quick-icon"><i data-lucide="palette"></i></span><div><strong>ร้านค้าธีม</strong><span>ใช้แต้มแลกสีเว็บไซต์</span></div></button></div></section></div>'}
async function tasksView(){state.tasks=await api("/api/tasks");const qv=state.search.toLowerCase();const arr=state.tasks.filter(t=>(t.title+" "+(t.subject||"")).toLowerCase().includes(qv));return '<div class="hello"><div><h2>การบ้านทั้งหมด</h2><p>จัดการงานส่วนตัวและงานกลุ่มในที่เดียว</p></div><button class="btn btn-primary" id="newTask"><i data-lucide="plus"></i> เพิ่มการบ้าน</button></div><div class="toolbar"><input class="input search" id="taskSearch" placeholder="ค้นหาวิชาหรือชื่อการบ้าน..." value="'+esc(state.search)+'"><span class="muted small">'+arr.length+' รายการ</span></div><div class="panel"><div class="task-list">'+(arr.length?arr.map(taskCard).join(""):empty("ไม่พบการบ้านที่ตรงกัน","search"))+'</div></div>'}
async function calendarView(){state.tasks=await api("/api/tasks");const m=state.month,y=m.getFullYear(),mo=m.getMonth(),first=new Date(y,mo,1),start=first.getDay(),days=new Date(y,mo+1,0).getDate();const labels=["อา","จ","อ","พ","พฤ","ศ","ส"];let cells=labels.map(d=>'<div class="cal-head">'+d+'</div>').join("");for(let i=0;i<start;i++)cells+='<div class="cal-day muted-day"></div>';for(let d=1;d<=days;d++){const dayTasks=state.tasks.filter(t=>t.due_at&&new Date(t.due_at).getFullYear()===y&&new Date(t.due_at).getMonth()===mo&&new Date(t.due_at).getDate()===d);const today=new Date();const isToday=today.getDate()===d&&today.getMonth()===mo&&today.getFullYear()===y;cells+='<button class="cal-day '+(isToday?"today":"")+'" data-calday="'+d+'"><strong>'+d+'</strong>'+(dayTasks.length?'<div class="cal-dot"></div><div class="small muted">'+dayTasks.length+' งาน</div>':'')+'</button>'}return '<div class="hello"><div><h2>ปฏิทินกำหนดส่ง</h2><p>ดูวันครบกำหนดของงานทั้งหมด</p></div><div class="calendar-nav"><button class="icon-btn" id="prevMonth"><i data-lucide="chevron-left"></i></button><strong>'+m.toLocaleDateString("th-TH",{month:"long",year:"numeric"})+'</strong><button class="icon-btn" id="nextMonth"><i data-lucide="chevron-right"></i></button></div></div><div class="panel"><div class="calendar">'+cells+'</div></div><div class="panel" style="margin-top:16px"><div class="panel-head"><h3 id="calTitle">งานในเดือนนี้</h3></div><div class="task-list">'+(state.tasks.filter(t=>t.due_at&&new Date(t.due_at).getMonth()===mo&&new Date(t.due_at).getFullYear()===y).length?state.tasks.filter(t=>t.due_at&&new Date(t.due_at).getMonth()===mo&&new Date(t.due_at).getFullYear()===y).map(taskCard).join(""):empty("ไม่มีงานในเดือนนี้","calendar"))+'</div></div>'}
async function reviewsView(){state.reviews=await api("/api/reviews");return '<div class="hello"><div><h2>งานที่รอการตรวจ</h2><p>ตรวจหลักฐานก่อนอนุมัติแต้มให้เพื่อน</p></div><span class="pill pending">'+state.reviews.length+' รายการ</span></div><div class="panel">'+(state.reviews.length?state.reviews.map(s=>'<div class="review-card"><div><h4>'+esc(s.title)+'</h4><p>ผู้ส่ง: '+esc(s.submitter_name)+' · '+esc(s.subject||"ไม่ระบุวิชา")+'</p><div class="review-meta">ส่งเมื่อ '+dateText(s.submitted_at)+' · แต้มรางวัล '+s.points+'</div><p style="margin-top:7px">'+esc(s.note||"ไม่มีคำอธิบายเพิ่มเติม")+'</p></div><div style="display:flex;gap:7px;align-items:center;flex-wrap:wrap"><button class="btn btn-outline btn-sm" data-evidence="'+s.id+'"><i data-lucide="image"></i> ดูหลักฐาน</button><button class="btn btn-primary btn-sm" data-review="'+s.id+'">ตรวจงาน</button></div></div>').join(""):empty("ไม่มีงานที่รอการตรวจ","clipboard-check"))+'</div>'}
async function groupsView(){state.groups=await api("/api/groups");return '<div class="hello"><div><h2>กลุ่มของฉัน</h2><p>จัดการงานร่วมกับเพื่อนและแชร์กำหนดส่ง</p></div><button class="btn btn-primary" id="newGroup"><i data-lucide="plus"></i> สร้างกลุ่ม</button></div><div class="toolbar"><button class="btn btn-outline" id="joinGroup"><i data-lucide="user-plus"></i> เข้าร่วมด้วยรหัส</button></div>'+(state.groups.length?state.groups.map(g=>'<div class="group-card"><div class="group-card-head"><div><h4>'+escapeText(g.name)+'</h4><span class="muted small">'+g.member_count+' สมาชิก · ผู้สร้าง '+escapeText(g.owner_name||"")+'</span></div><span class="pill">'+(g.role==="admin"?"ผู้ดูแล":"สมาชิก")+'</span></div><div class="code-box"><span>รหัสเชิญ: <strong>'+escapeText(g.invite_code)+'</strong></span><button class="btn btn-soft btn-sm" data-copy="'+escapeText(g.invite_code)+'"><i data-lucide="copy"></i> คัดลอก</button><button class="btn btn-outline btn-sm" data-invite-group="'+g.id+'"><i data-lucide="user-plus"></i> เชิญสมาชิก</button></div></div>').join(""): '<div class="panel">'+empty("ยังไม่มีกลุ่ม สร้างกลุ่มหรือเข้าร่วมด้วยรหัสเชิญ","users")+'</div>')}
function escapeText(v){return esc(v)}
async function pointsView(){const d=await api("/api/points");state.themes=d.themes;state.points=d.ledger;return '<div class="hello"><div><h2>แต้มและร้านค้าธีม</h2><p>แต้มจะได้รับหลังจากงานผ่านการตรวจเท่านั้น</p></div><div class="stat" style="min-height:auto;padding:12px 18px"><div class="stat-top">แต้มที่ใช้ได้</div><strong>'+d.balance+'</strong></div></div><div class="panel" style="margin-bottom:17px"><div class="panel-head"><h3>ธีมเว็บไซต์</h3><span class="muted small">ซื้อแล้วเลือกใช้ได้ทันที</span></div><div class="themes">'+d.themes.map(t=>'<div class="theme-card"><div class="theme-preview" style="background:'+t.bg_color+'"><div class="theme-sidebar" style="background:'+t.primary_color+'"></div><div class="theme-content"><div class="theme-line" style="background:'+t.primary_color+'"></div><div class="theme-surface" style="background:'+t.surface_color+'"></div></div></div><div class="theme-info"><strong>'+esc(t.name)+'</strong><p>'+esc(t.description)+'</p>'+(t.is_current?'<button class="btn btn-soft btn-sm" disabled>กำลังใช้งาน</button>':t.owned?'<button class="btn btn-primary btn-sm" data-theme-select="'+t.id+'">ใช้ธีมนี้</button>':'<button class="btn btn-outline btn-sm" data-theme-buy="'+t.id+'">แลก '+t.price+' แต้ม</button>')+'</div></div>').join("")+'</div></div><div class="panel"><div class="panel-head"><h3>ประวัติแต้ม</h3></div>'+(d.ledger.length?d.ledger.map(l=>'<div class="notification"><div class="notification-icon"><i data-lucide="'+(l.amount>0?"plus":"shopping-bag")+'"></i></div><div style="flex:1"><strong>'+esc(l.description)+'</strong><p>'+dateText(l.created_at)+'</p></div><strong style="color:'+(l.amount>0?"#159b76":"#d65365")+'">'+(l.amount>0?"+":"")+l.amount+'</strong></div>').join(""):empty("ยังไม่มีประวัติแต้ม","wallet"))+'</div>'}
async function notificationsView(){state.notifications=await api("/api/notifications");return '<div class="hello"><div><h2>การแจ้งเตือน</h2><p>ติดตามกำหนดส่งและกิจกรรมในบัญชี</p></div><button class="btn btn-outline" id="readAll">อ่านทั้งหมด</button></div><div class="panel">'+(state.notifications.length?state.notifications.map(n=>'<div class="notification"><div class="notification-icon"><i data-lucide="'+(n.type==="review"?"clipboard-check":n.type==="reminder"?"clock":"bell")+'"></i></div><div style="flex:1"><strong>'+esc(n.title)+'</strong><p>'+esc(n.message)+'</p><time>'+dateText(n.created_at)+'</time></div>'+(n.is_read?"":'<button class="btn btn-soft btn-sm" data-read="'+n.id+'">อ่านแล้ว</button>')+'</div>').join(""):empty("ยังไม่มีการแจ้งเตือน","bell"))+'</div>'}
async function settingsView(){const s=await api("/api/settings");let localPush=false;try{if("serviceWorker" in navigator){const reg=await navigator.serviceWorker.getRegistration("/");localPush=!!(reg&&await reg.pushManager.getSubscription())}}catch{}s.push_enabled=localPush;state.settings=s;return '<div class="hello"><div><h2>การตั้งค่า</h2><p>อีเมลเป็นช่องทางหลัก และเปิด Web Push เพิ่มเติมได้ตามต้องการ</p></div></div><div class="panel"><div class="panel-head"><h3>การแจ้งเตือนทางอีเมล</h3><span class="push-status on">ช่องทางหลัก</span></div><div class="setting-row"><div><strong>แจ้งเตือนทางอีเมล</strong><span>ส่งการเตือนและกิจกรรมสำคัญไปยัง '+esc(state.user.email)+'</span></div><button class="switch '+(s.email_enabled?"on":"")+'" data-toggle="email_enabled"><i></i></button></div><div class="setting-row"><div><strong>เตือนล่วงหน้า 24 ชั่วโมง</strong><span>แจ้งก่อนครบกำหนดหนึ่งวัน</span></div><button class="switch '+(s.reminder_24h?"on":"")+'" data-toggle="reminder_24h"><i></i></button></div><div class="setting-row"><div><strong>เตือนล่วงหน้า 3 ชั่วโมง</strong><span>แจ้งก่อนครบกำหนดสามชั่วโมง</span></div><button class="switch '+(s.reminder_3h?"on":"")+'" data-toggle="reminder_3h"><i></i></button></div><div class="setting-row"><div><strong>เตือนเมื่อถึงกำหนดส่ง</strong><span>แจ้งอีกครั้งเมื่อครบกำหนด</span></div><button class="switch '+(s.reminder_due?"on":"")+'" data-toggle="reminder_due"><i></i></button></div><div class="setting-row"><div><strong>เขตเวลา</strong><span>ใช้สำหรับคำนวณเวลาแจ้งเตือน</span></div><select class="input" id="timezone" style="width:190px"><option value="Asia/Bangkok" '+(s.timezone==="Asia/Bangkok"?"selected":"")+'>Asia/Bangkok</option><option value="Asia/Singapore" '+(s.timezone==="Asia/Singapore"?"selected":"")+'>Asia/Singapore</option><option value="UTC" '+(s.timezone==="UTC"?"selected":"")+'>UTC</option></select></div><div class="modal-actions"><button class="btn btn-outline" id="testEmail">ทดสอบส่งอีเมล</button><button class="btn btn-primary" id="saveSettings">บันทึกการตั้งค่า</button></div></div><div class="panel push-panel"><div class="panel-head"><div><h3>Web Push Notification</h3><span class="muted small">การแจ้งเตือนเสริมบนเบราว์เซอร์/มือถือ</span></div><span class="push-status '+(s.push_enabled?"on":"")+'">'+(s.push_enabled?"เปิดใช้งานแล้ว":"ยังไม่ได้เปิด")+'</span></div><p class="muted small" style="line-height:1.7;margin:0">Web Push เป็นตัวเลือกเพิ่มเติม คุณสามารถเปิดรับการแจ้งเตือนบนอุปกรณ์นี้ได้ โดยต้องอนุญาตการแจ้งเตือนจากเบราว์เซอร์ก่อน อีเมลยังคงเป็นช่องทางหลัก</p><div class="push-actions">'+(s.push_enabled?'<button class="btn btn-outline" id="disablePush"><i data-lucide="bell-off"></i> ปิด Push บนอุปกรณ์นี้</button>':'<button class="btn btn-primary" id="enablePush"><i data-lucide="bell-ring"></i> เปิด Web Push บนอุปกรณ์นี้</button>')+'<button class="btn btn-outline" id="testPush" '+(s.push_enabled?"":"disabled")+ '><i data-lucide="send"></i> ทดสอบส่ง Web Push</button></div><div class="small muted" style="margin-top:10px">การอนุญาตมีผลต่อเบราว์เซอร์และอุปกรณ์นี้เท่านั้น หากใช้หลายเครื่องต้องเปิดใช้งานแยกกัน</div></div><div class="panel" style="margin-top:16px"><div class="panel-head"><h3>บัญชีผู้ใช้</h3></div><div class="setting-row"><div><strong>'+esc(state.user.name)+'</strong><span>'+esc(state.user.email)+'</span></div><span class="pill approved">Google Account</span></div><div class="setting-row"><div><strong>ข้อมูลส่วนตัวและการบ้าน</strong><span>ข้อมูลจะมองเห็นได้เฉพาะคุณและผู้ที่ได้รับสิทธิ์ตรวจ/เข้ากลุ่ม</span></div></div><button class="btn btn-danger" id="logoutBottom">ออกจากระบบ</button></div>'}
function base64UrlToBytes(value){const pad="=".repeat((4-value.length%4)%4),raw=atob(value.replace(/-/g,"+").replace(/_/g,"/")+pad);return Uint8Array.from(raw,c=>c.charCodeAt(0))}
async function enablePush(){try{if(!("serviceWorker" in navigator)||!("PushManager" in window)){toast("เบราว์เซอร์นี้ยังไม่รองรับ Web Push โปรดลองใช้ Chrome");return}const permission=await Notification.requestPermission();if(permission!=="granted"){toast("คุณยังไม่ได้อนุญาตการแจ้งเตือนจากเบราว์เซอร์");return}const info=await api("/api/push/vapid");if(!info.publicKey){toast("ระบบ Push ยังไม่ได้ตั้งค่า VAPID key");return}const reg=await navigator.serviceWorker.register("/sw.js");await navigator.serviceWorker.ready;let sub=await reg.pushManager.getSubscription();if(!sub)sub=await reg.pushManager.subscribe({userVisibleOnly:true,applicationServerKey:base64UrlToBytes(info.publicKey)});await post("/api/push/subscribe",sub.toJSON());toast("เปิด Web Push บนอุปกรณ์นี้แล้ว");render()}catch(e){toast(e.message||"เปิด Web Push ไม่สำเร็จ")}}
async function disablePush(){try{const reg=await navigator.serviceWorker.getRegistration("/");const sub=reg?await reg.pushManager.getSubscription():null;if(sub){await post("/api/push/unsubscribe",{endpoint:sub.endpoint});await sub.unsubscribe()}toast("ปิด Web Push บนอุปกรณ์นี้แล้ว");render()}catch(e){toast(e.message||"ปิด Web Push ไม่สำเร็จ")}}
async function testPush(){try{const r=await post("/api/push/test",{});toast("ส่ง Web Push สำเร็จ "+r.sent+" อุปกรณ์")}catch(e){toast(e.message||"ส่ง Web Push ไม่สำเร็จ")}}
async function render(){try{let content="";if(state.view==="dashboard")content=await dashboard();if(state.view==="tasks")content=await tasksView();if(state.view==="calendar")content=await calendarView();if(state.view==="reviews")content=await reviewsView();if(state.view==="groups")content=await groupsView();if(state.view==="points")content=await pointsView();if(state.view==="notifications")content=await notificationsView();if(state.view==="settings")content=await settingsView();shell(content);bindView()}catch(e){shell('<div class="panel">'+empty(esc(e.message),"alert-circle")+'</div>')}}
function bindView(){const nt=$("#newTask"),qt=$("#quickTask");if(nt)nt.onclick=()=>taskModal();if(qt)qt.onclick=()=>taskModal();const qr=$("#quickReview");if(qr)qr.onclick=()=>{state.view="reviews";render()};const qg=$("#quickGroup");if(qg)qg.onclick=()=>{state.view="groups";render()};const qtheme=$("#quickTheme");if(qtheme)qtheme.onclick=()=>{state.view="points";render()};const sr=$("#taskSearch");if(sr)sr.oninput=e=>{state.search=e.target.value;const p=sr.selectionStart;render().then(()=>{const i=$("#taskSearch");if(i){i.focus();i.setSelectionRange(p,p)}})};document.querySelectorAll("[data-task-files]").forEach(b=>b.onclick=()=>taskFilesModal(b.dataset.taskFiles));document.querySelectorAll("[data-submit]").forEach(b=>b.onclick=()=>submitModal(b.dataset.submit));document.querySelectorAll("[data-edit]").forEach(b=>b.onclick=()=>editTask(b.dataset.edit));document.querySelectorAll("[data-evidence]").forEach(b=>b.onclick=()=>window.open("/api/evidence/"+b.dataset.evidence,"_blank","noopener"));document.querySelectorAll("[data-review]").forEach(b=>b.onclick=()=>reviewModal(b.dataset.review));const ng=$("#newGroup");if(ng)ng.onclick=()=>groupModal();const jg=$("#joinGroup");if(jg)jg.onclick=()=>joinGroupModal();document.querySelectorAll("[data-copy]").forEach(b=>b.onclick=async()=>{await navigator.clipboard.writeText(b.dataset.copy);toast("คัดลอกรหัสแล้ว")});document.querySelectorAll("[data-invite-group]").forEach(b=>b.onclick=()=>inviteGroupModal(b.dataset.inviteGroup));document.querySelectorAll("[data-theme-buy]").forEach(b=>b.onclick=()=>buyTheme(b.dataset.themeBuy));document.querySelectorAll("[data-theme-select]").forEach(b=>b.onclick=()=>selectTheme(b.dataset.themeSelect));document.querySelectorAll("[data-read]").forEach(b=>b.onclick=()=>readNotification(b.dataset.read));const ra=$("#readAll");if(ra)ra.onclick=async()=>{await post("/api/notifications/read-all");render()};document.querySelectorAll("[data-toggle]").forEach(b=>b.onclick=()=>{const k=b.dataset.toggle;state.settings[k]=state.settings[k]?0:1;b.classList.toggle("on")});const ss=$("#saveSettings");if(ss)ss.onclick=saveSettings;const te=$("#testEmail");if(te)te.onclick=async()=>{try{await post("/api/settings/test-email");toast("ส่งอีเมลทดสอบแล้ว")}catch(e){toast(e.message)}};const ep=$("#enablePush");if(ep)ep.onclick=enablePush;const dp=$("#disablePush");if(dp)dp.onclick=disablePush;const tp=$("#testPush");if(tp)tp.onclick=testPush;const lo=$("#logoutBottom");if(lo)lo.onclick=logout;const prev=$("#prevMonth"),next=$("#nextMonth");if(prev)prev.onclick=()=>{state.month=new Date(state.month.getFullYear(),state.month.getMonth()-1,1);render()};if(next)next.onclick=()=>{state.month=new Date(state.month.getFullYear(),state.month.getMonth()+1,1);render()};document.querySelectorAll("[data-calday]").forEach(b=>b.onclick=()=>{const d=Number(b.dataset.calday),m=state.month;const a=state.tasks.filter(t=>t.due_at&&new Date(t.due_at).getDate()===d&&new Date(t.due_at).getMonth()===m.getMonth()&&new Date(t.due_at).getFullYear()===m.getFullYear());$("#calTitle").textContent="งานวันที่ "+d;$("#calTitle").parentElement.nextElementSibling.innerHTML=a.length?a.map(taskCard).join(""):empty("ไม่มีงานในวันนี้","calendar");icons();bindView()});icons()}
function urgencyPoints(due){const hours=(new Date(due).getTime()-Date.now())/3600000;if(!Number.isFinite(hours)||hours<=0)return 20;if(hours<=3)return 100;if(hours<=12)return 80;if(hours<=24)return 60;if(hours<=72)return 40;if(hours<=168)return 30;return 20}
function formatLocalInput(date){const p=n=>String(n).padStart(2,"0");return date.getFullYear()+"-"+p(date.getMonth()+1)+"-"+p(date.getDate())+"T"+p(date.getHours())+":"+p(date.getMinutes())}
function applyDuePreset(value,input){if(!value||value==="custom")return;const d=new Date();d.setSeconds(0,0);if(value==="today"){d.setHours(18,0,0,0);if(d.getTime()<=Date.now())d.setDate(d.getDate()+1)}else{d.setHours(18,0,0,0);d.setDate(d.getDate()+(value==="tomorrow"?1:value==="3days"?3:7))}input.value=formatLocalInput(d);input.dispatchEvent(new Event("input",{bubbles:true}))}
function taskModal(existing){
 const t=existing||{},opts=state.groups.map(g=>'<option value="'+g.id+'" '+(t.group_id===g.id?"selected":"")+'>'+esc(g.name)+'</option>').join("");
 openModal(t.id?"แก้ไขการบ้าน":"เพิ่มการบ้าน",'<form id="taskForm"><div class="field"><label>ชื่อการบ้าน *</label><input name="title" required maxlength="180" value="'+esc(t.title||"")+'" placeholder="เช่น แบบฝึกหัดบทที่ 3"></div><div class="field"><label>วิชา</label><input name="subject" value="'+esc(t.subject||"")+'" placeholder="เช่น คณิตศาสตร์"></div><div class="field"><label>รายละเอียด</label><textarea name="details" placeholder="รายละเอียดหรือสิ่งที่ต้องทำ">'+esc(t.details||"")+'</textarea></div><div class="field"><label>เลือกกำหนดส่งแบบรวดเร็ว</label><select id="duePreset"><option value="">เลือกวันกำหนดส่ง...</option><option value="today">วันนี้ 18:00</option><option value="tomorrow">พรุ่งนี้ 18:00</option><option value="3days">อีก 3 วัน</option><option value="7days">อีก 7 วัน</option><option value="custom">กำหนดวันเอง</option></select></div><div class="field"><label>วันและเวลาที่ต้องส่ง *</label><input id="dueAt" name="due_at" type="datetime-local" required value="'+(t.due_at?formatLocalInput(new Date(t.due_at)):"")+'"><span class="small muted">ยิ่งใกล้กำหนดส่ง แต้มรางวัลจะยิ่งสูงขึ้นโดยอัตโนมัติ</span></div><div class="field"><label>ความสำคัญ</label><select name="priority"><option '+(t.priority==="ปกติ"||!t.priority?"selected":"")+' value="ปกติ">ปกติ</option><option '+(t.priority==="สูง"?"selected":"")+' value="สูง">สูง</option><option '+(t.priority==="ต่ำ"?"selected":"")+' value="ต่ำ">ต่ำ</option></select></div><div class="urgency-preview"><div><strong id="pointPreview">20</strong><div class="small">แต้มเมื่อผ่านการตรวจ</div></div><span id="pointReason">แต้มพื้นฐานสำหรับงานที่ยังไม่เร่งด่วน</span></div><div class="small muted" style="margin-bottom:12px">มากกว่า 7 วัน = 20 · ภายใน 7 วัน = 30 · 3 วัน = 40 · 24 ชั่วโมง = 60 · 12 ชั่วโมง = 80 · 3 ชั่วโมง = 100 แต้ม</div><div class="field"><label>ประเภทงาน</label><select name="type" id="taskType"><option value="private" '+(t.type!=="group"?"selected":"")+'>งานส่วนตัว</option><option value="group" '+(t.type==="group"?"selected":"")+(state.groups.length?"":" disabled")+'>งานกลุ่ม</option></select></div><div class="field" id="groupField" style="display:'+(t.type==="group"?"grid":"none")+'"><label>กลุ่ม</label><select name="group_id">'+opts+'</select></div><div class="field"><label>อีเมลเพื่อนผู้ตรวจ (เว้นว่างได้สำหรับงานกลุ่ม)</label><input name="reviewer_email" type="email" value="'+esc(t.reviewer_email||"")+'" placeholder="friend@gmail.com"></div><div class="field"><label>'+(t.id?"แนบไฟล์เพิ่มเติม":"ไฟล์แนบเพิ่มเติม")+'</label><div class="file-picker"><i data-lucide="paperclip"></i><input id="taskAttachments" name="attachments" type="file" multiple></div><span class="small muted">รองรับทุกชนิดไฟล์ สูงสุด 10 ไฟล์ ไฟล์ละไม่เกิน 8 MB รวมไม่เกิน 40 MB'+(t.id?' · ไฟล์เดิมจะยังคงอยู่':'')+'</span><div id="taskFilePreview" class="file-preview"></div></div><div class="modal-actions"><button type="button" class="btn btn-outline" data-close>ยกเลิก</button>'+(t.id?'<button type="button" class="btn btn-danger" id="deleteTask">ลบงาน</button>':'')+'<button class="btn btn-primary">'+(t.id?"บันทึก":"สร้างการบ้าน")+'</button></div></form>',m=>{
   const type=m.querySelector("#taskType"),dueInput=m.querySelector("#dueAt"),preset=m.querySelector("#duePreset"),preview=m.querySelector("#pointPreview"),reason=m.querySelector("#pointReason"),fileInput=m.querySelector("#taskAttachments"),filePreview=m.querySelector("#taskFilePreview");
   if(type)type.onchange=()=>m.querySelector("#groupField").style.display=type.value==="group"?"grid":"none";
   const updateUrgency=()=>{const pts=urgencyPoints(dueInput.value);if(preview)preview.textContent=pts;const hours=(new Date(dueInput.value).getTime()-Date.now())/3600000;if(reason)reason.textContent=hours<=0?"กรุณาเลือกเวลาส่งในอนาคต":hours<=3?"เร่งด่วนมาก · เหลือไม่เกิน 3 ชั่วโมง":hours<=12?"เร่งด่วนมาก · เหลือไม่เกิน 12 ชั่วโมง":hours<=24?"เร่งด่วน · เหลือไม่เกิน 24 ชั่วโมง":hours<=72?"ค่อนข้างเร่งด่วน · เหลือไม่เกิน 3 วัน":hours<=168?"ใกล้กำหนด · เหลือไม่เกิน 7 วัน":"งานทั่วไป · มากกว่า 7 วัน"};
   if(dueInput){dueInput.addEventListener("input",updateUrgency);updateUrgency()}
   if(preset)preset.onchange=()=>{applyDuePreset(preset.value,dueInput);updateUrgency()};
   if(fileInput)fileInput.onchange=()=>{
     const files=[...fileInput.files],total=files.reduce((sum,file)=>sum+file.size,0);
     if(files.length>MAX_TASK_ATTACHMENTS||files.some(file=>file.size>MAX_TASK_ATTACHMENT)||total>MAX_TASK_ATTACHMENT_TOTAL){toast("แนบได้สูงสุด 10 ไฟล์ ไฟล์ละ 8 MB และรวมไม่เกิน 40 MB");fileInput.value="";filePreview.innerHTML="";return}
     filePreview.innerHTML=files.map(file=>'<div class="file-preview-item"><i data-lucide="file"></i><span>'+esc(file.name)+'<div class="task-file-info">'+(file.size/1024/1024).toFixed(2)+' MB</div></span></div>').join("");
     icons();
   };
   m.querySelector("#taskForm").onsubmit=async e=>{
     e.preventDefault();
     const form=new FormData(e.target),fields=Object.fromEntries([...form.entries()].filter(([key,value])=>key!=="attachments"&&typeof value==="string"));
     fields.group_id=fields.type==="group"?fields.group_id:"";
     const selectedFiles=[...(fileInput?.files||[])];
     try{
       if(t.id){
         await api("/api/tasks/"+t.id,{method:"PATCH",headers:{"content-type":"application/json"},body:JSON.stringify(fields)});
         if(selectedFiles.length){const upload=new FormData();selectedFiles.forEach(file=>upload.append("attachments",file));await api("/api/tasks/"+t.id+"/attachments",{method:"POST",body:upload})}
       }else{
         if(fields.type!=="group")form.set("group_id","");
         await api("/api/tasks",{method:"POST",body:form});
       }
       closeModal();toast(selectedFiles.length?"บันทึกการบ้านและไฟล์แนบแล้ว":"บันทึกการบ้านแล้ว");render();
     }catch(error){toast(error.message||"บันทึกการบ้านไม่สำเร็จ")}
   };
   const del=m.querySelector("#deleteTask");if(del)del.onclick=async()=>{if(confirm("ต้องการลบการบ้านนี้หรือไม่")){try{await api("/api/tasks/"+t.id,{method:"DELETE"});closeModal();toast("ลบการบ้านแล้ว");render()}catch(x){toast(x.message)}}};
 });
}
async function taskFilesModal(taskId){
 try{
  const files=await api("/api/tasks/"+taskId+"/attachments");
  const content=files.length?files.map(file=>'<div class="task-file-row"><i data-lucide="file"></i><span>'+esc(file.file_name)+'<div class="task-file-info">'+(file.file_size/1024/1024).toFixed(2)+' MB · '+esc(file.content_type||"ไฟล์แนบ")+'</div></span><a href="/api/task-attachments/'+file.id+'" target="_blank" rel="noopener">ดาวน์โหลด</a></div>').join(""):'<div class="task-files-empty">ไม่มีไฟล์แนบในงานนี้</div>';
  openModal("ไฟล์แนบของการบ้าน",content);
 }catch(error){toast(error.message||"โหลดไฟล์แนบไม่สำเร็จ")}
}
function editTask(id){const t=state.tasks.find(x=>x.id===id);if(t)taskModal(t)}
async function submitModal(id){openModal("ส่งหลักฐานการบ้าน",'<form id="submitForm"><div class="field"><label>รูปภาพหลักฐาน *</label><input name="file" type="file" accept="image/png,image/jpeg,image/webp,image/gif" required><span class="small muted">รองรับ JPG, PNG, WEBP หรือ GIF ขนาดไม่เกิน 8 MB</span></div><div class="field"><label>คำอธิบายเพิ่มเติม</label><textarea name="note" placeholder="อธิบายว่าส่งงานส่วนไหน หรือแนบข้อมูลที่ผู้ตรวจควรรู้"></textarea></div><div class="modal-actions"><button type="button" class="btn btn-outline" data-close>ยกเลิก</button><button class="btn btn-primary">ส่งให้ตรวจสอบ</button></div></form>',m=>{m.querySelector("#submitForm").onsubmit=async e=>{e.preventDefault();const fd=new FormData(e.target);try{await api("/api/tasks/"+id+"/submit",{method:"POST",body:fd});closeModal();toast("ส่งงานเรียบร้อย รอผู้ตรวจอนุมัติ");render()}catch(x){toast(x.message)}}})}
function reviewModal(id){const s=state.reviews.find(x=>x.id===id);if(!s)return;openModal("ตรวจสอบการบ้าน",'<div class="panel" style="margin-bottom:13px"><strong>'+esc(s.title)+'</strong><p class="muted small">ผู้ส่ง '+esc(s.submitter_name)+' · รางวัล '+s.points+' แต้ม</p><p>'+esc(s.note||"ไม่มีคำอธิบายเพิ่มเติม")+'</p><button class="btn btn-outline btn-sm" id="viewEvidence">เปิดรูปหลักฐาน</button></div><form id="reviewForm"><div class="field"><label>ความคิดเห็นผู้ตรวจ</label><textarea name="comment" placeholder="เขียนคำแนะนำหรือเหตุผลเมื่อไม่ผ่าน"></textarea></div><div class="modal-actions"><button type="button" class="btn btn-outline" data-close>ยกเลิก</button><button type="button" class="btn btn-danger" id="reject">ส่งกลับแก้ไข</button><button class="btn btn-primary">อนุมัติและให้แต้ม</button></div></form>',m=>{m.querySelector("#viewEvidence").onclick=()=>window.open("/api/evidence/"+id,"_blank","noopener");const submit=async status=>{const comment=m.querySelector("[name=comment]").value;try{await post("/api/submissions/"+id+"/review",{status,comment});closeModal();toast(status==="approved"?"อนุมัติแล้ว ระบบเพิ่มแต้มให้เรียบร้อย":"ส่งกลับให้แก้ไขแล้ว");render()}catch(e){toast(e.message)}};m.querySelector("#reviewForm").onsubmit=e=>{e.preventDefault();submit("approved")};m.querySelector("#reject").onclick=()=>submit("rejected")})}
function groupModal(){openModal("สร้างกลุ่มใหม่",'<form id="groupForm"><div class="field"><label>ชื่อกลุ่ม *</label><input name="name" required maxlength="80" placeholder="เช่น กลุ่มวิทยาศาสตร์"></div><div class="modal-actions"><button type="button" class="btn btn-outline" data-close>ยกเลิก</button><button class="btn btn-primary">สร้างกลุ่ม</button></div></form>',m=>m.querySelector("#groupForm").onsubmit=async e=>{e.preventDefault();try{await post("/api/groups",{name:new FormData(e.target).get("name")});closeModal();toast("สร้างกลุ่มแล้ว");render()}catch(x){toast(x.message)}})}
function joinGroupModal(){openModal("เข้าร่วมกลุ่ม",'<form id="joinForm"><div class="field"><label>รหัสเชิญกลุ่ม *</label><input name="invite_code" required placeholder="กรอกรหัสจากเพื่อน"></div><div class="modal-actions"><button type="button" class="btn btn-outline" data-close>ยกเลิก</button><button class="btn btn-primary">เข้าร่วม</button></div></form>',m=>m.querySelector("#joinForm").onsubmit=async e=>{e.preventDefault();try{await post("/api/groups/join",{invite_code:new FormData(e.target).get("invite_code")});closeModal();toast("เข้าร่วมกลุ่มแล้ว");render()}catch(x){toast(x.message)}})}
function inviteGroupModal(groupId){openModal("เชิญเพื่อนเข้ากลุ่ม",'<form id="inviteForm"><div class="field"><label>อีเมล Google ของเพื่อน *</label><input type="email" name="email" required placeholder="friend@gmail.com"></div><div class="modal-actions"><button type="button" class="btn btn-outline" data-close>ยกเลิก</button><button class="btn btn-primary">ส่งคำเชิญ</button></div></form>',m=>m.querySelector("#inviteForm").onsubmit=async e=>{e.preventDefault();try{await post("/api/groups/invite",{group_id:groupId,email:new FormData(e.target).get("email")});closeModal();toast("ส่งคำเชิญแล้ว")}catch(x){toast(x.message)}})}

async function buyTheme(id){try{await post("/api/themes/purchase",{theme_id:id});toast("แลกธีมสำเร็จ");render()}catch(e){toast(e.message)}}
async function selectTheme(id){try{await post("/api/themes/select",{theme_id:id});toast("เปลี่ยนธีมแล้ว");location.reload()}catch(e){toast(e.message)}}
async function readNotification(id){await post("/api/notifications/"+id+"/read");render()}
async function saveSettings(){try{await api("/api/settings",{method:"PUT",headers:{"content-type":"application/json"},body:JSON.stringify({...state.settings,timezone:$("#timezone").value})});toast("บันทึกการตั้งค่าแล้ว")}catch(e){toast(e.message)}}
async function logout(){await post("/api/logout",{});location.reload()}
async function start(){try{const conf=await api("/api/config");const me=await api("/api/me");state.user=me.user;state.settings=me.settings;state.groups=await api("/api/groups");if(me.theme){document.documentElement.style.setProperty("--brand",me.theme.primary_color);document.documentElement.style.setProperty("--bg",me.theme.bg_color);document.documentElement.style.setProperty("--surface",me.theme.surface_color);document.documentElement.style.setProperty("--text",me.theme.text_color)}const invite=new URLSearchParams(location.search).get("invite");if(invite){try{await post("/api/invitations/accept",{token:invite});history.replaceState(null,"",location.pathname);toast("รับคำเชิญเรียบร้อย")}catch(e){toast(e.message)}}state.notifications=await api("/api/notifications");await render()}catch(e){const c=await api("/api/config").catch(()=>({googleEnabled:false}));loginView(c)}}
if("serviceWorker" in navigator)navigator.serviceWorker.register("/sw.js").catch(()=>{});
start();
</script></body></html>`;

const SERVICE_WORKER = "self.addEventListener(\"push\",event=>{let data={title:\"Deadline Hero\",body:\"มีการแจ้งเตือนใหม่\",url:\"/\"};try{if(event.data)data=event.data.json()}catch{}event.waitUntil(self.registration.showNotification(data.title||\"Deadline Hero\",{icon:\"/brand/deadline-hero.svg\",badge:\"/brand/deadline-hero.svg\",body:data.body||\"มีการแจ้งเตือนใหม่\",tag:data.tag||\"thp\",data:{url:data.url||\"/\"},renotify:false}))});self.addEventListener(\"notificationclick\",event=>{event.notification.close();const target=event.notification.data&&event.notification.data.url||\"/\";event.waitUntil(clients.matchAll({type:\"window\",includeUncontrolled:true}).then(list=>{for(const client of list){if(\"focus\" in client){client.navigate(target);return client.focus()}}return clients.openWindow(target)}))});";
function base64Text(value) {
  const bytes = utf8(value); let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}
async function smtpSend(env, to, subject, html) {
  if (!env.SMTP_USER || !env.SMTP_APP_PASSWORD) return false;
  const socket = connect({ hostname: "smtp.gmail.com", port: 465 }, { secureTransport: "on" });
  await socket.opened;
  const reader = socket.readable.getReader(), writer = socket.writable.getWriter();
  const state = { buffer: "" }, decode = new TextDecoder();
  const readReply = async () => {
    const lines = [];
    while (true) {
      let pos = state.buffer.indexOf("\r\n");
      while (pos < 0) {
        const part = await reader.read();
        if (part.done) throw new Error("SMTP connection closed");
        state.buffer += decode.decode(part.value, { stream: true }); pos = state.buffer.indexOf("\r\n");
      }
      const line = state.buffer.slice(0, pos); state.buffer = state.buffer.slice(pos + 2); lines.push(line);
      if (/^\d{3} /.test(line)) break;
    }
    const code = Number(lines[lines.length - 1].slice(0, 3));
    if (code >= 400) throw new Error("SMTP rejected command: " + code);
    return code;
  };
  const send = async line => writer.write(utf8(line + "\r\n"));
  try {
    await readReply();
    await send("EHLO thp.workers.dev"); await readReply();
    await send("AUTH LOGIN"); await readReply();
    await send(base64Text(env.SMTP_USER)); await readReply();
    await send(base64Text(env.SMTP_APP_PASSWORD.replace(/\s/g, ""))); await readReply();
    await send("MAIL FROM:<" + env.SMTP_USER + ">"); await readReply();
    await send("RCPT TO:<" + to + ">"); await readReply();
    await send("DATA"); await readReply();
    const body64 = base64Text(html).match(/.{1,76}/g).join("\r\n");
    const msg = "From: Deadline Hero <" + env.SMTP_USER + ">\r\nTo: " + to + "\r\nSubject: =?UTF-8?B?" + base64Text(subject) + "?=\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n" + body64 + "\r\n.";
    await writer.write(utf8(msg + "\r\n")); await readReply(); await send("QUIT");
    return true;
  } finally {
    try { await writer.close(); } catch {}
    try { await reader.cancel(); } catch {}
    try { socket.close(); } catch {}
  }
}
function mailTemplate(title, message, link) {
  return '<div style="font-family:Arial,sans-serif;max-width:560px;margin:24px auto;padding:28px;border:1px solid #e8e8f0;border-radius:16px;color:#24243a"><div style="font-size:20px;font-weight:700;color:#6d5ce8">Deadline Hero</div><h2 style="font-size:19px;margin:20px 0 8px">' + escapeHtml(title) + '</h2><p style="line-height:1.7;color:#656980">' + escapeHtml(message) + '</p><p style="margin:24px 0"><a href="' + escapeHtml(link) + '" style="background:#6d5ce8;color:white;padding:11px 17px;border-radius:9px;text-decoration:none;display:inline-block">เปิด Deadline Hero</a></p><small style="color:#9295a6">อีเมลอัตโนมัติจากระบบ Deadline Hero</small></div>';
}
function sha256(input){
 const K=new Uint32Array([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
 let h=new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);
 const len=input.length,paddedLen=Math.ceil((len+9)/64)*64,msg=new Uint8Array(paddedLen);for(let i=0;i<len;i++)msg[i]=input[i];msg[len]=0x80;
 const bitLength=len*8,bitLengthHigh=Math.floor(bitLength/0x100000000),bitLengthLow=bitLength>>>0;for(let i=0;i<4;i++){msg[paddedLen-8+i]=(bitLengthHigh>>>(24-i*8))&255;msg[paddedLen-4+i]=(bitLengthLow>>>(24-i*8))&255;}
 const w=new Uint32Array(64),rotr=(x,n)=>(x>>>n)|(x<<(32-n));
 for(let off=0;off<paddedLen;off+=64){
  for(let i=0;i<16;i++){const p=off+i*4;w[i]=((msg[p]<<24)|(msg[p+1]<<16)|(msg[p+2]<<8)|msg[p+3])>>>0}
  for(let i=16;i<64;i++){const x=w[i-15],y=w[i-2],s0=rotr(x,7)^rotr(x,18)^(x>>>3),s1=rotr(y,17)^rotr(y,19)^(y>>>10);w[i]=(w[i-16]+s0+w[i-7]+s1)>>>0}
  let [a,b,c,d,e,f,g,hh]=h;
  for(let i=0;i<64;i++){const S1=rotr(e,6)^rotr(e,11)^rotr(e,25),ch=(e&f)^(~e&g),t1=(hh+S1+ch+K[i]+w[i])>>>0,S0=rotr(a,2)^rotr(a,13)^rotr(a,22),maj=(a&b)^(a&c)^(b&c),t2=(S0+maj)>>>0;hh=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=b;b=a;a=(t1+t2)>>>0}
  h[0]=(h[0]+a)>>>0;h[1]=(h[1]+b)>>>0;h[2]=(h[2]+c)>>>0;h[3]=(h[3]+d)>>>0;h[4]=(h[4]+e)>>>0;h[5]=(h[5]+f)>>>0;h[6]=(h[6]+g)>>>0;h[7]=(h[7]+hh)>>>0;
 }
 const out=new Uint8Array(32);for(let i=0;i<8;i++){out[i*4]=h[i]>>>24;out[i*4+1]=h[i]>>>16&255;out[i*4+2]=h[i]>>>8&255;out[i*4+3]=h[i]&255}return out
}
function hmac256(keyBytes,data){
  let key=new Uint8Array(keyBytes);
  if(key.length>64)key=sha256(key);
  if(!data||!Number.isSafeInteger(data.length)||data.length<0)throw new TypeError("HMAC data must be a byte array");
  const block=new Uint8Array(64);
  if(key.length>block.length)throw new RangeError("HMAC key too large");
  for(let i=0;i<key.length;i++)block[i]=key[i];
  const innerPad=new Uint8Array(64),outerPad=new Uint8Array(64);
  for(let i=0;i<64;i++){innerPad[i]=block[i]^0x36;outerPad[i]=block[i]^0x5c}
  const innerMessage=new Uint8Array(64+data.length);
  for(let i=0;i<64;i++)innerMessage[i]=innerPad[i];
  for(let i=0;i<data.length;i++)innerMessage[64+i]=data[i];
  const innerHash=sha256(innerMessage);
  if(!innerHash||innerHash.length!==32)throw new TypeError("HMAC inner SHA-256 digest invalid");
  const outerMessage=new Uint8Array(96);
  for(let i=0;i<64;i++)outerMessage[i]=outerPad[i];
  for(let i=0;i<32;i++)outerMessage[64+i]=innerHash[i];
  const rawDigest=sha256(outerMessage);
  if(!rawDigest||rawDigest.length!==32)throw new TypeError("HMAC outer SHA-256 digest invalid");
  const digest=new Array(32);
  for(let i=0;i<32;i++){
    const value=Number(rawDigest[i]);
    if(!Number.isInteger(value)||value<0||value>255)throw new TypeError("HMAC digest byte invalid at "+i);
    digest[i]=value;
  }
  return digest;
}
async function hkdfExtract(salt,ikm){return hmac256(salt,ikm)}
async function hkdfExpand(prk,info,length){
  if(!Number.isInteger(length)||length<0||length>8160)throw new RangeError("HKDF output length is invalid");
  const result=new Uint8Array(length);
  let previous=new Uint8Array(0),offset=0,counter=1;
  while(offset<length){
    const blockInput=new Uint8Array(previous.length+info.length+1);
    for(let i=0;i<previous.length;i++)blockInput[i]=previous[i];
    for(let i=0;i<info.length;i++)blockInput[previous.length+i]=info[i];
    blockInput[blockInput.length-1]=counter;
    previous=hmac256(prk,blockInput);
    if(!previous||!Number.isInteger(previous.length)||previous.length!==32)throw new TypeError("HKDF HMAC block invalid");
    const count=Math.min(previous.length,length-offset);
    for(let i=0;i<count;i++)result[offset+i]=previous[i];
    offset+=count;
    counter++;
  }
  return result;
}
const AES_SBOX = new Uint8Array([
0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
]);
function aesXtime(x){return ((x<<1)^((x&0x80)?0x11b:0))&255}
function aesExpandKey(key){
 if(key.length!==16)throw new Error("AES-128 key must be 16 bytes");
 const expanded=new Uint8Array(176);for(let i=0;i<16;i++)expanded[i]=key[i];
 const rcon=[0,1,2,4,8,16,32,64,128,27,54];let generated=16,round=1,temp=new Uint8Array(4);
 while(generated<176){
  for(let i=0;i<4;i++)temp[i]=expanded[generated-4+i];
  if(generated%16===0){const t=temp[0];temp[0]=AES_SBOX[temp[1]]^rcon[round++];temp[1]=AES_SBOX[temp[2]];temp[2]=AES_SBOX[temp[3]];temp[3]=AES_SBOX[t]}
  for(let i=0;i<4;i++){expanded[generated]=expanded[generated-16]^temp[i];generated++}
 }
 return expanded;
}
function aesEncryptBlock(input,expanded){
 if(input.length!==16)throw new Error("AES block must be 16 bytes");
 const s=new Uint8Array(16);for(let i=0;i<16;i++)s[i]=input[i]^expanded[i];
 for(let round=1;round<=10;round++){
  for(let i=0;i<16;i++)s[i]=AES_SBOX[s[i]];
  const shifted=new Uint8Array(16);
  for(let row=0;row<4;row++)for(let col=0;col<4;col++)shifted[row+4*col]=s[row+4*((col+row)%4)];
  for(let i=0;i<16;i++)s[i]=shifted[i];
  if(round!==10){
   for(let col=0;col<4;col++){const p=col*4,a=s[p],b=s[p+1],c=s[p+2],d=s[p+3],all=a^b^c^d;s[p]=a^all^aesXtime(a^b);s[p+1]=b^all^aesXtime(b^c);s[p+2]=c^all^aesXtime(c^d);s[p+3]=d^all^aesXtime(d^a)}
  }
  const off=round*16;for(let i=0;i<16;i++)s[i]^=expanded[off+i];
 }
 return s;
}
function gcmMultiply(x,h){
 const z=new Uint8Array(16),v=new Uint8Array(16);for(let i=0;i<16;i++)v[i]=h[i];
 for(let bit=0;bit<128;bit++){
  if((x[bit>>>3]>>>(7-(bit&7)))&1)for(let i=0;i<16;i++)z[i]^=v[i];
  const lsb=v[15]&1;let carry=0;
  for(let i=0;i<16;i++){const next=v[i]&1;v[i]=(v[i]>>>1)|(carry<<7);carry=next}
  if(lsb)v[0]^=0xe1;
 }
 return z;
}
function ghashUpdate(y,block,h){const x=new Uint8Array(16);for(let i=0;i<16;i++)x[i]=y[i]^block[i];return gcmMultiply(x,h)}
function aesGcmEncrypt(keyBytes,iv,plaintext){
 if(keyBytes.length!==16||iv.length!==12)throw new Error("AES-GCM expects a 16-byte key and 12-byte nonce");
 const expanded=aesExpandKey(keyBytes),zero=new Uint8Array(16),h=aesEncryptBlock(zero,expanded);
 const j0=new Uint8Array(16);for(let i=0;i<12;i++)j0[i]=iv[i];j0[15]=1;
 const counter=new Uint8Array(j0),cipher=new Uint8Array(plaintext.length);let offset=0;
 while(offset<plaintext.length){
  for(let i=15;i>=12;i--){counter[i]=(counter[i]+1)&255;if(counter[i]!==0)break}
  const stream=aesEncryptBlock(counter,expanded),count=Math.min(16,plaintext.length-offset);
  for(let i=0;i<count;i++)cipher[offset+i]=plaintext[offset+i]^stream[i];
  offset+=count;
 }
 let y=new Uint8Array(16);
 for(let offset=0;offset<cipher.length;offset+=16){const block=new Uint8Array(16),count=Math.min(16,cipher.length-offset);for(let i=0;i<count;i++)block[i]=cipher[offset+i];y=ghashUpdate(y,block,h)}
 const lengths=new Uint8Array(16),cipherBits=cipher.length*8;
 const high=Math.floor(cipherBits/0x100000000),low=cipherBits>>>0;
 for(let i=0;i<4;i++){lengths[8+i]=(high>>>(24-i*8))&255;lengths[12+i]=(low>>>(24-i*8))&255}
 y=ghashUpdate(y,lengths,h);
 const mask=aesEncryptBlock(j0,expanded),result=new Uint8Array(cipher.length+16);
 for(let i=0;i<cipher.length;i++)result[i]=cipher[i];
 for(let i=0;i<16;i++)result[cipher.length+i]=y[i]^mask[i];
 return result;
}
async function createVapidToken(env,audience,keys){const head=b64url(utf8(JSON.stringify({typ:"JWT",alg:"ES256"}))),claims=b64url(utf8(JSON.stringify({aud:audience,exp:Math.floor(Date.now()/1000)+12*3600,sub:"mailto:"+(env.SMTP_USER||"thp@hr-phonixcenter.workers.dev")}))),unsigned=head+"."+claims;const key=await crypto.subtle.importKey("pkcs8",unb64url(keys.privateKey),{name:"ECDSA",namedCurve:"P-256"},false,["sign"]);const signature=new Uint8Array(await crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"},key,utf8(unsigned).buffer));return unsigned+"."+b64url(signature)}

async function encryptPush(subscription,payload){
  let stage="decode browser subscription keys";
  try {
    const uaPublic=unb64url(subscription.p256dh),auth=unb64url(subscription.auth);
    if(uaPublic.length!==65||auth.length!==16)throw new Error("รูปแบบ key length ไม่ถูกต้อง (p256dh="+uaPublic.length+", auth="+auth.length+")");
    if(uaPublic[0]!==4)throw new Error("browser p256dh is not an uncompressed P-256 point");
    stage="import browser P-256 public key";
    const recipient=await crypto.subtle.importKey("raw",uaPublic,{name:"ECDH",namedCurve:"P-256"},false,[]);
    stage="generate server ephemeral P-256 key";
    const ephemeral=await crypto.subtle.generateKey({name:"ECDH",namedCurve:"P-256"},true,["deriveBits"]);
    const asPublic=new Uint8Array(await crypto.subtle.exportKey("raw",ephemeral.publicKey));
    stage="derive ECDH shared secret from browser key";
    const shared=new Uint8Array(await crypto.subtle.deriveBits({name:"ECDH",public:recipient},ephemeral.privateKey,256));
    if(shared.length!==32)throw new Error("ECDH shared secret length is "+shared.length+" bytes");
    stage="HKDF extract using browser auth secret";
    const authPrk=await hkdfExtract(auth,shared);
    stage="HKDF derive input key material";
    const info=new Uint8Array([...utf8("WebPush: info"),0,...uaPublic,...asPublic]);
    const ikm=await hkdfExpand(authPrk,info,32);
    stage="generate content salt";
    const salt=new Uint8Array(16);crypto.getRandomValues(salt);
    stage="HKDF derive AES-GCM key and nonce";
    const prk=await hkdfExtract(salt,ikm);
    const cek=await hkdfExpand(prk,new Uint8Array([...utf8("Content-Encoding: aes128gcm"),0]),16);
    const nonce=await hkdfExpand(prk,new Uint8Array([...utf8("Content-Encoding: nonce"),0]),12);
    if(cek.length!==16||nonce.length!==12)throw new Error("derived AES key/nonce length invalid");
    stage="AES-128-GCM encrypt payload";
    const plain=new Uint8Array([...utf8(JSON.stringify(payload)),2]);
    const cipher=aesGcmEncrypt(cek,nonce,plain);
    stage="assemble RFC 8291 aes128gcm record";
    const rs=new Uint8Array([0,0,16,0]);
    const header=new Uint8Array([...salt,...rs,asPublic.length,...asPublic]);
    return new Uint8Array([...header,...cipher]);
  } catch(error) {
    throw new Error(stage+": "+String(error?.message||error));
  }
}
async function sendWebPush(env,subscription,payload,keys){
  let stage="validate endpoint";
  try {
    const endpoint=new URL(subscription.endpoint);
    if(endpoint.protocol!=="https:")throw new Error("Push endpoint must use HTTPS");
    stage="create VAPID token";
    const jwt=await createVapidToken(env,endpoint.origin,keys);
    stage="encrypt Push payload";
    const encrypted=await encryptPush(subscription,payload);
    stage="send to browser push service";
    const response=await fetch(subscription.endpoint,{method:"POST",headers:{"Authorization":"vapid t="+jwt+", k="+keys.publicKey,"Content-Encoding":"aes128gcm","Content-Type":"application/octet-stream","TTL":"60","Urgency":"normal"},body:encrypted});
    return {status:response.status,ok:response.ok};
  } catch(error) {
    throw new Error("ขั้นตอน "+stage+": "+String(error?.message||error));
  }
}
async function pushUser(env,userId,payload,keys){const subscriptions=await q(env,"SELECT endpoint,p256dh,auth FROM push_subscriptions WHERE user_id=?",[userId]);let sent=0,failed=0;const errors=[];for(const sub of subscriptions){try{const result=await sendWebPush(env,sub,payload,keys);if(result.ok)sent++;else{failed++;errors.push("Push service HTTP "+result.status);if(result.status===404||result.status===410)await run(env,"DELETE FROM push_subscriptions WHERE endpoint=? AND user_id=?",[sub.endpoint,userId])}}catch(e){failed++;const detail=String(e?.message||e).slice(0,240);errors.push(detail);console.error("webpush_send_failed",detail,e?.stack||"")}}return {sent,failed,errors}}
async function notify(env, ctx, userId, type, title, message, link = "/") {
  await run(env, "INSERT INTO notifications(id,user_id,type,title,message,link,is_read,created_at) VALUES(?,?,?,?,?,?,0,?)", [rid(), userId, type, title, message, link, isoNow()]);
  const rows = await q(env, "SELECT u.email,s.email_enabled FROM users u LEFT JOIN user_settings s ON s.user_id=u.id WHERE u.id=?", [userId]);
  if (rows[0] && rows[0].email_enabled !== 0 && env.SMTP_USER && env.SMTP_APP_PASSWORD) {
    ctx.waitUntil(smtpSend(env, rows[0].email, title, mailTemplate(title, message, new URL(link, APP_URL).href)).catch(e => console.error("email_delivery_failed", String(e?.message||e).slice(0,160))));
  }
  const pushTargets=await q(env,"SELECT 1 FROM push_subscriptions WHERE user_id=? LIMIT 1",[userId]);if(pushTargets.length)ctx.waitUntil(db(env).getOrCreateVapidKeys().then(keys=>pushUser(env,userId,{title,body:message,url:link,tag:"thp-"+type+"-"+rid()},keys)).catch(e=>console.error("webpush_dispatch_failed",String(e?.message||e).slice(0,160))));
}
function randomGroupCode() {
  const a = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789", bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes); return Array.from(bytes, b => a[b % a.length]).join("");
}
async function createOAuth(request, env) {
  if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET || !env.SESSION_SECRET) return Response.redirect(new URL("/?setup=google", request.url), 302);
  const url = new URL(request.url), state = randomToken(24);
  const redirect = env.GOOGLE_REDIRECT_URI || new URL("/api/auth/callback", url.origin).href;
  const google = new URL("https://accounts.google.com/o/oauth2/v2/auth");
  google.searchParams.set("client_id", env.GOOGLE_CLIENT_ID); google.searchParams.set("redirect_uri", redirect);
  google.searchParams.set("response_type", "code"); google.searchParams.set("scope", "openid email profile");
  google.searchParams.set("state", state); google.searchParams.set("prompt", "select_account");
  const invite = url.searchParams.get("invite"), headers = new Headers({ "location": google.href });
  headers.append("set-cookie", cookie("thp_oauth_state", state, 300));
  if (invite && /^[a-f0-9]{32,64}$/i.test(invite)) headers.append("set-cookie", cookie("thp_return_to", "/?invite=" + invite, 300));
  return new Response(null, { status: 302, headers });
}
async function oauthCallback(request, env) {
  const url = new URL(request.url), state = url.searchParams.get("state") || "", cookieState = readCookie(request, "thp_oauth_state");
  const clear = [cookie("thp_oauth_state", "", 0), cookie("thp_return_to", "", 0)];
  if (!state || state !== cookieState || !url.searchParams.get("code")) return new Response("Invalid OAuth state. Please try again.", { status: 400, headers: { "set-cookie": clear[0] } });
  if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET || !env.SESSION_SECRET) return Response.redirect(new URL("/?setup=google", url.origin), 302);
  const redirect = env.GOOGLE_REDIRECT_URI || new URL("/api/auth/callback", url.origin).href;
  const form = new URLSearchParams({ code: url.searchParams.get("code"), client_id: env.GOOGLE_CLIENT_ID, client_secret: env.GOOGLE_CLIENT_SECRET, redirect_uri: redirect, grant_type: "authorization_code" });
  const tokenRes = await fetch("https://oauth2.googleapis.com/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: form });
  const token = await tokenRes.json();
  if (!tokenRes.ok || !token.access_token) return new Response("Google OAuth token exchange failed.", { status: 502 });
  const profileRes = await fetch("https://www.googleapis.com/oauth2/v2/userinfo", { headers: { authorization: "Bearer " + token.access_token } });
  const profile = await profileRes.json();
  if (!profileRes.ok || !profile.id || !profile.email || !profile.verified_email) return new Response("Google account is not verified.", { status: 403 });
  const id = String(profile.id);
  await run(env, "INSERT INTO users(id,email,name,picture,points,created_at,updated_at) VALUES(?,?,?,?,0,?,?) ON CONFLICT(id) DO UPDATE SET email=excluded.email,name=excluded.name,picture=excluded.picture,updated_at=excluded.updated_at", [id, profile.email.toLowerCase(), clean(profile.name,120), clean(profile.picture,500), isoNow(), isoNow()]);
  await run(env, "INSERT OR IGNORE INTO user_settings(user_id,email_enabled,reminder_24h,reminder_3h,reminder_due,timezone) VALUES(?,1,1,1,1,'Asia/Bangkok')", [id]);
  await run(env, "INSERT OR IGNORE INTO user_themes(user_id,theme_id,created_at) VALUES(?, 'cloud', ?)", [id, isoNow()]);
  await run(env, "INSERT OR IGNORE INTO user_theme_selection(user_id,theme_id) VALUES(?, 'cloud')", [id]);
  const session = await makeSession(env, { id });
  const headers = new Headers({ "location": readCookie(request, "thp_return_to") || "/", "set-cookie": cookie("thp_session", session, 604800) });
  headers.append("set-cookie", clear[0]); headers.append("set-cookie", clear[1]);
  return new Response(null, { status: 302, headers });
}
async function reminderJob(env, ctx) {
  const now = Date.now();
  const tasks = await q(env, "SELECT * FROM tasks WHERE due_at>=? AND due_at<=? AND ((type='private' AND NOT EXISTS(SELECT 1 FROM submissions s WHERE s.task_id=tasks.id AND s.user_id=tasks.owner_id AND s.status='approved')) OR (type='group' AND NOT EXISTS(SELECT 1 FROM submissions s WHERE s.task_id=tasks.id AND s.status='approved')))", [new Date(now - 86400000).toISOString(), new Date(now + 86400000).toISOString()]);
  for (const task of tasks) {
    const delta = new Date(task.due_at).getTime() - now;
    let kind = "";
    if (delta > 23.75 * 3600000 && delta <= 24 * 3600000) kind = "24h";
    else if (delta > 2.75 * 3600000 && delta <= 3 * 3600000) kind = "3h";
    else if (delta <= 0 && delta > -15 * 60000) kind = "due";
    else if (delta <= -15 * 60000 && delta > -86400000) kind = "overdue";
    if (!kind) continue;
    const recipients = task.group_id ? await q(env, "SELECT user_id FROM group_members WHERE group_id=?", [task.group_id]) : [{ user_id: task.owner_id }];
    for (const recipient of recipients) {
      const pref = await q(env, "SELECT reminder_24h,reminder_3h,reminder_due FROM user_settings WHERE user_id=?", [recipient.user_id]);
      const p = pref[0] || { reminder_24h:1, reminder_3h:1, reminder_due:1 };
      if ((kind==="24h"&&!p.reminder_24h)||(kind==="3h"&&!p.reminder_3h)||(kind==="due"&&!p.reminder_due)||(kind==="overdue"&&!p.reminder_due)) continue;
      const inserted = await run(env, "INSERT OR IGNORE INTO reminder_log(id,user_id,task_id,reminder_type,created_at) VALUES(?,?,?,?,?)", [rid(),recipient.user_id,task.id,kind,isoNow()]);
      if (inserted.rowsWritten) {
        const label = kind==="24h"?"ครบกำหนดใน 24 ชั่วโมง":kind==="3h"?"ครบกำหนดใน 3 ชั่วโมง":kind==="due"?"ถึงกำหนดส่งแล้ว":"เลยกำหนดส่ง";
        await notify(env,ctx,recipient.user_id,"reminder",label+": "+task.title,"การบ้าน "+task.title+" วิชา "+(task.subject||"-")+" กำหนดส่ง "+new Date(task.due_at).toLocaleString("th-TH",{timeZone:"Asia/Bangkok"}),"/");
      }
    }
  }
}

export class THPDatabase extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      const sql = ctx.storage.sql;
      const statements = [
        "CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY,email TEXT NOT NULL COLLATE NOCASE UNIQUE,name TEXT NOT NULL,picture TEXT,points INTEGER NOT NULL DEFAULT 0,created_at TEXT NOT NULL,updated_at TEXT NOT NULL)",
        "CREATE TABLE IF NOT EXISTS user_settings(user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,email_enabled INTEGER NOT NULL DEFAULT 1,reminder_24h INTEGER NOT NULL DEFAULT 1,reminder_3h INTEGER NOT NULL DEFAULT 1,reminder_due INTEGER NOT NULL DEFAULT 1,timezone TEXT NOT NULL DEFAULT 'Asia/Bangkok')",
        "CREATE TABLE IF NOT EXISTS study_groups(id TEXT PRIMARY KEY,owner_id TEXT NOT NULL REFERENCES users(id),name TEXT NOT NULL,invite_code TEXT NOT NULL UNIQUE,created_at TEXT NOT NULL)",
        "CREATE TABLE IF NOT EXISTS group_members(group_id TEXT NOT NULL REFERENCES study_groups(id) ON DELETE CASCADE,user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,role TEXT NOT NULL DEFAULT 'member',joined_at TEXT NOT NULL,PRIMARY KEY(group_id,user_id))",
        "CREATE TABLE IF NOT EXISTS tasks(id TEXT PRIMARY KEY,owner_id TEXT NOT NULL REFERENCES users(id),group_id TEXT REFERENCES study_groups(id) ON DELETE CASCADE,title TEXT NOT NULL,subject TEXT,details TEXT,due_at TEXT NOT NULL,priority TEXT NOT NULL DEFAULT 'ปกติ',points INTEGER NOT NULL DEFAULT 20,type TEXT NOT NULL DEFAULT 'private',reviewer_email TEXT,reviewer_id TEXT REFERENCES users(id),created_at TEXT NOT NULL,updated_at TEXT NOT NULL)",
        "CREATE TABLE IF NOT EXISTS task_attachments(id TEXT PRIMARY KEY,task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,file_name TEXT NOT NULL,content_type TEXT NOT NULL,file_size INTEGER NOT NULL,object_key TEXT NOT NULL UNIQUE,created_at TEXT NOT NULL)",
        "CREATE INDEX IF NOT EXISTS idx_task_attachments_task ON task_attachments(task_id,created_at)",
        "CREATE TABLE IF NOT EXISTS submissions(id TEXT PRIMARY KEY,task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,user_id TEXT NOT NULL REFERENCES users(id),note TEXT,evidence_key TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'pending',reviewer_id TEXT REFERENCES users(id),reviewer_comment TEXT,submitted_at TEXT NOT NULL,reviewed_at TEXT,UNIQUE(task_id,user_id))",
        "CREATE TABLE IF NOT EXISTS invitations(id TEXT PRIMARY KEY,token TEXT NOT NULL UNIQUE,email TEXT NOT NULL COLLATE NOCASE,role TEXT NOT NULL,task_id TEXT REFERENCES tasks(id) ON DELETE CASCADE,group_id TEXT REFERENCES study_groups(id) ON DELETE CASCADE,inviter_id TEXT NOT NULL REFERENCES users(id),created_at TEXT NOT NULL,expires_at TEXT NOT NULL,accepted_at TEXT)",
        "CREATE TABLE IF NOT EXISTS notifications(id TEXT PRIMARY KEY,user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,type TEXT NOT NULL,title TEXT NOT NULL,message TEXT NOT NULL,link TEXT NOT NULL DEFAULT '/',is_read INTEGER NOT NULL DEFAULT 0,created_at TEXT NOT NULL)",
        "CREATE TABLE IF NOT EXISTS point_ledger(id TEXT PRIMARY KEY,user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,amount INTEGER NOT NULL,source_type TEXT NOT NULL,source_id TEXT NOT NULL,description TEXT NOT NULL,created_at TEXT NOT NULL,UNIQUE(user_id,source_type,source_id))",
        "CREATE TABLE IF NOT EXISTS themes(id TEXT PRIMARY KEY,name TEXT NOT NULL,description TEXT NOT NULL,price INTEGER NOT NULL,primary_color TEXT NOT NULL,bg_color TEXT NOT NULL,surface_color TEXT NOT NULL,text_color TEXT NOT NULL)",
        "CREATE TABLE IF NOT EXISTS user_themes(user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,theme_id TEXT NOT NULL REFERENCES themes(id),created_at TEXT NOT NULL,PRIMARY KEY(user_id,theme_id))",
        "CREATE TABLE IF NOT EXISTS user_theme_selection(user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,theme_id TEXT NOT NULL REFERENCES themes(id))",
        "CREATE TABLE IF NOT EXISTS push_subscriptions(endpoint TEXT PRIMARY KEY,user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,p256dh TEXT NOT NULL,auth TEXT NOT NULL,created_at TEXT NOT NULL)",
        "CREATE TABLE IF NOT EXISTS reminder_log(id TEXT PRIMARY KEY,user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,reminder_type TEXT NOT NULL,created_at TEXT NOT NULL,UNIQUE(user_id,task_id,reminder_type))",
        "CREATE INDEX IF NOT EXISTS idx_tasks_owner_due ON tasks(owner_id,due_at)",
        "CREATE INDEX IF NOT EXISTS idx_tasks_group_due ON tasks(group_id,due_at)",
        "CREATE INDEX IF NOT EXISTS idx_submissions_status ON submissions(status,submitted_at)",
        "CREATE INDEX IF NOT EXISTS idx_notifications_user ON notifications(user_id,is_read,created_at)",
        "CREATE INDEX IF NOT EXISTS idx_invitations_email ON invitations(email,accepted_at)",
        "CREATE INDEX IF NOT EXISTS idx_ledger_user ON point_ledger(user_id,created_at)"
      ];
      for (const statement of statements) sql.exec(statement);
      const seeds = [
        ["cloud","Cloud","ธีมสว่างสะอาดตา ใช้งานสบาย",0,"#6d5ce8","#f6f7fb","#ffffff","#202238"],
        ["lavender","Lavender","ม่วงลาเวนเดอร์นุ่มนวล",80,"#876be8","#f6f2ff","#ffffff","#28223d"],
        ["mint","Mint","เขียวมิ้นต์สดชื่น",80,"#219a79","#f0faf6","#ffffff","#20372f"],
        ["ocean","Ocean","น้ำเงินสงบ เรียบหรู",100,"#3479c9","#f0f6ff","#ffffff","#1f3049"],
        ["midnight","Midnight","โหมดมืดสำหรับใช้งานกลางคืน",150,"#a18cf5","#171827","#24263b","#f1f1fa"]
      ];
      for (const t of seeds) sql.exec("INSERT OR IGNORE INTO themes(id,name,description,price,primary_color,bg_color,surface_color,text_color) VALUES(?,?,?,?,?,?,?,?)", ...t);
    });
  }
  query(statement, params = []) { return this.ctx.storage.sql.exec(statement, ...(params || [])).toArray(); }
  run(statement, params = []) {
    const c = this.ctx.storage.sql.exec(statement, ...(params || []));
    return { rowsWritten:c.rowsWritten, lastRowId:c.lastRowId };
  }
  awardPoints(recipients, taskId, amount, description) {
    return this.ctx.storage.transactionSync(() => {
      const granted=[];
      for (const userId of recipients) {
        const c=this.ctx.storage.sql.exec("INSERT OR IGNORE INTO point_ledger(id,user_id,amount,source_type,source_id,description,created_at) VALUES(?,?,?,'task',?,?,?)",rid(),userId,amount,taskId,description,isoNow());
        if(c.rowsWritten){this.ctx.storage.sql.exec("UPDATE users SET points=points+?,updated_at=? WHERE id=?",amount,isoNow(),userId);granted.push(userId)}
      }
      return granted;
    });
  }
  async getOrCreateVapidKeys() {
    if (!this.vapidKeyPromise) {
      this.vapidKeyPromise = (async () => {
        let keys = await this.ctx.storage.get("vapid_keys");
        if (keys) return keys;
        const pair = await crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},true,["sign","verify"]);
        const publicBytes = new Uint8Array(await crypto.subtle.exportKey("raw",pair.publicKey));
        const privateBytes = new Uint8Array(await crypto.subtle.exportKey("pkcs8",pair.privateKey));
        const encode = bytes => b64url(bytes);
        keys = { publicKey: encode(publicBytes), privateKey: encode(privateBytes) };
        await this.ctx.storage.put("vapid_keys",keys);
        return keys;
      })();
    }
    return await this.vapidKeyPromise;
  }
  purchaseTheme(userId, themeId) {
    return this.ctx.storage.transactionSync(() => {
      const theme=this.ctx.storage.sql.exec("SELECT * FROM themes WHERE id=?",themeId).toArray()[0];
      if(!theme)throw new Error("ไม่พบธีมนี้");
      if(this.ctx.storage.sql.exec("SELECT 1 FROM user_themes WHERE user_id=? AND theme_id=?",userId,themeId).toArray().length)throw new Error("คุณมีธีมนี้แล้ว");
      const user=this.ctx.storage.sql.exec("SELECT points FROM users WHERE id=?",userId).toArray()[0];
      if(!user||user.points<theme.price)throw new Error("แต้มของคุณไม่เพียงพอ");
      this.ctx.storage.sql.exec("UPDATE users SET points=points-?,updated_at=? WHERE id=?",theme.price,isoNow(),userId);
      this.ctx.storage.sql.exec("INSERT INTO user_themes(user_id,theme_id,created_at) VALUES(?,?,?)",userId,themeId,isoNow());
      if(theme.price>0)this.ctx.storage.sql.exec("INSERT INTO point_ledger(id,user_id,amount,source_type,source_id,description,created_at) VALUES(?,?,?,'theme',?,?,?)",rid(),userId,-theme.price,themeId,"แลกธีม "+theme.name,isoNow());
      return {balance:user.points-theme.price,theme};
    });
  }
}

function urgencyPoints(dueAt){const hours=(new Date(dueAt).getTime()-Date.now())/3600000;if(!Number.isFinite(hours)||hours<=0)return 20;if(hours<=3)return 100;if(hours<=12)return 80;if(hours<=24)return 60;if(hours<=72)return 40;if(hours<=168)return 30;return 20}
async function apiRoute(request, env, ctx) {
  const url=new URL(request.url),path=url.pathname,method=request.method.toUpperCase();
  if(path==="/sw.js")return new Response(SERVICE_WORKER,{headers:{"content-type":"application/javascript; charset=utf-8","cache-control":"no-cache","service-worker-allowed":"/","x-content-type-options":"nosniff"}});
  if(path==="/api/health"){const tables=await q(env,"SELECT name FROM sqlite_master WHERE type='table' ORDER BY name");const themes=await q(env,"SELECT COUNT(*) AS total FROM themes");return json({ok:true,app:APP_NAME,storage:"Cloudflare Durable Objects SQLite + R2",databaseReady:tables.length>=12,tableCount:tables.length,themeCount:themes[0]?.total||0,r2Configured:!!env.FILES});}
  if(path==="/api/config")return json({googleEnabled:!!(env.GOOGLE_CLIENT_ID&&env.GOOGLE_CLIENT_SECRET&&env.SESSION_SECRET),emailEnabled:!!(env.SMTP_USER&&env.SMTP_APP_PASSWORD)});
  if(path==="/api/auth/google"&&method==="GET")return createOAuth(request,env);
  if(path==="/api/auth/callback"&&method==="GET")return oauthCallback(request,env);
  if(path==="/api/logout"&&method==="POST")return json({ok:true},200,{"set-cookie":cookie("thp_session","",0)});
  const user=await readSession(request,env);
  if(!user)return fail("กรุณาเข้าสู่ระบบด้วย Google ก่อนใช้งาน",401);

  if(path==="/api/me"&&method==="GET"){
    const settings=(await q(env,"SELECT * FROM user_settings WHERE user_id=?",[user.id]))[0]||{};
    const theme=(await q(env,"SELECT t.* FROM user_theme_selection s JOIN themes t ON t.id=s.theme_id WHERE s.user_id=?",[user.id]))[0]||null;
    return json({user,settings,theme});
  }
  if(path==="/api/dashboard"&&method==="GET"){
    const tasks=await q(env,"SELECT t.*,(SELECT COUNT(*) FROM task_attachments ta WHERE ta.task_id=t.id) AS attachment_count,g.name AS group_name,s.status AS submission_status,s.id AS submission_id FROM tasks t LEFT JOIN study_groups g ON g.id=t.group_id LEFT JOIN submissions s ON s.task_id=t.id AND s.user_id=? WHERE (t.owner_id=? OR EXISTS(SELECT 1 FROM group_members gm WHERE gm.group_id=t.group_id AND gm.user_id=?) OR t.reviewer_id=? OR LOWER(t.reviewer_email)=LOWER(?)) AND (s.status IS NULL OR s.status!='approved') ORDER BY t.due_at LIMIT 30",[user.id,user.id,user.id,user.id,user.email]);
    const stats=await q(env,"SELECT (SELECT COUNT(*) FROM tasks t WHERE t.owner_id=? OR EXISTS(SELECT 1 FROM group_members gm WHERE gm.group_id=t.group_id AND gm.user_id=?)) AS total,(SELECT COUNT(*) FROM tasks t WHERE (t.owner_id=? OR EXISTS(SELECT 1 FROM group_members gm WHERE gm.group_id=t.group_id AND gm.user_id=?)) AND NOT EXISTS(SELECT 1 FROM submissions s WHERE s.task_id=t.id AND s.user_id=? AND s.status='approved')) AS active,(SELECT COUNT(*) FROM submissions s JOIN tasks t ON t.id=s.task_id WHERE s.status='pending' AND (t.reviewer_id=? OR LOWER(t.reviewer_email)=LOWER(?) OR (t.group_id IS NOT NULL AND EXISTS(SELECT 1 FROM group_members gm WHERE gm.group_id=t.group_id AND gm.user_id=?)))) AS pending,(SELECT points FROM users WHERE id=?) AS points",[user.id,user.id,user.id,user.id,user.id,user.id,user.email,user.id,user.id]);
    return json({tasks,stats:stats[0]||{total:0,active:0,pending:0,points:user.points}});
  }
  if(path==="/api/tasks"&&method==="GET"){
    return json(await q(env,"SELECT t.*,(SELECT COUNT(*) FROM task_attachments ta WHERE ta.task_id=t.id) AS attachment_count,g.name AS group_name,s.status AS submission_status,s.id AS submission_id,s.submitted_at FROM tasks t LEFT JOIN study_groups g ON g.id=t.group_id LEFT JOIN submissions s ON s.task_id=t.id AND s.user_id=? WHERE t.owner_id=? OR EXISTS(SELECT 1 FROM group_members gm WHERE gm.group_id=t.group_id AND gm.user_id=?) OR t.reviewer_id=? OR LOWER(t.reviewer_email)=LOWER(?) ORDER BY t.due_at",[user.id,user.id,user.id,user.id,user.email]));
  }
  if(path==="/api/tasks"&&method==="POST"){
    const contentType=request.headers.get("content-type")||"",multipart=contentType.toLowerCase().includes("multipart/form-data");
    let form=null,b,files=[];
    if(multipart){
      form=await request.formData();
      b=Object.fromEntries([...form.entries()].filter(([key,value])=>key!=="attachments"&&typeof value==="string"));
      files=form.getAll("attachments").filter(file=>file&&typeof file.arrayBuffer==="function"&&file.size>0);
    }else b=await body(request);
    if(files.length>MAX_TASK_ATTACHMENTS)return fail("แนบไฟล์ได้ไม่เกิน "+MAX_TASK_ATTACHMENTS+" ไฟล์");
    const totalFileSize=files.reduce((sum,file)=>sum+file.size,0);
    if(files.some(file=>file.size>MAX_TASK_ATTACHMENT))return fail("ไฟล์แนบแต่ละไฟล์ต้องมีขนาดไม่เกิน 8 MB");
    if(totalFileSize>MAX_TASK_ATTACHMENT_TOTAL)return fail("ไฟล์แนบทั้งหมดรวมกันต้องไม่เกิน 40 MB");
    const title=clean(b.title,180),due=new Date(b.due_at),points=Number.isNaN(due.getTime())?20:urgencyPoints(due.toISOString()),type=b.type==="group"?"group":"private",groupId=type==="group"?clean(b.group_id,80):null,reviewerEmail=clean(b.reviewer_email,254).toLowerCase()||null;
    if(!title||!b.due_at||Number.isNaN(due.getTime())||due.getTime()<=Date.now())return fail("กรุณากรอกชื่อการบ้านและกำหนดวันส่งในอนาคต");
    if(reviewerEmail&&reviewerEmail===user.email.toLowerCase())return fail("ไม่สามารถกำหนดตัวเองเป็นผู้ตรวจได้");
    if(type==="group"&&!(await q(env,"SELECT 1 FROM group_members WHERE group_id=? AND user_id=?",[groupId,user.id])).length)return fail("คุณไม่ได้เป็นสมาชิกของกลุ่มนี้",403);
    const reviewer=reviewerEmail?(await q(env,"SELECT id FROM users WHERE email=?",[reviewerEmail]))[0]:null,id=rid();
    await run(env,"INSERT INTO tasks(id,owner_id,group_id,title,subject,details,due_at,priority,points,type,reviewer_email,reviewer_id,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",[id,user.id,groupId,title,clean(b.subject,100),clean(b.details,3000),due.toISOString(),["ต่ำ","ปกติ","สูง"].includes(b.priority)?b.priority:"ปกติ",points,type,reviewerEmail,reviewer?.id||null,isoNow(),isoNow()]);
    const storedKeys=[];
    try{
      for(const file of files){
        const fileName=String(file.name||"ไฟล์แนบ").replaceAll("/", "_").replaceAll(String.fromCharCode(92), "_").replaceAll(String.fromCharCode(10), "_").replaceAll(String.fromCharCode(13), "_").slice(0,180)||"ไฟล์แนบ";
        const content=file.type&&file.type.length<=120?file.type:"application/octet-stream";
        const key="task-files/"+user.id+"/"+id+"/"+rid(),bytes=new Uint8Array(await file.arrayBuffer());
        if(bytes.length!==file.size)throw new Error("อ่านไฟล์ "+fileName+" ไม่ครบ");
        await env.FILES.put(key,bytes,{httpMetadata:{contentType:"application/octet-stream"},customMetadata:{owner:user.id,task:id,fileName}});
        storedKeys.push(key);
        await run(env,"INSERT INTO task_attachments(id,task_id,owner_id,file_name,content_type,file_size,object_key,created_at) VALUES(?,?,?,?,?,?,?,?)",[rid(),id,user.id,fileName,content,file.size,key,isoNow()]);
      }
    }catch(error){
      for(const key of storedKeys){try{await env.FILES.delete(key)}catch{}}
      await run(env,"DELETE FROM task_attachments WHERE task_id=?",[id]);
      await run(env,"DELETE FROM tasks WHERE id=?",[id]);
      console.error("task_attachment_upload_failed",error?.stack||error);
      return fail("บันทึกไฟล์แนบไม่สำเร็จ การบ้านยังไม่ถูกสร้าง กรุณาลองใหม่");
    }
    if(reviewerEmail){
      const token=randomToken(24);
      await run(env,"INSERT INTO invitations(id,token,email,role,task_id,inviter_id,created_at,expires_at) VALUES(?,?,?,'reviewer',?,?,?,?)",[rid(),token,reviewerEmail,id,user.id,isoNow(),new Date(Date.now()+7*86400000).toISOString()]);
      ctx.waitUntil(smtpSend(env,reviewerEmail,"คำเชิญให้ตรวจการบ้านใน Deadline Hero",mailTemplate("มีคำเชิญให้ตรวจการบ้าน",user.name+" เชิญคุณตรวจงาน "+title,new URL("/?invite="+token,url.origin).href)).catch(e=>console.error("email_delivery_failed",e.message)));
      if(reviewer?.id)await notify(env,ctx,reviewer.id,"review","มีคำเชิญให้ตรวจการบ้าน",user.name+" เชิญคุณตรวจงาน "+title,"/");
    }
    return json({id,ok:true,attachments:files.length},201);
  }
  if(path==="/api/groups"&&method==="GET")return json(await q(env,"SELECT g.*,gm.role,(SELECT COUNT(*) FROM group_members m WHERE m.group_id=g.id) AS member_count,u.name AS owner_name FROM study_groups g JOIN group_members gm ON gm.group_id=g.id AND gm.user_id=? JOIN users u ON u.id=g.owner_id ORDER BY g.created_at DESC",[user.id]));
  if(path==="/api/groups"&&method==="POST"){
    const b=await body(request),name=clean(b.name,80);if(!name)return fail("กรุณาระบุชื่อกลุ่ม");
    let code=randomGroupCode();for(let i=0;i<3;i++){if(!(await q(env,"SELECT id FROM study_groups WHERE invite_code=?",[code])).length)break;code=randomGroupCode()}
    const id=rid();await run(env,"INSERT INTO study_groups(id,owner_id,name,invite_code,created_at) VALUES(?,?,?,?,?)",[id,user.id,name,code,isoNow()]);
    await run(env,"INSERT INTO group_members(group_id,user_id,role,joined_at) VALUES(?,?,'admin',?)",[id,user.id,isoNow()]);
    return json({id,invite_code:code},201);
  }
  if(path==="/api/groups/join"&&method==="POST"){
    const b=await body(request),code=clean(b.invite_code,20).toUpperCase(),g=(await q(env,"SELECT id,owner_id FROM study_groups WHERE invite_code=?",[code]))[0];
    if(!g)return fail("ไม่พบรหัสเชิญกลุ่มนี้");
    await run(env,"INSERT OR IGNORE INTO group_members(group_id,user_id,role,joined_at) VALUES(?,?,'member',?)",[g.id,user.id,isoNow()]);
    await notify(env,ctx,g.owner_id,"group","มีสมาชิกเข้าร่วมกลุ่ม",user.name+" เข้าร่วมกลุ่มของคุณ","/");
    return json({ok:true});
  }
  if(path==="/api/groups/invite"&&method==="POST"){
    const b=await body(request),groupId=clean(b.group_id,80),email=clean(b.email,254).toLowerCase(),admin=await q(env,"SELECT role FROM group_members WHERE group_id=? AND user_id=?",[groupId,user.id]);
    if(!admin.length||!email.includes("@"))return fail("ไม่มีสิทธิ์เชิญสมาชิก หรืออีเมลไม่ถูกต้อง",403);
    const token=randomToken(24);await run(env,"INSERT INTO invitations(id,token,email,role,group_id,inviter_id,created_at,expires_at) VALUES(?,?,?,'group',?,?,?,?)",[rid(),token,email,groupId,user.id,isoNow(),new Date(Date.now()+7*86400000).toISOString()]);
    ctx.waitUntil(smtpSend(env,email,"คำเชิญเข้าร่วมกลุ่ม Deadline Hero",mailTemplate("คำเชิญเข้าร่วมกลุ่ม",user.name+" เชิญคุณเข้าร่วมกลุ่มใน Deadline Hero",new URL("/?invite="+token,url.origin).href)).catch(e=>console.error("email_delivery_failed",e.message)));
    return json({ok:true});
  }
  if(path==="/api/invitations/accept"&&method==="POST"){
    const b=await body(request),token=clean(b.token,80),inv=(await q(env,"SELECT * FROM invitations WHERE token=? AND accepted_at IS NULL AND expires_at>?",[token,isoNow()]))[0];
    if(!inv)return fail("คำเชิญหมดอายุหรือถูกใช้งานแล้ว",404);
    if(inv.email.toLowerCase()!==user.email.toLowerCase())return fail("กรุณาเข้าสู่ระบบด้วยอีเมลที่ได้รับคำเชิญ",403);
    if(inv.role==="group"&&inv.group_id)await run(env,"INSERT OR IGNORE INTO group_members(group_id,user_id,role,joined_at) VALUES(?,?,'member',?)",[inv.group_id,user.id,isoNow()]);
    if(inv.role==="reviewer"&&inv.task_id)await run(env,"UPDATE tasks SET reviewer_id=?,reviewer_email=?,updated_at=? WHERE id=?",[user.id,user.email,isoNow(),inv.task_id]);
    await run(env,"UPDATE invitations SET accepted_at=? WHERE id=?",[isoNow(),inv.id]);
    await notify(env,ctx,inv.inviter_id,"invite","คำเชิญได้รับการตอบรับ",user.name+" ตอบรับคำเชิญแล้ว","/");
    return json({ok:true});
  }
  if(path==="/api/reviews"&&method==="GET"){
    return json(await q(env,"SELECT s.*,t.title,t.subject,t.points,t.group_id,u.name AS submitter_name,u.email AS submitter_email FROM submissions s JOIN tasks t ON t.id=s.task_id JOIN users u ON u.id=s.user_id WHERE s.status='pending' AND s.user_id!=? AND (t.reviewer_id=? OR LOWER(t.reviewer_email)=LOWER(?) OR (t.group_id IS NOT NULL AND EXISTS(SELECT 1 FROM group_members gm WHERE gm.group_id=t.group_id AND gm.user_id=?))) ORDER BY s.submitted_at",[user.id,user.id,user.email,user.id]));
  }
  const taskAttachmentsMatch=path.match(new RegExp("^/api/tasks/([a-f0-9-]+)/attachments$","i"));
  if(taskAttachmentsMatch&&method==="GET"){
    const taskId=taskAttachmentsMatch[1],task=(await q(env,"SELECT * FROM tasks WHERE id=?",[taskId]))[0];
    if(!task)return fail("ไม่พบการบ้าน",404);
    const groupAllowed=task.group_id&&(await q(env,"SELECT 1 FROM group_members WHERE group_id=? AND user_id=?",[task.group_id,user.id])).length;
    const allowed=task.owner_id===user.id||task.reviewer_id===user.id||task.reviewer_email?.toLowerCase()===user.email.toLowerCase()||groupAllowed;
    if(!allowed)return fail("ไม่มีสิทธิ์ดูไฟล์แนบนี้",403);
    return json(await q(env,"SELECT id,file_name,content_type,file_size,created_at FROM task_attachments WHERE task_id=? ORDER BY created_at",[taskId]));
  }
  if(taskAttachmentsMatch&&method==="POST"){
    const taskId=taskAttachmentsMatch[1],task=(await q(env,"SELECT * FROM tasks WHERE id=? AND owner_id=?",[taskId,user.id]))[0];
    if(!task)return fail("ไม่พบการบ้านหรือไม่มีสิทธิ์แก้ไข",404);
    const form=await request.formData(),files=form.getAll("attachments").filter(file=>file&&typeof file.arrayBuffer==="function"&&file.size>0);
    if(!files.length)return fail("กรุณาเลือกไฟล์ที่ต้องการแนบ");
    const existing=(await q(env,"SELECT COUNT(*) AS total FROM task_attachments WHERE task_id=?",[taskId]))[0]?.total||0;
    if(existing+files.length>MAX_TASK_ATTACHMENTS)return fail("การบ้านหนึ่งรายการแนบได้ไม่เกิน "+MAX_TASK_ATTACHMENTS+" ไฟล์");
    if(files.some(file=>file.size>MAX_TASK_ATTACHMENT))return fail("ไฟล์แนบแต่ละไฟล์ต้องมีขนาดไม่เกิน 8 MB");
    if(files.reduce((sum,file)=>sum+file.size,0)>MAX_TASK_ATTACHMENT_TOTAL)return fail("ไฟล์แนบทั้งหมดในครั้งนี้ต้องไม่เกิน 40 MB");
    const storedKeys=[];
    try{
      for(const file of files){
        const fileName=String(file.name||"ไฟล์แนบ").replaceAll("/", "_").replaceAll(String.fromCharCode(92), "_").replaceAll(String.fromCharCode(10), "_").replaceAll(String.fromCharCode(13), "_").slice(0,180)||"ไฟล์แนบ";
        const content=file.type&&file.type.length<=120?file.type:"application/octet-stream";
        const key="task-files/"+user.id+"/"+taskId+"/"+rid(),bytes=new Uint8Array(await file.arrayBuffer());
        if(bytes.length!==file.size)throw new Error("อ่านไฟล์ "+fileName+" ไม่ครบ");
        await env.FILES.put(key,bytes,{httpMetadata:{contentType:"application/octet-stream"},customMetadata:{owner:user.id,task:taskId,fileName}});
        storedKeys.push(key);
        await run(env,"INSERT INTO task_attachments(id,task_id,owner_id,file_name,content_type,file_size,object_key,created_at) VALUES(?,?,?,?,?,?,?,?)",[rid(),taskId,user.id,fileName,content,file.size,key,isoNow()]);
      }
      return json({ok:true,uploaded:files.length},201);
    }catch(error){
      for(const key of storedKeys){try{await env.FILES.delete(key)}catch{}}
      for(const key of storedKeys)await run(env,"DELETE FROM task_attachments WHERE object_key=?",[key]);
      console.error("task_attachment_add_failed",error?.stack||error);
      return fail("เพิ่มไฟล์แนบไม่สำเร็จ กรุณาลองใหม่",500);
    }
  }
  const taskAttachmentDownload=path.match(new RegExp("^/api/task-attachments/([a-f0-9-]+)$","i"));
  if(taskAttachmentDownload&&method==="GET"){
    const file=(await q(env,"SELECT a.*,t.owner_id,t.group_id,t.reviewer_id,t.reviewer_email FROM task_attachments a JOIN tasks t ON t.id=a.task_id WHERE a.id=?",[taskAttachmentDownload[1]]))[0];
    if(!file)return fail("ไม่พบไฟล์แนบ",404);
    const groupAllowed=file.group_id&&(await q(env,"SELECT 1 FROM group_members WHERE group_id=? AND user_id=?",[file.group_id,user.id])).length;
    const allowed=file.owner_id===user.id||file.reviewer_id===user.id||file.reviewer_email?.toLowerCase()===user.email.toLowerCase()||groupAllowed;
    if(!allowed)return fail("ไม่มีสิทธิ์ดาวน์โหลดไฟล์นี้",403);
    const object=await env.FILES.get(file.object_key);if(!object)return fail("ไม่พบไฟล์ในพื้นที่จัดเก็บ",404);
    const safeName=file.file_name.replaceAll('"',"_").replaceAll(String.fromCharCode(10),"_").replaceAll(String.fromCharCode(13),"_");
    return new Response(object.body,{headers:{"content-type":"application/octet-stream","content-disposition":"attachment; filename*=UTF-8''"+encodeURIComponent(safeName),"content-length":String(file.file_size),"cache-control":"private, no-store","x-content-type-options":"nosniff"}});
  }
  const taskMatch=path.match(/^\/api\/tasks\/([a-f0-9-]+)$/i);
  if(taskMatch&&method==="PATCH"){
    const id=taskMatch[1],b=await body(request),t=(await q(env,"SELECT * FROM tasks WHERE id=? AND owner_id=?",[id,user.id]))[0];
    if(!t)return fail("ไม่พบการบ้านหรือไม่มีสิทธิ์แก้ไข",404);
    if((await q(env,"SELECT 1 FROM point_ledger WHERE source_type='task' AND source_id=? LIMIT 1",[id])).length)return fail("งานนี้ได้รับแต้มแล้ว จึงแก้ไขหรือลบไม่ได้",409);
    const due=new Date(b.due_at||t.due_at),points=Number.isNaN(due.getTime())?20:urgencyPoints(due.toISOString());
    if(!clean(b.title||t.title,180)||Number.isNaN(due.getTime())||due.getTime()<=Date.now())return fail("ข้อมูลไม่ถูกต้อง กรุณากำหนดวันส่งในอนาคต");
    await run(env,"UPDATE tasks SET title=?,subject=?,details=?,due_at=?,priority=?,points=?,reviewer_email=?,updated_at=? WHERE id=?",[clean(b.title||t.title,180),clean(b.subject??t.subject,100),clean(b.details??t.details,3000),due.toISOString(),["ต่ำ","ปกติ","สูง"].includes(b.priority)?b.priority:t.priority,points,clean(b.reviewer_email??t.reviewer_email,254).toLowerCase()||null,isoNow(),id]);
    return json({ok:true});
  }
  if(taskMatch&&method==="DELETE"){
    const id=taskMatch[1],t=(await q(env,"SELECT * FROM tasks WHERE id=? AND owner_id=?",[id,user.id]))[0];if(!t)return fail("ไม่พบการบ้านหรือไม่มีสิทธิ์ลบ",404);
    if((await q(env,"SELECT 1 FROM point_ledger WHERE source_type='task' AND source_id=? LIMIT 1",[id])).length)return fail("งานที่แจกแต้มแล้วไม่สามารถลบได้",409);
    const subs=await q(env,"SELECT evidence_key FROM submissions WHERE task_id=?",[id]);for(const s of subs)if(s.evidence_key)await env.FILES.delete(s.evidence_key);
    const attachments=await q(env,"SELECT object_key FROM task_attachments WHERE task_id=?",[id]);for(const a of attachments)await env.FILES.delete(a.object_key);
    await run(env,"DELETE FROM tasks WHERE id=?",[id]);return json({ok:true});
  }
  const submitMatch=path.match(/^\/api\/tasks\/([a-f0-9-]+)\/submit$/i);
  if(submitMatch&&method==="POST"){
    const taskId=submitMatch[1],task=(await q(env,"SELECT * FROM tasks WHERE id=?",[taskId]))[0];if(!task)return fail("ไม่พบการบ้าน",404);
    if(task.type==="group"&&!(await q(env,"SELECT 1 FROM group_members WHERE group_id=? AND user_id=?",[task.group_id,user.id])).length)return fail("คุณไม่ได้เป็นสมาชิกกลุ่มนี้",403);
    if(task.type==="private"&&task.owner_id!==user.id)return fail("ไม่มีสิทธิ์ส่งงานนี้",403);
    if(task.type==="private"&&!task.reviewer_email&&!task.reviewer_id)return fail("โปรดกำหนดอีเมลเพื่อนผู้ตรวจก่อนส่งงาน");
    const form=await request.formData(),file=form.get("file"),note=clean(form.get("note"),2000);
    if(!file||typeof file.arrayBuffer!=="function"||!file.size)return fail("กรุณาเลือกรูปหลักฐาน");
    if(file.size>MAX_UPLOAD)return fail("รูปภาพต้องมีขนาดไม่เกิน 8 MB");
    const buffer=new Uint8Array(await file.arrayBuffer()),isPng=buffer[0]===137&&buffer[1]===80&&buffer[2]===78&&buffer[3]===71,isJpg=buffer[0]===255&&buffer[1]===216&&buffer[2]===255,isGif=buffer[0]===71&&buffer[1]===73&&buffer[2]===70,isWebp=buffer[0]===82&&buffer[1]===73&&buffer[2]===70&&buffer[8]===87&&buffer[9]===69&&buffer[10]===66&&buffer[11]===80;
    if(!(isPng||isJpg||isGif||isWebp))return fail("ไฟล์ที่ส่งต้องเป็นรูปภาพ JPG, PNG, GIF หรือ WEBP");
    const mime=isPng?"image/png":isJpg?"image/jpeg":isGif?"image/gif":"image/webp",key=user.id+"/"+taskId+"/"+rid();
    const previous=(await q(env,"SELECT * FROM submissions WHERE task_id=? AND user_id=?",[taskId,user.id]))[0];
    if(previous?.status==="approved")return fail("งานนี้ผ่านการตรวจแล้ว ไม่สามารถส่งซ้ำเพื่อรับแต้มได้",409);
    await env.FILES.put(key,buffer,{httpMetadata:{contentType:mime},customMetadata:{owner:user.id,task:taskId}});
    await run(env,"INSERT INTO submissions(id,task_id,user_id,note,evidence_key,status,submitted_at) VALUES(?,?,?,?,?,'pending',?) ON CONFLICT(task_id,user_id) DO UPDATE SET id=excluded.id,note=excluded.note,evidence_key=excluded.evidence_key,status='pending',reviewer_id=NULL,reviewer_comment=NULL,submitted_at=excluded.submitted_at,reviewed_at=NULL",[previous?.id||rid(),taskId,user.id,note,key,isoNow()]);
    if(previous?.evidence_key)await env.FILES.delete(previous.evidence_key);
    if(task.reviewer_id)await notify(env,ctx,task.reviewer_id,"review","มีการบ้านรอตรวจ",user.name+" ส่งงาน "+task.title+" ให้คุณตรวจ","/");
    if(task.type==="group"){const members=await q(env,"SELECT user_id FROM group_members WHERE group_id=? AND user_id!=?",[task.group_id,user.id]);for(const m of members)await notify(env,ctx,m.user_id,"group","มีการส่งงานกลุ่ม",user.name+" ส่งหลักฐานงาน "+task.title,"/")}
    return json({ok:true,status:"pending"},201);
  }
  const evidenceMatch=path.match(/^\/api\/evidence\/([a-f0-9-]+)$/i);
  if(evidenceMatch&&method==="GET"){
    const s=(await q(env,"SELECT s.*,t.owner_id,t.group_id,t.reviewer_id,t.reviewer_email FROM submissions s JOIN tasks t ON t.id=s.task_id WHERE s.id=?",[evidenceMatch[1]]))[0];if(!s)return fail("ไม่พบหลักฐาน",404);
    const can=s.user_id===user.id||s.owner_id===user.id||s.reviewer_id===user.id||s.reviewer_email?.toLowerCase()===user.email.toLowerCase()||(s.group_id&&(await q(env,"SELECT 1 FROM group_members WHERE group_id=? AND user_id=?",[s.group_id,user.id])).length);
    if(!can)return fail("ไม่มีสิทธิ์ดูหลักฐานนี้",403);
    const obj=await env.FILES.get(s.evidence_key);if(!obj)return fail("ไม่พบไฟล์หลักฐาน",404);
    return new Response(obj.body,{headers:{"content-type":obj.httpMetadata?.contentType||"application/octet-stream","cache-control":"private, no-store","content-disposition":"inline"}});
  }
  const reviewMatch=path.match(/^\/api\/submissions\/([a-f0-9-]+)\/review$/i);
  if(reviewMatch&&method==="POST"){
    const b=await body(request),status=b.status==="approved"?"approved":b.status==="rejected"?"rejected":"";
    if(!status)return fail("สถานะตรวจงานไม่ถูกต้อง");
    const s=(await q(env,"SELECT s.*,t.title,t.owner_id,t.group_id,t.points,t.reviewer_id,t.reviewer_email FROM submissions s JOIN tasks t ON t.id=s.task_id WHERE s.id=?",[reviewMatch[1]]))[0];if(!s)return fail("ไม่พบรายการส่งงาน",404);
    if(s.user_id===user.id)return fail("ไม่สามารถตรวจอนุมัติงานของตัวเองได้",403);
    const groupAllowed=s.group_id&&(await q(env,"SELECT 1 FROM group_members WHERE group_id=? AND user_id=?",[s.group_id,user.id])).length,allowed=s.reviewer_id===user.id||s.reviewer_email?.toLowerCase()===user.email.toLowerCase()||groupAllowed;
    if(!allowed)return fail("คุณไม่ได้รับสิทธิ์ตรวจงานนี้",403);if(s.status!=="pending")return fail("รายการนี้ได้รับการตรวจไปแล้ว",409);
    await run(env,"UPDATE submissions SET status=?,reviewer_id=?,reviewer_comment=?,reviewed_at=? WHERE id=? AND status='pending'",[status,user.id,clean(b.comment,1500),isoNow(),s.id]);
    if(status==="approved"){
      const recipients=s.group_id?(await q(env,"SELECT user_id FROM group_members WHERE group_id=?",[s.group_id])).map(x=>x.user_id):[s.user_id];
      const awarded=await db(env).awardPoints(recipients,s.task_id,s.points,"ผ่านการตรวจการบ้าน: "+s.title);
      for(const uid of awarded)await notify(env,ctx,uid,"points","ได้รับ "+s.points+" แต้ม","งาน "+s.title+" ผ่านการตรวจแล้ว","/");
      await notify(env,ctx,s.user_id,"review","การบ้านผ่านการตรวจ",user.name+" อนุมัติการบ้าน "+s.title,"/");
    }else await notify(env,ctx,s.user_id,"review","การบ้านต้องแก้ไข",user.name+" ส่งงานกลับมาให้แก้ไข: "+clean(b.comment,500),"/");
    return json({ok:true,status});
  }
  if(path==="/api/points"&&method==="GET"){
    const themes=await q(env,"SELECT t.*,CASE WHEN ut.theme_id IS NULL THEN 0 ELSE 1 END AS owned,CASE WHEN t.id=(SELECT theme_id FROM user_theme_selection WHERE user_id=?) THEN 1 ELSE 0 END AS is_current FROM themes t LEFT JOIN user_themes ut ON ut.theme_id=t.id AND ut.user_id=? ORDER BY t.price,t.name",[user.id,user.id]);
    const ledger=await q(env,"SELECT * FROM point_ledger WHERE user_id=? ORDER BY created_at DESC LIMIT 30",[user.id]),balance=(await q(env,"SELECT points FROM users WHERE id=?",[user.id]))[0]?.points||0;
    return json({balance,themes,ledger});
  }
  if(path==="/api/themes/purchase"&&method==="POST"){const b=await body(request);try{return json({ok:true,...await db(env).purchaseTheme(user.id,clean(b.theme_id,30))})}catch(e){return fail(e.message)}}
  if(path==="/api/themes/select"&&method==="POST"){
    const b=await body(request),id=clean(b.theme_id,30),owned=await q(env,"SELECT 1 FROM user_themes WHERE user_id=? AND theme_id=?",[user.id,id]);if(!owned.length)return fail("คุณยังไม่ได้เป็นเจ้าของธีมนี้",403);
    await run(env,"INSERT INTO user_theme_selection(user_id,theme_id) VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET theme_id=excluded.theme_id",[user.id,id]);return json({ok:true});
  }
  if(path==="/api/notifications"&&method==="GET")return json(await q(env,"SELECT * FROM notifications WHERE user_id=? ORDER BY created_at DESC LIMIT 100",[user.id]));
  if(path==="/api/notifications/read-all"&&method==="POST"){await run(env,"UPDATE notifications SET is_read=1 WHERE user_id=?",[user.id]);return json({ok:true})}
  const readMatch=path.match(/^\/api\/notifications\/([a-f0-9-]+)\/read$/i);
  if(readMatch&&method==="POST"){await run(env,"UPDATE notifications SET is_read=1 WHERE id=? AND user_id=?",[readMatch[1],user.id]);return json({ok:true})}
  if(path==="/api/push/vapid"&&method==="GET"){const keys=await db(env).getOrCreateVapidKeys();return json({publicKey:keys.publicKey})}
  if(path==="/api/push/subscribe"&&method==="POST"){
    const b=await body(request),endpoint=clean(b.endpoint,2000),p256dh=clean(b.keys?.p256dh,200),auth=clean(b.keys?.auth,100);
    try{if(new URL(endpoint).protocol!=="https:")return fail("Push endpoint ต้องเป็น HTTPS")}catch{return fail("Push endpoint ไม่ถูกต้อง")}
    if(!endpoint||!p256dh||!auth)return fail("ข้อมูล Push subscription ไม่ครบ");
    await db(env).getOrCreateVapidKeys();
    await run(env,"INSERT INTO push_subscriptions(endpoint,user_id,p256dh,auth,created_at) VALUES(?,?,?,?,?) ON CONFLICT(endpoint) DO UPDATE SET user_id=excluded.user_id,p256dh=excluded.p256dh,auth=excluded.auth,created_at=excluded.created_at",[endpoint,user.id,p256dh,auth,isoNow()]);
    return json({ok:true});
  }
  if(path==="/api/push/unsubscribe"&&method==="POST"){
    const b=await body(request),endpoint=clean(b.endpoint,2000);if(!endpoint)return fail("ไม่พบ Push endpoint");
    await run(env,"DELETE FROM push_subscriptions WHERE endpoint=? AND user_id=?",[endpoint,user.id]);return json({ok:true});
  }
  if(path==="/api/push/test"&&method==="POST"){
    const keys=await db(env).getOrCreateVapidKeys();
    const subs=await q(env,"SELECT endpoint,p256dh,auth FROM push_subscriptions WHERE user_id=?",[user.id]);if(!subs.length)return fail("ยังไม่ได้เปิด Web Push บนอุปกรณ์นี้",400);
    const result=await pushUser(env,user.id,{title:"ทดสอบ Web Push จาก Deadline Hero",body:"ระบบแจ้งเตือนบนอุปกรณ์นี้พร้อมใช้งานแล้ว",url:"/",tag:"thp-test-"+Date.now()},keys);
    if(!result.sent)return fail("ส่ง Web Push ไม่สำเร็จ: "+(result.errors?.[0]||"บริการ Push ไม่ตอบรับคำขอ")+" กรุณาลองเปิดรับการแจ้งเตือนอีกครั้ง",502);
    return json({ok:true,sent:result.sent,failed:result.failed});
  }
  if(path==="/api/settings"&&method==="GET"){const settings=(await q(env,"SELECT * FROM user_settings WHERE user_id=?",[user.id]))[0]||{};settings.push_enabled=(await q(env,"SELECT COUNT(*) AS total FROM push_subscriptions WHERE user_id=?",[user.id]))[0]?.total>0;return json(settings)}
  if(path==="/api/settings"&&method==="PUT"){
    const b=await body(request);
    await run(env,"UPDATE user_settings SET email_enabled=?,reminder_24h=?,reminder_3h=?,reminder_due=?,timezone=? WHERE user_id=?",[b.email_enabled?1:0,b.reminder_24h?1:0,b.reminder_3h?1:0,b.reminder_due?1:0,["Asia/Bangkok","Asia/Singapore","UTC"].includes(b.timezone)?b.timezone:"Asia/Bangkok",user.id]);
    return json({ok:true});
  }
  if(path==="/api/settings/test-email"&&method==="POST"){
    if(!env.SMTP_USER||!env.SMTP_APP_PASSWORD)return fail("ยังไม่ได้ตั้งค่า SMTP_USER และ SMTP_APP_PASSWORD",400);
    try{await smtpSend(env,user.email,"ทดสอบอีเมลจาก Deadline Hero",mailTemplate("ทดสอบการส่งอีเมลสำเร็จ","ระบบ Deadline Hero สามารถส่งอีเมลมายังบัญชีของคุณได้แล้ว","/"));return json({ok:true})}catch(e){const reason=String(e?.message||"").slice(0,160);console.error("email_test_failed",reason);return fail("ส่งอีเมลไม่สำเร็จ: "+(reason.includes("SMTP rejected command:")?reason:"เชื่อมต่อ Gmail SMTP ไม่สำเร็จ โปรดตรวจค่าบัญชีผู้ส่งและ App Password"),502)}
  }
  return fail("ไม่พบ API endpoint นี้",404);
}

export default {
  async fetch(request,env,ctx){
    try{const url=new URL(request.url);
    if(url.pathname==="/brand/deadline-hero.svg")return new Response(DEADLINE_HERO_ICON,{headers:{"content-type":"image/svg+xml; charset=utf-8","cache-control":"public, max-age=86400","x-content-type-options":"nosniff"}});
    if(url.pathname==="/manifest.webmanifest"){
      const manifest={
        id:"https://deadlinehero.mywebapp.website/",
        name:"Deadline Hero — Homework Planner",
        short_name:"Deadline Hero",
        description:"ระบบจัดการการบ้านและแจ้งเตือนกำหนดส่ง",
        start_url:"https://deadlinehero.mywebapp.website/",
        scope:"https://deadlinehero.mywebapp.website/",
        display:"standalone",
        background_color:"#f6f7fb",
        theme_color:"#6d5ce8",
        orientation:"portrait",
        icons:[{src:"/brand/deadline-hero.svg",sizes:"any",type:"image/svg+xml",purpose:"any maskable"}]
      };
      return new Response(JSON.stringify(manifest),{headers:{"content-type":"application/manifest+json; charset=utf-8","cache-control":"no-cache","x-content-type-options":"nosniff"}});
    }
    if(url.pathname==="/assets/icons/thp-icon-192x192.png"||url.pathname==="/assets/icons/thp-icon-512x512.png"){
      const upstream=await fetch("https://raw.githubusercontent.com/shph-watko/THP/main"+url.pathname,{headers:{"accept":"image/png"}});
      if(!upstream.ok)return new Response("THP icon could not be loaded",{status:502,headers:{"cache-control":"no-store","x-content-type-options":"nosniff"}});
      return new Response(upstream.body,{headers:{"content-type":"image/png","cache-control":"public, max-age=86400, stale-while-revalidate=604800","x-content-type-options":"nosniff"}});
    }
    if(url.pathname==="/sw.js")return new Response(SERVICE_WORKER,{headers:{"content-type":"application/javascript; charset=utf-8","cache-control":"no-cache","service-worker-allowed":"/","x-content-type-options":"nosniff"}});if(url.pathname.startsWith("/api/"))return await apiRoute(request,env,ctx);return new Response(PAGE,{headers:pageHeaders()})}
    catch(e){console.error("thp_request_error",e?.stack||e?.message||String(e));return json({error:"ระบบขัดข้องชั่วคราว กรุณาลองใหม่อีกครั้ง"},500)}
  },
  async scheduled(controller,env,ctx){try{await reminderJob(env,ctx)}catch(e){console.error("thp_scheduled_error",e?.stack||e?.message||String(e))}}
};