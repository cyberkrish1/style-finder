// Shared auth helpers. Files starting with "_" inside /api are NOT deployed as
// serverless functions by Vercel, so this is just a library.
//
// All auth data lives under NEW keys in your existing Vercel KV store
// (auth:*). Your existing keys (sheet:*, sheets:index) are never touched.
import { kv } from '@vercel/kv';
import crypto from 'crypto';

export const EMP_COOKIE = 'sf_session';
export const ADMIN_COOKIE = 'sf_admin';
const EMP_SESSION_SECONDS = 60 * 60 * 12;   // employee stays signed in 12h
const ADMIN_SESSION_SECONDS = 60 * 60 * 4;  // admin stays signed in 4h
export const ONLINE_WINDOW_MS = 2 * 60 * 1000;
export const DEVICE_COOKIE = 'sf_device';
const DEVICE_COOKIE_SECONDS = 60 * 60 * 24 * 365;

const EMP_HASH = 'auth:emp';     // hash: username -> employee record
const LOG_LIST = 'auth:logs';    // list: newest first, capped
const LOG_CAP = 5000;

/* ---------- small utils ---------- */
const sha256 = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');

export function safeEqual(a, b) {
  const x = crypto.createHash('sha256').update(String(a)).digest();
  const y = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(x, y);
}

export function hashPassword(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(String(pw), salt, 64).toString('hex');
  return `scrypt$${salt}$${hash}`;
}

export function verifyPassword(pw, stored) {
  try {
    const [, salt, hash] = String(stored).split('$');
    const test = crypto.scryptSync(String(pw), salt, 64);
    return crypto.timingSafeEqual(test, Buffer.from(hash, 'hex'));
  } catch {
    return false;
  }
}

export function clientIp(req) {
  const xf = req.headers['x-forwarded-for'];
  return (xf ? String(xf).split(',')[0] : req.socket?.remoteAddress || '').trim() || 'unknown';
}

function parseCookies(req) {
  const out = {};
  (req.headers.cookie || '').split(';').forEach((p) => {
    const i = p.indexOf('=');
    if (i > 0) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim());
  });
  return out;
}

/* ---------- where / what device a request came from ---------- */
// Vercel adds these headers to every request (approximate, IP-based location).
export function geoFromReq(req) {
  const h = req.headers || {};
  const dec = (v) => { try { return decodeURIComponent(v || ''); } catch { return v || ''; } };
  return {
    city: dec(h['x-vercel-ip-city']),
    region: h['x-vercel-ip-country-region'] || '',
    country: h['x-vercel-ip-country'] || '',
  };
}
export const locLabel = (g) => [g.city, g.region, g.country].filter(Boolean).join(', ');

export function describeUA(ua) {
  const s = String(ua || '');
  const os = /Windows/i.test(s) ? 'Windows' : /Android/i.test(s) ? 'Android' : /iPhone|iPad|iPod/i.test(s) ? 'iOS'
    : /Mac OS X|Macintosh/i.test(s) ? 'macOS' : /Linux|CrOS/i.test(s) ? 'Linux' : 'Unknown OS';
  const browser = /Edg\//.test(s) ? 'Edge' : /OPR\/|Opera/.test(s) ? 'Opera' : /SamsungBrowser/.test(s) ? 'Samsung Browser'
    : /Firefox|FxiOS/.test(s) ? 'Firefox' : /Chrome|CriOS/.test(s) ? 'Chrome' : /Safari/.test(s) ? 'Safari' : 'Browser';
  const type = /iPad|Tablet/i.test(s) || (/Android/i.test(s) && !/Mobile/i.test(s)) ? 'Tablet'
    : /Mobi|iPhone|Android/i.test(s) ? 'Mobile' : 'Desktop';
  return `${browser} · ${os} · ${type}`;
}

function appendCookie(res, value) {
  const prev = res.getHeader('Set-Cookie');
  const list = prev ? (Array.isArray(prev) ? prev : [prev]) : [];
  res.setHeader('Set-Cookie', [...list, value]);
}

function setCookie(res, name, value, maxAge) {
  appendCookie(res, `${name}=${value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`);
}
function clearCookie(res, name) {
  appendCookie(res, `${name}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`);
}

// A random ID stored in a long-lived cookie, so each browser/phone is recognisable.
export function getDeviceId(req, res) {
  let id = parseCookies(req)[DEVICE_COOKIE];
  if (!/^[a-f0-9]{24}$/.test(id || '')) id = crypto.randomBytes(12).toString('hex');
  if (res) setCookie(res, DEVICE_COOKIE, id, DEVICE_COOKIE_SECONDS);
  return id;
}

/* ---------- rate limiting (brute-force protection) ---------- */
export async function tooManyAttempts(key, max, windowSec) {
  const k = `auth:rl:${key}`;
  const n = await kv.incr(k);
  if (n === 1) await kv.expire(k, windowSec);
  return n > max;
}

/* ---------- activity log ---------- */
export async function logActivity(req, { user, name, action, detail, device }) {
  try {
    const entry = {
      t: new Date().toISOString(),
      user: user || '',
      name: name || '',
      action,
      detail: detail ? String(detail).slice(0, 200) : '',
      ip: clientIp(req),
      loc: locLabel(geoFromReq(req)),
      dev: (device || parseCookies(req)[DEVICE_COOKIE] || '').slice(0, 6),
      ua: describeUA(req.headers && req.headers['user-agent']),
    };
    await kv.lpush(LOG_LIST, entry);
    await kv.ltrim(LOG_LIST, 0, LOG_CAP - 1);
  } catch (e) {
    // logging must never break the app
    console.error('logActivity failed', e);
  }
}

export async function readLogs(limit = 300) {
  const rows = await kv.lrange(LOG_LIST, 0, Math.min(limit, LOG_CAP) - 1);
  return rows || [];
}

/* ---------- employees ---------- */
export const normalizeUsername = (u) =>
  String(u || '').trim().toLowerCase().replace(/[^a-z0-9._-]/g, '').slice(0, 32);

export const getEmployee = (username) => kv.hget(EMP_HASH, username);
export const saveEmployee = (emp) => kv.hset(EMP_HASH, { [emp.username]: emp });
export const deleteEmployee = (username) => kv.hdel(EMP_HASH, username);
export async function listEmployees() {
  const all = (await kv.hgetall(EMP_HASH)) || {};
  return Object.values(all);
}
/* ---------- devices (one record per browser/phone per employee) ---------- */
const DEV_HASH = (u) => `auth:dev:${u}`;
const SEEN_HASH = 'auth:seen'; // username -> last active (kept apart so it can't overwrite admin edits)

export async function touchDevice(username, deviceId, req, { login = false } = {}) {
  if (!deviceId) return;
  const now = new Date().toISOString();
  const g = geoFromReq(req);
  const prev = (await kv.hget(DEV_HASH(username), deviceId)) || {};
  const rec = {
    id: deviceId,
    label: describeUA(req.headers && req.headers['user-agent']),
    firstSeen: prev.firstSeen || now,
    lastSeen: now,
    ip: clientIp(req),
    city: g.city, region: g.region, country: g.country,
    loginCount: (prev.loginCount || 0) + (login ? 1 : 0),
    lastLoginAt: login ? now : prev.lastLoginAt || null,
  };
  await kv.hset(DEV_HASH(username), { [deviceId]: rec });
  await kv.hset(SEEN_HASH, { [username]: now });
}

export async function listDevices(username) {
  const all = (await kv.hgetall(DEV_HASH(username))) || {};
  return Object.values(all).sort((a, b) => Date.parse(b.lastSeen) - Date.parse(a.lastSeen));
}
export async function lastSeenMap() {
  return (await kv.hgetall(SEEN_HASH)) || {};
}

// Signals that an account may be shared. These are hints for the admin, not proof.
export function analyzeDevices(devs) {
  const now = Date.now();
  const t = (d) => Date.parse(d.lastSeen) || 0;
  const flags = [];
  const live = devs.filter((d) => now - t(d) < 3 * 60 * 1000);
  const week = devs.filter((d) => now - t(d) < 7 * 24 * 3600 * 1000);
  const day = devs.filter((d) => now - t(d) < 24 * 3600 * 1000);
  if (live.length >= 2) flags.push({ level: 'high', text: `Active on ${live.length} devices at the same time` });
  if (week.length >= 3) flags.push({ level: 'medium', text: `${week.length} different devices in the last 7 days` });
  const places = new Set(day.map((d) => [d.city, d.country].filter(Boolean).join(', ')).filter(Boolean));
  if (places.size >= 2) flags.push({ level: 'medium', text: `${places.size} different locations in 24h: ${[...places].join(' / ')}` });
  return flags;
}

export const publicEmployee = (e) => ({
  username: e.username,
  name: e.name,
  active: !!e.active,
  createdAt: e.createdAt,
  lastLoginAt: e.lastLoginAt || null,
  lastSeenAt: e.lastSeenAt || null,
  loginCount: e.loginCount || 0,
});

/* ---------- sessions ---------- */
export async function createEmployeeSession(res, emp, deviceId) {
  const token = crypto.randomBytes(32).toString('hex');
  // "sv" lets the admin sign an employee out of every device at once (see admin "signout")
  await kv.set(`auth:sess:${sha256(token)}`, { username: emp.username, device: deviceId, sv: emp.sv || 0 }, { ex: EMP_SESSION_SECONDS });
  setCookie(res, EMP_COOKIE, token, EMP_SESSION_SECONDS);
}
export async function destroyEmployeeSession(req, res) {
  const token = parseCookies(req)[EMP_COOKIE];
  if (token) await kv.del(`auth:sess:${sha256(token)}`);
  clearCookie(res, EMP_COOKIE);
}
export async function createAdminSession(res) {
  const token = crypto.randomBytes(32).toString('hex');
  await kv.set(`auth:adm:${sha256(token)}`, { ok: true }, { ex: ADMIN_SESSION_SECONDS });
  setCookie(res, ADMIN_COOKIE, token, ADMIN_SESSION_SECONDS);
}
export async function destroyAdminSession(req, res) {
  const token = parseCookies(req)[ADMIN_COOKIE];
  if (token) await kv.del(`auth:adm:${sha256(token)}`);
  clearCookie(res, ADMIN_COOKIE);
}

/* ---------- guards ---------- */
// Returns the employee record if signed in and still enabled, otherwise sends 401 and returns null.
export async function requireEmployee(req, res) {
  try {
    const token = parseCookies(req)[EMP_COOKIE];
    if (token) {
      const sess = await kv.get(`auth:sess:${sha256(token)}`);
      if (sess && sess.username) {
        const emp = await getEmployee(sess.username);
        if (emp && emp.active && (sess.sv || 0) === (emp.sv || 0)) {
          // record "last active" + device/location at most once a minute per session
          const first = await kv.set(`auth:touch:${sha256(token)}`, 1, { nx: true, ex: 60 });
          if (first) await touchDevice(emp.username, sess.device, req);
          return emp;
        }
      }
    }
  } catch (e) {
    console.error('requireEmployee error', e);
  }
  res.status(401).json({ error: 'Not signed in' });
  return null;
}

export async function isAdmin(req) {
  try {
    const token = parseCookies(req)[ADMIN_COOKIE];
    if (!token) return false;
    return !!(await kv.get(`auth:adm:${sha256(token)}`));
  } catch {
    return false;
  }
}
export async function requireAdmin(req, res) {
  if (await isAdmin(req)) return true;
  res.status(401).json({ error: 'Admin sign-in required' });
  return false;
}
