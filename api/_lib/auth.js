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

/* ---------- rate limiting (brute-force protection) ---------- */
export async function tooManyAttempts(key, max, windowSec) {
  const k = `auth:rl:${key}`;
  const n = await kv.incr(k);
  if (n === 1) await kv.expire(k, windowSec);
  return n > max;
}

/* ---------- activity log ---------- */
export async function logActivity(req, { user, name, action, detail }) {
  try {
    const entry = {
      t: new Date().toISOString(),
      user: user || '',
      name: name || '',
      action,
      detail: detail ? String(detail).slice(0, 200) : '',
      ip: clientIp(req),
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
export async function createEmployeeSession(res, username) {
  const token = crypto.randomBytes(32).toString('hex');
  await kv.set(`auth:sess:${sha256(token)}`, { username }, { ex: EMP_SESSION_SECONDS });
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
        if (emp && emp.active) {
          // refresh "last seen" at most once a minute
          const last = emp.lastSeenAt ? Date.parse(emp.lastSeenAt) : 0;
          if (Date.now() - last > 60 * 1000) {
            emp.lastSeenAt = new Date().toISOString();
            await saveEmployee(emp);
          }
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
