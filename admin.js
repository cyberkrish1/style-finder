// Admin-only endpoint. Protected by the ADMIN_PASSWORD environment variable
// (set in Vercel) — separate from every employee password.
//
//  POST /api/admin?action=login            { password }
//  POST /api/admin?action=logout
//  GET  /api/admin?action=me
//  GET  /api/admin?action=employees
//  POST /api/admin?action=create           { name, username, password }
//  POST /api/admin?action=update           { username, active?, name?, password? }
//  POST /api/admin?action=delete           { username }
//  GET  /api/admin?action=logs&limit=300
import {
  safeEqual, hashPassword, normalizeUsername, getEmployee, saveEmployee, deleteEmployee,
  listEmployees, publicEmployee, readLogs, logActivity, tooManyAttempts, clientIp,
  createAdminSession, destroyAdminSession, isAdmin, requireAdmin, ONLINE_WINDOW_MS,
} from './_lib/auth.js';

export default async function handler(req, res) {
  const action = req.query.action;

  try {
    if (req.method === 'GET' && action === 'me') {
      return (await isAdmin(req))
        ? res.status(200).json({ admin: true })
        : res.status(401).json({ error: 'Admin sign-in required' });
    }

    if (req.method === 'POST' && action === 'login') {
      const expected = process.env.ADMIN_PASSWORD;
      if (!expected) return res.status(500).json({ error: 'ADMIN_PASSWORD is not set in Vercel environment variables.' });

      if (await tooManyAttempts(`admin:${clientIp(req)}`, 8, 900)) {
        return res.status(429).json({ error: 'Too many attempts. Please wait 15 minutes.' });
      }
      const { password } = req.body || {};
      if (!password || !safeEqual(password, expected)) {
        await logActivity(req, { user: 'admin', action: 'admin_login_failed' });
        return res.status(401).json({ error: 'Wrong admin password.' });
      }
      await createAdminSession(res);
      await logActivity(req, { user: 'admin', action: 'admin_login' });
      return res.status(200).json({ admin: true });
    }

    if (req.method === 'POST' && action === 'logout') {
      await destroyAdminSession(req, res);
      return res.status(200).json({ ok: true });
    }

    // everything below needs an admin session
    if (!(await requireAdmin(req, res))) return;

    if (req.method === 'GET' && action === 'employees') {
      const list = (await listEmployees()).map(publicEmployee);
      const now = Date.now();
      list.forEach((e) => {
        e.online = e.active && e.lastSeenAt && now - Date.parse(e.lastSeenAt) < ONLINE_WINDOW_MS;
      });
      list.sort((a, b) => a.name.localeCompare(b.name));
      return res.status(200).json({ employees: list });
    }

    if (req.method === 'GET' && action === 'logs') {
      const limit = Math.min(parseInt(req.query.limit, 10) || 300, 2000);
      return res.status(200).json({ logs: await readLogs(limit) });
    }

    if (req.method === 'POST' && action === 'create') {
      const { name, username, password } = req.body || {};
      const u = normalizeUsername(username);
      if (!name || !String(name).trim()) return res.status(400).json({ error: 'Name is required.' });
      if (!u) return res.status(400).json({ error: 'Username is required (letters, numbers, . _ -).' });
      if (!password || String(password).length < 6) return res.status(400).json({ error: 'Password must be at least 6 characters.' });
      if (await getEmployee(u)) return res.status(409).json({ error: 'That username already exists.' });

      const emp = {
        username: u,
        name: String(name).trim().slice(0, 60),
        passwordHash: hashPassword(password),
        active: true,
        createdAt: new Date().toISOString(),
        lastLoginAt: null,
        lastSeenAt: null,
        loginCount: 0,
      };
      await saveEmployee(emp);
      await logActivity(req, { user: 'admin', action: 'employee_created', detail: u });
      return res.status(200).json({ employee: publicEmployee(emp) });
    }

    if (req.method === 'POST' && action === 'update') {
      const { username, active, name, password } = req.body || {};
      const emp = await getEmployee(normalizeUsername(username));
      if (!emp) return res.status(404).json({ error: 'Employee not found.' });

      if (typeof active === 'boolean' && active !== emp.active) {
        emp.active = active;
        await logActivity(req, { user: 'admin', action: active ? 'employee_enabled' : 'employee_disabled', detail: emp.username });
      }
      if (name && String(name).trim()) emp.name = String(name).trim().slice(0, 60);
      if (password) {
        if (String(password).length < 6) return res.status(400).json({ error: 'Password must be at least 6 characters.' });
        emp.passwordHash = hashPassword(password);
        await logActivity(req, { user: 'admin', action: 'password_reset', detail: emp.username });
      }
      await saveEmployee(emp);
      return res.status(200).json({ employee: publicEmployee(emp) });
    }

    if (req.method === 'POST' && action === 'delete') {
      const u = normalizeUsername((req.body || {}).username);
      if (!(await getEmployee(u))) return res.status(404).json({ error: 'Employee not found.' });
      await deleteEmployee(u); // their old sessions stop working immediately (no employee record)
      await logActivity(req, { user: 'admin', action: 'employee_deleted', detail: u });
      return res.status(200).json({ ok: true });
    }

    return res.status(405).json({ error: 'Method not allowed' });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
}
