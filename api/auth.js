// Employee sign-in:  POST /api/auth?action=login   { username, password }
//                    POST /api/auth?action=logout
//                    GET  /api/auth?action=me      (also acts as a heartbeat)
import {
  getEmployee, saveEmployee, verifyPassword, hashPassword, normalizeUsername,
  createEmployeeSession, destroyEmployeeSession, requireEmployee,
  tooManyAttempts, logActivity, clientIp, getDeviceId, touchDevice,
} from './_lib/auth.js';

const DUMMY_HASH = hashPassword('not-a-real-password'); // equalises timing for unknown usernames

export default async function handler(req, res) {
  const action = req.query.action;

  try {
    if (req.method === 'GET' && action === 'me') {
      const emp = await requireEmployee(req, res);
      if (!emp) return;
      return res.status(200).json({ username: emp.username, name: emp.name });
    }

    if (req.method === 'POST' && action === 'login') {
      const { username, password } = req.body || {};
      const u = normalizeUsername(username);
      if (!u || !password) return res.status(400).json({ error: 'Enter your username and password.' });

      const ip = clientIp(req);
      if ((await tooManyAttempts(`ip:${ip}`, 15, 900)) || (await tooManyAttempts(`user:${u}`, 10, 900))) {
        return res.status(429).json({ error: 'Too many attempts. Please wait 15 minutes and try again.' });
      }

      const emp = await getEmployee(u);
      const ok = verifyPassword(password, emp ? emp.passwordHash : DUMMY_HASH) && !!emp;

      if (!ok) {
        await logActivity(req, { user: u, action: 'login_failed', detail: 'Wrong username or password' });
        return res.status(401).json({ error: 'Wrong username or password.' });
      }
      if (!emp.active) {
        await logActivity(req, { user: u, name: emp.name, action: 'login_blocked', detail: 'Account disabled' });
        return res.status(403).json({ error: 'Your access has been disabled. Please contact the admin.' });
      }

      const now = new Date().toISOString();
      emp.lastLoginAt = now;
      emp.lastSeenAt = now;
      emp.loginCount = (emp.loginCount || 0) + 1;
      await saveEmployee(emp);
      const deviceId = getDeviceId(req, res);
      await createEmployeeSession(res, emp, deviceId);
      await touchDevice(emp.username, deviceId, req, { login: true });
      await logActivity(req, { user: emp.username, name: emp.name, action: 'login', device: deviceId });
      return res.status(200).json({ username: emp.username, name: emp.name });
    }

    if (req.method === 'POST' && action === 'logout') {
      const emp = await requireEmployee(req, { status: () => ({ json: () => {} }) });
      await destroyEmployeeSession(req, res);
      if (emp) await logActivity(req, { user: emp.username, name: emp.name, action: 'logout' });
      return res.status(200).json({ ok: true });
    }

    return res.status(405).json({ error: 'Method not allowed' });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
}
