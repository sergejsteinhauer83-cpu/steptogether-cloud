import http from 'node:http';
import {DatabaseSync} from 'node:sqlite';
import {createHash,createHmac,randomBytes,randomUUID,scrypt as derive,timingSafeEqual} from 'node:crypto';
import {promisify} from 'node:util';
import {createReadStream,existsSync,mkdirSync,readFileSync,statSync} from 'node:fs';
import path from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {getWorkspaceState,initWorkspace,saveWorkspaceState} from './workspace-state.mjs';
import {loadIdentity} from './identity.mjs';
import {ensureAssetsUnpacked} from './unpack-assets.mjs';
import {
  createInitialCoachSubscription,
  createSupabaseSync,
  evaluateCoachSubscription,
  getOwnerDashboardData,
  initCloudSchema,
  recordDownload
} from './supabase-sync.mjs';

const base = path.dirname(fileURLToPath(import.meta.url));
const scrypt = promisify(derive);
const digest = v => createHash('sha256').update(v).digest('hex');
const id = () => randomUUID();
const token = () => randomBytes(32).toString('base64url');
const rights = ['createEvents', 'editOwn', 'editAll', 'inviteParents', 'inviteStudents', 'managePayments'];
const themes = new Set(['neo-studio', 'stage-glow', 'warm-family', 'original', 'blue', 'peach', 'mint', 'rose', 'sand', 'lemon', 'sky', 'lilac', 'coral', 'snow']);

const assets = {
  '/': 'auth.html', '/client.js': 'client.js', '/style.css': 'style.css', '/auth.css': 'auth.css',
  '/auth.js': 'auth.js', '/auth-locales.js': 'auth-locales.js',
  '/owner': 'owner.html', '/owner/': 'owner.html', '/owner.js': 'owner.js',
  '/manifest.webmanifest': 'manifest.webmanifest', '/favicon.ico': 'app/steptogether-favicon.png',
  '/app/': 'app/index.html', '/app/i18n.js': 'app/i18n.js', '/app/style.css': 'app/style.css',
  '/app/app.js': 'app/app.js', '/app/bridge.js': 'app/bridge.js', '/app/boot.js': 'app/boot.js',
  '/app/server.css': 'app/server.css', '/app/themes.css': 'app/themes.css', '/app/brand.css': 'app/brand.css',
  '/app/theme-locales.js': 'app/theme-locales.js', '/app/themes.js': 'app/themes.js',
  '/app/steptogether-favicon.png': 'app/steptogether-favicon.png',
  '/app/steptogether-icon-192.png': 'app/steptogether-icon-192.png',
  '/app/steptogether-icon.png': 'app/steptogether-icon.png'
};

const contentTypes = {
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.html': 'text/html; charset=utf-8',
  '.png': 'image/png',
  '.webmanifest': 'application/manifest+json; charset=utf-8'
};

class Failure extends Error {
  constructor(status, code, extra = null) {
    super(code);
    this.status = status;
    this.extra = extra;
  }
}
const fail = (status, code, extra = null) => { throw new Failure(status, code, extra); };
const str = (v, max = 200) => typeof v === 'string' ? v.trim().slice(0, max) : '';
const own = (a, b) => a === b;

async function hashPassword(password, salt) {
  return (await scrypt(password, salt, 64, { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 })).toString('hex');
}

export function createHomeServer({
  directory = path.join(base, 'data'),
  port = 8790,
  host = '127.0.0.1',
  downloadAPK,
  ownerSecret = process.env.OWNER_SECRET || '',
  supabaseUrl = process.env.SUPABASE_URL || '',
  supabaseKey = process.env.SUPABASE_SERVICE_KEY || ''
} = {}) {
  let publicOrigin = '';
  ensureAssetsUnpacked();
  mkdirSync(directory, { recursive: true });
  const homeIdentity = loadIdentity(directory);
  const db = new DatabaseSync(path.join(directory, 'our-stage.sqlite'));
  db.exec(`PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;
    CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY,email TEXT UNIQUE NOT NULL,name TEXT NOT NULL,salt TEXT NOT NULL,password_hash TEXT NOT NULL,base_role TEXT NOT NULL DEFAULT 'coach');
    CREATE TABLE IF NOT EXISTS sessions(hash TEXT PRIMARY KEY,user_id TEXT REFERENCES users(id),expires INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS groups(id TEXT PRIMARY KEY,owner_id TEXT REFERENCES users(id),name TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS memberships(id TEXT PRIMARY KEY,user_id TEXT REFERENCES users(id),group_id TEXT REFERENCES groups(id),role TEXT NOT NULL,child TEXT NOT NULL DEFAULT '',permissions TEXT NOT NULL DEFAULT '{}',UNIQUE(user_id,group_id,role,child));
    CREATE TABLE IF NOT EXISTS invites(hash TEXT PRIMARY KEY,group_id TEXT REFERENCES groups(id),role TEXT NOT NULL,revoked INTEGER NOT NULL DEFAULT 0,token TEXT NOT NULL UNIQUE);
    CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY,group_id TEXT REFERENCES groups(id),author_id TEXT REFERENCES users(id),title TEXT NOT NULL,type TEXT NOT NULL,date TEXT NOT NULL,start TEXT NOT NULL,end TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS user_appearance(user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,theme TEXT NOT NULL);
  `);
  initWorkspace(db);
  initCloudSchema(db);

  const cloudSync = createSupabaseSync(db, { supabaseUrl, supabaseKey });
  const syncTimer = setInterval(() => void cloudSync.flush(), 5000);
  syncTimer.unref();

  const get = (sql, ...p) => db.prepare(sql).get(...p);
  const all = (sql, ...p) => db.prepare(sql).all(...p);
  const run = (sql, ...p) => db.prepare(sql).run(...p);

  const limits = new Map();
  function limited(req, key, max) {
    const now = Date.now();
    const ip = (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.socket.remoteAddress || '';
    const k = ip + ':' + key;
    let b = limits.get(k);
    if (!b || b.until < now) b = { until: now + 600000, count: 0 };
    b.count++;
    limits.set(k, b);
    if (limits.size > 10000) for (const [lk, v] of limits) if (v.until < now) limits.delete(lk);
    if (b.count > max) fail(429, 'rate_limit');
  }

  function identity(req) {
    const raw = (req.headers.cookie || '').split(';').map(x => x.trim()).find(x => x.startsWith('ourstage='))?.slice(9);
    if (!raw) return null;
    const row = get('SELECT u.id,u.name,u.email,u.base_role FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.hash=? AND s.expires>?', digest(raw), Date.now());
    return row || null;
  }

  function signOwnerToken(expMs) {
    const payload = String(expMs);
    const sig = createHmac('sha256', ownerSecret).update('owner:' + payload).digest('base64url');
    return `${payload}.${sig}`;
  }

  function verifyOwnerCookie(req) {
    if (!ownerSecret || ownerSecret.length < 8) return false;
    const raw = (req.headers.cookie || '').split(';').map(x => x.trim()).find(x => x.startsWith('st_owner='))?.slice(9);
    if (!raw || !raw.includes('.')) return false;
    const [expStr, sig] = raw.split('.', 2);
    const exp = Number(expStr);
    if (!Number.isFinite(exp) || exp <= Date.now()) return false;
    const expected = createHmac('sha256', ownerSecret).update('owner:' + expStr).digest('base64url');
    if (sig.length !== expected.length) return false;
    return timingSafeEqual(Buffer.from(sig), Buffer.from(expected));
  }

  function requireCoachPaid(user) {
    const sub = evaluateCoachSubscription(db, user);
    if (!sub.allowed) {
      fail(402, 'subscription_required', {
        status: sub.status,
        priceLabel: sub.priceLabel,
        paymentContact: sub.paymentContact,
        email: user.email
      });
    }
    return sub;
  }

  function groupAccess(user, group) {
    const g = get('SELECT * FROM groups WHERE id=?', group);
    if (!g) fail(404, 'not_found');
    if (g.owner_id === user.id) return { g, role: 'coach', permissions: Object.fromEntries(rights.map(k => [k, true])) };
    const members = all('SELECT * FROM memberships WHERE user_id=? AND group_id=?', user.id, group);
    if (!members.length) fail(403, 'forbidden');
    const helper = members.find(m => m.role === 'assistant');
    return { g, role: helper ? 'assistant' : members[0].role, permissions: helper ? JSON.parse(helper.permissions) : {} };
  }

  const needUser = req => identity(req) || fail(401, 'sign_in');

  function response(res, status, value, extra = {}) {
    res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', ...extra });
    res.end(JSON.stringify(value));
  }

  async function body(req) {
    if (!req.headers['content-type']?.startsWith('application/json')) fail(415, 'json_required');
    let text = '';
    for await (const c of req) {
      text += c;
      if (Buffer.byteLength(text) > 32768) fail(413, 'too_large');
    }
    try { return JSON.parse(text || '{}'); } catch { fail(400, 'invalid'); }
  }

  function eventFields(b) {
    const title = str(b.title), type = b.type, date = str(b.date, 10), start = str(b.start, 5), end = str(b.end, 5);
    if (!title || !['lesson', 'performance', 'reminder'].includes(type) || !/^\d{4}-\d{2}-\d{2}$/.test(date) || !Number.isFinite(Date.parse(date)) || new Date(date).toISOString().slice(0, 10) !== date || !/^([01]\d|2[0-3]):[0-5]\d$/.test(start) || !/^([01]\d|2[0-3]):[0-5]\d$/.test(end) || end <= start) fail(400, 'invalid_event');
    return { title, type, date, start, end };
  }

  function isSecureRequest(req) {
    if (req.headers['x-forwarded-proto'] === 'https') return true;
    return Boolean(publicOrigin && (req.headers.origin === publicOrigin || req.headers.host === new URL(publicOrigin).host));
  }

  function session(req, res, user, days = 30) {
    const raw = token(), seconds = 86400 * days;
    run('DELETE FROM sessions WHERE expires<?', Date.now());
    run('INSERT INTO sessions VALUES(?,?,?)', digest(raw), user.id, Date.now() + seconds * 1000);
    void cloudSync.flush();
    const secure = isSecureRequest(req);
    response(res, 200, { user }, { 'Set-Cookie': `ourstage=${raw}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${seconds}${secure ? '; Secure' : ''}` });
  }

  const server = http.createServer(async (req, res) => {
    try {
      const proto = req.headers['x-forwarded-proto'] === 'https' ? 'https' : 'http';
      const localOrigin = proto + '://' + req.headers.host;
      const origin = publicOrigin || localOrigin;
      const url = new URL(req.url, origin);
      const route = url.pathname;

      if (req.headers.host && !/^(localhost|127\.0\.0\.1)(:\d+)?$/.test(req.headers.host) && req.headers.host !== (publicOrigin ? new URL(publicOrigin).host : '') && host === '127.0.0.1') {
        fail(403, 'host_not_allowed');
      }

      res.setHeader('Referrer-Policy', 'no-referrer');
      res.setHeader('X-Frame-Options', 'DENY');
      res.setHeader('X-Content-Type-Options', 'nosniff');

      if (route === '/api/health' && req.method === 'GET') {
        return response(res, 200, {
          ok: true,
          scope: publicOrigin ? 'internet' : host === '127.0.0.1' ? 'this-computer' : 'network',
          publicOrigin,
          supabase: cloudSync.enabled
        });
      }

      if (route === '/api/app-link' && req.method === 'GET') {
        const invite = str(url.searchParams.get('invite'), 100);
        if (invite && !get('SELECT hash FROM invites WHERE hash=? AND revoked=0', digest(invite))) fail(400, 'invalid_invite');
        return response(res, 200, { url: homeIdentity.appLink(publicOrigin || origin, invite) });
      }

      if (route === '/api/invite-info' && req.method === 'GET') {
        const i = get('SELECT i.role,g.name FROM invites i JOIN groups g ON i.group_id=g.id WHERE i.hash=? AND i.revoked=0', digest(str(url.searchParams.get('token'), 100)));
        if (!i) fail(400, 'invalid_invite');
        return response(res, 200, i);
      }

      if (!['GET', 'HEAD'].includes(req.method)) {
        if (req.headers.origin && req.headers.origin !== origin && req.headers.origin !== localOrigin) fail(403, 'origin_not_allowed');
        if (req.headers['x-our-stage'] !== '1') fail(403, 'request_not_allowed');
        limited(req, 'api', 180);
      }

      if (route === '/api/install-event' && req.method === 'POST') {
        limited(req, 'install', 15);
        recordDownload(db, 'pwa', req.headers['user-agent'] || '');
        void cloudSync.flush();
        return response(res, 200, { ok: true });
      }

      if (route.startsWith('/api/owner/')) {
        if (!ownerSecret || ownerSecret.length < 8) fail(503, 'owner_not_configured');
        if (route === '/api/owner/login' && req.method === 'POST') {
          limited(req, 'owner_auth', 12);
          const b = await body(req);
          const candidate = typeof b.secret === 'string' ? b.secret : '';
          const aBuf = createHash('sha256').update(candidate).digest();
          const bBuf = createHash('sha256').update(ownerSecret).digest();
          if (!timingSafeEqual(aBuf, bBuf)) fail(401, 'wrong_secret');
          const seconds = 86400 * 14;
          const tok = signOwnerToken(Date.now() + seconds * 1000);
          const secure = isSecureRequest(req);
          return response(res, 200, { ok: true }, { 'Set-Cookie': `st_owner=${tok}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${seconds}${secure ? '; Secure' : ''}` });
        }
        if (route === '/api/owner/logout' && req.method === 'POST') {
          return response(res, 200, { ok: true }, { 'Set-Cookie': 'st_owner=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0' });
        }
        if (!verifyOwnerCookie(req)) fail(401, 'owner_sign_in');
        if (route === '/api/owner/dashboard' && req.method === 'GET') {
          return response(res, 200, getOwnerDashboardData(db));
        }
        if (route === '/api/owner/settings' && req.method === 'POST') {
          const b = await body(req);
          const days = Math.max(0, Math.min(365, Math.floor(Number(b.defaultTrialDays ?? 14))));
          const price = str(b.priceLabel, 80) || '9,99 € / месяц';
          const contact = str(b.paymentContact, 600);
          run('INSERT OR REPLACE INTO platform_settings(key, value) VALUES (?, ?)', 'default_trial_days', String(days));
          run('INSERT OR REPLACE INTO platform_settings(key, value) VALUES (?, ?)', 'price_label', price);
          run('INSERT OR REPLACE INTO platform_settings(key, value) VALUES (?, ?)', 'payment_contact', contact);
          await cloudSync.flush();
          return response(res, 200, { ok: true });
        }
        if (route === '/api/owner/subscription' && req.method === 'POST') {
          const b = await body(req);
          const uid = str(b.userId, 100);
          const action = str(b.action, 30);
          const coach = get("SELECT id FROM users WHERE id = ? AND base_role = 'coach'", uid);
          if (!coach) fail(404, 'not_found');
          const cur = get('SELECT * FROM coach_subscriptions WHERE user_id = ?', uid);
          const now = Date.now();
          const baseTime = cur?.expires_at && cur.expires_at > now ? cur.expires_at : now;
          if (action === 'month') {
            run('INSERT OR REPLACE INTO coach_subscriptions(user_id, status, expires_at, note, updated_at) VALUES (?, ?, ?, ?, ?)', uid, 'active', baseTime + 30 * 86400 * 1000, 'Оплачено (+30 дн.)', now);
          } else if (action === 'year') {
            run('INSERT OR REPLACE INTO coach_subscriptions(user_id, status, expires_at, note, updated_at) VALUES (?, ?, ?, ?, ?)', uid, 'active', baseTime + 365 * 86400 * 1000, 'Оплачено (+1 год)', now);
          } else if (action === 'lifetime') {
            run('INSERT OR REPLACE INTO coach_subscriptions(user_id, status, expires_at, note, updated_at) VALUES (?, ?, ?, ?, ?)', uid, 'lifetime', null, 'Бессрочный доступ', now);
          } else if (action === 'block') {
            run('INSERT OR REPLACE INTO coach_subscriptions(user_id, status, expires_at, note, updated_at) VALUES (?, ?, ?, ?, ?)', uid, 'blocked', now, 'Отключён владельцем', now);
          } else {
            fail(400, 'invalid');
          }
          await cloudSync.flush();
          return response(res, 200, { ok: true });
        }
        fail(404, 'not_found');
      }

      if (route === '/api/register' && req.method === 'POST') {
        limited(req, 'auth', 20);
        const b = await body(req), email = str(b.email, 254).toLowerCase(), name = str(b.name, 100), password = b.password;
        if (!name || !/^\S+@\S+\.\S+$/.test(email) || typeof password !== 'string' || password.length < 8 || password.length > 128) fail(400, 'invalid_registration');
        const invitation = b.invite ? get('SELECT * FROM invites WHERE hash=? AND revoked=0', digest(str(b.invite, 100))) : null;
        if (b.invite && !invitation) fail(400, 'invalid_invite');
        const salt = randomBytes(16).toString('hex'), hash = await hashPassword(password, salt), uid = id();
        const role = invitation ? 'member' : 'coach';
        try {
          run('INSERT INTO users(id, email, name, salt, password_hash, base_role, created_at) VALUES(?,?,?,?,?,?,?)', uid, email, name, salt, hash, role, Date.now());
        } catch {
          fail(409, 'account_unavailable');
        }
        if (role === 'coach') {
          createInitialCoachSubscription(db, uid);
        }
        return session(req, res, { id: uid, email, name });
      }

      if (route === '/api/login' && req.method === 'POST') {
        limited(req, 'auth', 20);
        const b = await body(req), email = str(b.email, 254).toLowerCase(), u = get('SELECT * FROM users WHERE email=?', email);
        const password = typeof b.password === 'string' && b.password.length <= 128 ? b.password : '';
        const candidate = await hashPassword(password, u?.salt || 'missing-account-salt');
        if (!u || !timingSafeEqual(Buffer.from(candidate, 'hex'), Buffer.from(u.password_hash, 'hex'))) fail(401, 'wrong_login');
        return session(req, res, { id: u.id, email: u.email, name: u.name });
      }

      if (route === '/api/join-link' && req.method === 'POST') {
        limited(req, 'auth', 20);
        const b = await body(req), i = get('SELECT * FROM invites WHERE hash=? AND revoked=0', digest(str(b.token, 100)));
        if (!i || i.role !== b.role) fail(400, 'invalid_invite');
        const linkedChild = i.child_id ? get('SELECT child FROM memberships WHERE id=?', i.child_id) : null;
        const name = linkedChild?.child || str(b.name, 100), child = i.role === 'parent' ? str(b.child, 100) : '';
        if (!name || i.role === 'parent' && !child) fail(400, 'invalid');
        let user = identity(req);
        if (!user || user.base_role === 'coach') {
          const uid = id(), salt = token();
          const hash = await hashPassword(token(), salt);
          run('INSERT INTO users(id, email, name, salt, password_hash, base_role, created_at) VALUES(?,?,?,?,?,?,?)', uid, uid + '@invite.local', name, salt, hash, 'member', Date.now());
          user = { id: uid, name, email: uid + '@invite.local', base_role: 'member' };
        }
        run('INSERT OR IGNORE INTO memberships(id,user_id,group_id,role,child) VALUES(?,?,?,?,?)', id(), user.id, i.group_id, i.role, child);
        return session(req, res, user, 30);
      }

      if (route === '/api/logout' && req.method === 'POST') {
        const raw = (req.headers.cookie || '').match(/(?:^|;\s*)ourstage=([^;]+)/)?.[1];
        if (raw) {
          run('DELETE FROM sessions WHERE hash=?', digest(raw));
          void cloudSync.flush();
        }
        return response(res, 200, { ok: true }, { 'Set-Cookie': 'ourstage=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0' });
      }

      if (route.startsWith('/api/')) {
        const user = needUser(req);
        const sub = requireCoachPaid(user);

        if (route === '/api/state' && req.method === 'GET') {
          const state = getWorkspaceState(db, user);
          const appearance = get('SELECT theme FROM user_appearance WHERE user_id=?', user.id)?.theme ?? null;
          return response(res, 200, { ...state, appearance, subscription: sub });
        }
        if (route === '/api/appearance' && req.method === 'PUT') {
          const appearance = (await body(req))?.theme;
          if (!themes.has(appearance)) fail(400, 'invalid');
          run('INSERT INTO user_appearance(user_id,theme) VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET theme=excluded.theme', user.id, appearance);
          void cloudSync.flush();
          return response(res, 200, { appearance });
        }
        if (route === '/api/state' && req.method === 'PUT') {
          const updated = saveWorkspaceState(db, user, await body(req), groupAccess);
          void cloudSync.flush();
          return response(res, 200, updated);
        }
        if (route === '/api/workspace' && req.method === 'GET') {
          const groups = all(`SELECT DISTINCT g.id,g.name,g.owner_id,u.name as coach FROM groups g JOIN users u ON u.id=g.owner_id LEFT JOIN memberships m ON m.group_id=g.id WHERE g.owner_id=? OR m.user_id=?`, user.id, user.id).map(g => ({ ...g, role: g.owner_id === user.id ? 'coach' : groupAccess(user, g.id).role, permissions: groupAccess(user, g.id).permissions }));
          const events = groups.flatMap(g => all('SELECT * FROM events WHERE group_id=? ORDER BY date,start', g.id));
          const members = groups.filter(g => g.role === 'coach').flatMap(g => all('SELECT m.id,m.group_id,m.role,m.child,m.permissions,u.name FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.group_id=?', g.id).map(m => ({ ...m, permissions: JSON.parse(m.permissions) })));
          const children = all('SELECT group_id,child FROM memberships WHERE user_id=? AND role=?', user.id, 'parent');
          return response(res, 200, { user, groups, events, members, children });
        }
        if (route === '/api/groups' && req.method === 'POST') {
          if (user.base_role !== 'coach') fail(403, 'forbidden');
          const b = await body(req), name = str(b.name, 100);
          if (!name) fail(400, 'invalid');
          const gid = id();
          run('INSERT INTO groups VALUES(?,?,?)', gid, user.id, name);
          void cloudSync.flush();
          return response(res, 201, { id: gid, name });
        }
        if (route === '/api/invites' && req.method === 'POST') {
          const b = await body(req), a = groupAccess(user, b.group), role = b.role;
          if (!['parent', 'student', 'assistant'].includes(role)) fail(400, 'invalid');
          if (a.role !== 'coach' && !(a.role === 'assistant' && ((role === 'parent' && a.permissions.inviteParents) || (role === 'student' && a.permissions.inviteStudents)))) fail(403, 'forbidden');
          const old = role !== 'assistant' ? get("SELECT token FROM invites WHERE group_id=? AND role=? AND revoked=0 AND child_id=''", b.group, role) : null;
          const raw = old?.token || token();
          if (!old) {
            run('INSERT INTO invites(hash,group_id,role,revoked,token) VALUES(?,?,?,0,?)', digest(raw), b.group, role, raw);
            void cloudSync.flush();
          }
          return response(res, 201, { url: origin + '/?invite=' + raw, role, group: a.g.name });
        }
        if (route === '/api/child-invite' && req.method === 'POST') {
          const b = await body(req), childId = str(b.childId, 150).replace(/^child-/, ''), m = get('SELECT * FROM memberships WHERE id=? AND user_id=? AND role=?', childId, user.id, 'parent');
          if (!m) fail(403, 'forbidden');
          const old = get("SELECT token FROM invites WHERE child_id=? AND role='student' AND revoked=0", m.id), raw = old?.token || token();
          if (!old) {
            run('INSERT INTO invites(hash,group_id,role,revoked,token,child_id) VALUES(?,?,?,0,?,?)', digest(raw), m.group_id, 'student', raw, m.id);
            void cloudSync.flush();
          }
          return response(res, 201, { url: origin + '/?invite=' + raw, group: get('SELECT name FROM groups WHERE id=?', m.group_id).name, child: m.child });
        }
        if (route === '/api/join' && req.method === 'POST') {
          const b = await body(req), invite = get('SELECT * FROM invites WHERE hash=? AND revoked=0', digest(str(b.token, 100)));
          if (!invite) fail(400, 'invalid_invite');
          const child = invite.role === 'parent' ? str(b.child, 100) : '';
          if (invite.role === 'parent' && !child) fail(400, 'child_required');
          run('INSERT OR IGNORE INTO memberships(id,user_id,group_id,role,child) VALUES(?,?,?,?,?)', id(), user.id, invite.group_id, invite.role, child);
          void cloudSync.flush();
          return response(res, 200, { ok: true });
        }
        if (route === '/api/events' && req.method === 'POST') {
          const b = await body(req), a = groupAccess(user, b.group);
          if (a.role !== 'coach' && !(a.role === 'assistant' && a.permissions.createEvents)) fail(403, 'forbidden');
          const e = eventFields(b), eid = id();
          run('INSERT INTO events(id,group_id,author_id,title,type,date,start,end) VALUES(?,?,?,?,?,?,?,?)', eid, b.group, user.id, e.title, e.type, e.date, e.start, e.end);
          void cloudSync.flush();
          return response(res, 201, { id: eid });
        }
        const eventMatch = route.match(/^\/api\/events\/([a-f0-9-]+)$/);
        if (eventMatch && req.method === 'PUT') {
          const e = get('SELECT * FROM events WHERE id=?', eventMatch[1]);
          if (!e) fail(404, 'not_found');
          const a = groupAccess(user, e.group_id);
          if (a.role !== 'coach' && !(a.role === 'assistant' && (a.permissions.editAll || (a.permissions.editOwn && own(e.author_id, user.id))))) fail(403, 'forbidden');
          const next = eventFields(await body(req));
          run('UPDATE events SET title=?,type=?,date=?,start=?,end=? WHERE id=?', next.title, next.type, next.date, next.start, next.end, e.id);
          void cloudSync.flush();
          return response(res, 200, { ok: true });
        }
        const permissionMatch = route.match(/^\/api\/members\/([a-f0-9-]+)$/);
        if (permissionMatch && req.method === 'PUT') {
          const m = get('SELECT * FROM memberships WHERE id=?', permissionMatch[1]);
          if (!m) fail(404, 'not_found');
          const a = groupAccess(user, m.group_id);
          if (a.role !== 'coach' || m.role !== 'assistant') fail(403, 'forbidden');
          const b = await body(req), permissions = Object.fromEntries(rights.map(k => [k, b[k] === true]));
          run('UPDATE memberships SET permissions=? WHERE id=?', JSON.stringify(permissions), m.id);
          void cloudSync.flush();
          return response(res, 200, { ok: true });
        }
        fail(404, 'not_found');
      }

      if (req.method !== 'GET' && req.method !== 'HEAD') fail(405, 'method');

      if ((route === '/download/our-stage.apk' || route === '/download/steptogether.apk') && downloadAPK) {
        const file = statSync(downloadAPK, { throwIfNoEntry: false });
        if (!file?.isFile()) fail(404, 'not_found');
        if (req.method === 'GET') {
          recordDownload(db, 'apk', req.headers['user-agent'] || '');
          void cloudSync.flush();
        }
        res.writeHead(200, {
          'Content-Type': 'application/vnd.android.package-archive',
          'Content-Disposition': 'attachment; filename="StepTogether.apk"',
          'Content-Length': file.size,
          'Cache-Control': 'no-store'
        });
        if (req.method === 'HEAD') { res.end(); return; }
        const download = createReadStream(downloadAPK);
        download.on('error', () => res.destroy());
        res.on('close', () => download.destroy());
        download.pipe(res);
        return;
      }

      const file = Object.hasOwn(assets, route) ? assets[route] : null;
      if (!file) fail(404, 'not_found');
      const inlineScript = route.startsWith('/app/') ? " 'unsafe-inline'" : '';
      const inlineStyle = (route.startsWith('/app/') || route.startsWith('/owner')) ? " 'unsafe-inline'" : '';
      const content = readFileSync(path.join(base, 'public', file));
      res.writeHead(200, {
        'Content-Type': contentTypes[path.extname(file)],
        'Content-Security-Policy': `default-src 'self'; script-src 'self'${inlineScript}; style-src 'self'${inlineStyle}; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'`,
        'Cache-Control': 'no-store'
      });
      res.end(req.method === 'HEAD' ? undefined : content);
    } catch (error) {
      if (!res.headersSent) {
        const payload = { error: error.status ? error.message : 'server_error', ...(error.extra || {}) };
        response(res, error.status || 500, payload);
      } else {
        res.end();
      }
    }
  });

  server.requestTimeout = 15000;
  server.headersTimeout = 10000;

  return {
    db,
    server,
    cloudSync,
    setPublicOrigin(value) {
      const u = new URL(value);
      if (u.protocol !== 'https:' || u.pathname !== '/' || u.username || u.password || u.search || u.hash) throw Error('Invalid public origin');
      publicOrigin = u.origin;
    },
    start: async () => {
      await cloudSync.bootstrap();
      return new Promise(resolve => server.listen(port, host, () => resolve(server.address())));
    },
    close: async () => {
      clearInterval(syncTimer);
      await cloudSync.flush();
      return new Promise(resolve => server.close(() => { db.close(); resolve(); }));
    }
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const port = Number(process.env.PORT) || 8790;
  const host = process.env.PORT ? '0.0.0.0' : (process.env.HOST || '127.0.0.1');
  const apkPath = path.join(base, 'StepTogether.apk');
  const app = createHomeServer({
    port,
    host,
    downloadAPK: existsSync(apkPath) ? apkPath : undefined
  });
  const extOrigin = (process.env.RENDER_EXTERNAL_URL || process.env.PUBLIC_ORIGIN || '').trim();
  if (extOrigin) {
    try { app.setPublicOrigin(extOrigin.replace(/\/+$/, '')); } catch {}
  }
  const address = await app.start();
  console.log(`StepTogether server listening on http://${host}:${address.port}/ (Supabase sync: ${app.cloudSync.enabled})`);
}
