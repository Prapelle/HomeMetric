/**
 * HomeMetric API — Cloudflare Worker + D1
 * ---------------------------------------------------------------------------
 * แทนที่ Google Apps Script + Google Sheets เดิม
 *
 * Endpoints (ทุกอันต้องแนบ  Authorization: Bearer <Firebase ID token>)
 *   POST /api/check-access   -> { authorized, isAdmin }
 *   POST /api/log-usage      -> body { feature }  -> { logged, count }
 *   GET  /api/usage          -> เฉพาะแอดมิน: สถิติการใช้งานทั้งหมด
 *   GET  /api/cases          -> รายการเคสที่บันทึกไว้ของผู้ใช้เอง
 *   POST /api/cases          -> บันทึกเคสใหม่ { tool, title, state, summary }
 *   GET  /api/cases/:id      -> รายละเอียดเคส (เฉพาะของตัวเอง)
 *   DELETE /api/cases/:id    -> ลบเคส (เฉพาะของตัวเอง)
 *   GET  /api/admin/users    -> เฉพาะแอดมิน: รายชื่อผู้ใช้ + สถิติรวมต่อคน
 *   POST /api/admin/users    -> เฉพาะแอดมิน: เพิ่ม/แก้ผู้ใช้ { email, active?, is_admin? }
 *   POST /api/admin/users/delete -> เฉพาะแอดมิน: ลบผู้ใช้ { email }
 *
 * Authentication = Firebase (ตรวจลายเซ็น ID token ที่นี่)
 * Authorization  = ตาราง users ใน D1 (active = 1)
 *
 * Bindings / ตัวแปรที่ต้องตั้งค่า
 *   DB              (D1 binding)
 *   ALLOWED_ORIGIN  (ตัวแปร เช่น https://prapelle.github.io  คั่นหลายค่าด้วย ,)
 *   FIREBASE_PROJECT_ID (ตัวแปร, ไม่ตั้งก็ได้ ใช้ค่า default ด้านล่าง)
 *   SEED_USERS      (ตัวแปร, ไม่บังคับ) รายชื่ออีเมลเริ่มต้น คั่นด้วย , หรือขึ้นบรรทัดใหม่
 *   SEED_ADMINS     (ตัวแปร, ไม่บังคับ) อีเมลที่ให้เป็นแอดมิน (ต้องอยู่ใน SEED_USERS ด้วย)
 *
 * ตาราง users / usage ถูกสร้างอัตโนมัติเมื่อมีคำขอเข้ามาครั้งแรก
 * ถ้าตาราง users ว่าง และตั้ง SEED_USERS ไว้ จะนำรายชื่อนั้นใส่ให้ครั้งเดียว
 * (เก็บอีเมลไว้ในตัวแปรของ Cloudflare ไม่ใส่ในโค้ด เพราะโค้ดอยู่บน GitHub สาธารณะ)
 */

const DEFAULT_PROJECT_ID = 'baanprompt-745c9';
const DEFAULT_ORIGIN = 'https://prapelle.github.io';
const JWKS_URL = 'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';
const MAX_FEATURE_LENGTH = 80;

/* ---------- database init (สร้างตาราง + seed ครั้งแรก) ---------- */

const SCHEMA_USERS = 'CREATE TABLE IF NOT EXISTS users (email TEXT PRIMARY KEY, active INTEGER NOT NULL DEFAULT 1, is_admin INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)';
const SCHEMA_USAGE = 'CREATE TABLE IF NOT EXISTS usage (email TEXT NOT NULL, feature TEXT NOT NULL, count INTEGER NOT NULL DEFAULT 0, last_used_at TEXT NOT NULL, PRIMARY KEY (email, feature))';

const SCHEMA_CASES = 'CREATE TABLE IF NOT EXISTS cases (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL, tool TEXT NOT NULL, title TEXT NOT NULL, state TEXT NOT NULL, summary TEXT NOT NULL, created_at TEXT NOT NULL)';
const SCHEMA_CASES_IDX = 'CREATE INDEX IF NOT EXISTS idx_cases_email ON cases (email, id)';

const MAX_CASE_JSON = 20000;   // ขนาด state / summary สูงสุดอย่างละ ~20KB
const MAX_CASES_PER_USER = 300;
const MAX_TITLE_LENGTH = 100;

function parseEmails(text){
  return String(text || '').split(/[\s,;]+/).map(x => x.trim().toLowerCase())
    .filter(x => /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(x));
}

async function initDb(env){
  await env.DB.batch([env.DB.prepare(SCHEMA_USERS), env.DB.prepare(SCHEMA_USAGE), env.DB.prepare(SCHEMA_CASES)]);
  await env.DB.batch([env.DB.prepare(SCHEMA_CASES_IDX)]);

  const seedUsers = parseEmails(env.SEED_USERS);
  if(!seedUsers.length) return;
  const row = await env.DB.prepare('SELECT COUNT(*) AS c FROM users').first();
  if(row && row.c === 0){
    const admins = new Set(parseEmails(env.SEED_ADMINS));
    await env.DB.batch(seedUsers.map(e =>
      env.DB.prepare('INSERT OR IGNORE INTO users (email, active, is_admin) VALUES (?, 1, ?)').bind(e, admins.has(e) ? 1 : 0)
    ));
  }
}

let initPromise = null;
function ensureInit(env){
  if(!initPromise){
    initPromise = initDb(env).catch(e => { initPromise = null; throw e; });
  }
  return initPromise;
}

/* ---------- helpers ---------- */

function allowedOrigins(env){
  return String(env.ALLOWED_ORIGIN || DEFAULT_ORIGIN).split(',').map(s=>s.trim()).filter(Boolean);
}

function corsHeaders(request, env){
  const origin = request.headers.get('Origin');
  const h = {
    'Vary': 'Origin',
    'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Authorization, Content-Type',
    'Access-Control-Max-Age': '86400',
  };
  if(origin && allowedOrigins(env).includes(origin)){
    h['Access-Control-Allow-Origin'] = origin;
  }
  return h;
}

function json(obj, status, request, env){
  return new Response(JSON.stringify(obj), {
    status: status || 200,
    headers: Object.assign({'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store'}, corsHeaders(request, env)),
  });
}

function b64urlToBytes(str){
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(b64 + '='.repeat((4 - b64.length % 4) % 4));
  const bytes = new Uint8Array(bin.length);
  for(let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

function b64urlToJson(str){
  return JSON.parse(new TextDecoder().decode(b64urlToBytes(str)));
}

/* ---------- Firebase ID token verification ---------- */

let jwksCache = { keys: null, fetchedAt: 0 };

async function getJwks(forceRefresh){
  const now = Date.now();
  if(!forceRefresh && jwksCache.keys && now - jwksCache.fetchedAt < 3600 * 1000){
    return jwksCache.keys;
  }
  const res = await fetch(JWKS_URL, { cf: { cacheTtl: 3600, cacheEverything: true } });
  if(!res.ok) throw new Error('jwks_fetch_failed');
  const data = await res.json();
  jwksCache = { keys: data.keys || [], fetchedAt: now };
  return jwksCache.keys;
}

/** คืนอีเมล (ตัวพิมพ์เล็ก) ถ้า token ถูกต้อง ไม่เช่นนั้น throw */
async function verifyFirebaseToken(token, env){
  const projectId = env.FIREBASE_PROJECT_ID || DEFAULT_PROJECT_ID;
  const parts = String(token || '').split('.');
  if(parts.length !== 3) throw new Error('bad_token');

  const header = b64urlToJson(parts[0]);
  const payload = b64urlToJson(parts[1]);
  if(header.alg !== 'RS256' || !header.kid) throw new Error('bad_header');

  let keys = await getJwks(false);
  let jwk = keys.find(k => k.kid === header.kid);
  if(!jwk){
    keys = await getJwks(true); // กุญแจอาจหมุนเวียน ลองดึงใหม่หนึ่งครั้ง
    jwk = keys.find(k => k.kid === header.kid);
  }
  if(!jwk) throw new Error('unknown_kid');

  const key = await crypto.subtle.importKey(
    'jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']
  );
  const ok = await crypto.subtle.verify(
    'RSASSA-PKCS1-v1_5', key, b64urlToBytes(parts[2]), new TextEncoder().encode(parts[0] + '.' + parts[1])
  );
  if(!ok) throw new Error('bad_signature');

  const now = Math.floor(Date.now() / 1000);
  const skew = 60;
  if(payload.aud !== projectId) throw new Error('bad_aud');
  if(payload.iss !== 'https://securetoken.google.com/' + projectId) throw new Error('bad_iss');
  if(typeof payload.exp !== 'number' || payload.exp + skew < now) throw new Error('expired');
  if(typeof payload.iat !== 'number' || payload.iat - skew > now) throw new Error('bad_iat');
  if(typeof payload.sub !== 'string' || !payload.sub) throw new Error('bad_sub');
  if(!payload.email || payload.email_verified !== true) throw new Error('email_not_verified');

  return String(payload.email).trim().toLowerCase();
}

async function authenticate(request, env){
  const auth = request.headers.get('Authorization') || '';
  const m = auth.match(/^Bearer\s+(.+)$/i);
  if(!m) return null;
  try{
    return await verifyFirebaseToken(m[1], env);
  }catch(e){
    return null;
  }
}

/* ---------- data access ---------- */

async function getUser(env, email){
  return await env.DB.prepare('SELECT email, active, is_admin FROM users WHERE email = ?').bind(email).first();
}

/* ---------- handlers ---------- */

async function handleCheckAccess(email, request, env){
  const user = await getUser(env, email);
  const authorized = !!(user && user.active === 1);
  return json({ authorized, isAdmin: authorized && user.is_admin === 1 }, 200, request, env);
}

async function handleLogUsage(email, request, env){
  const user = await getUser(env, email);
  if(!user || user.active !== 1) return json({ logged: false, error: 'unauthorized' }, 403, request, env);

  let body = {};
  try{ body = await request.json(); }catch(e){ /* ปล่อยให้ตรวจ feature ด้านล่าง */ }
  const feature = String((body && body.feature) || '').trim();
  if(!feature || feature.length > MAX_FEATURE_LENGTH){
    return json({ logged: false, error: 'bad_feature' }, 400, request, env);
  }

  // นับแบบ atomic ในคำสั่งเดียว (ไม่ต้องใช้ lock เหมือน Apps Script)
  const row = await env.DB.prepare(
    `INSERT INTO usage (email, feature, count, last_used_at) VALUES (?, ?, 1, ?)
     ON CONFLICT(email, feature) DO UPDATE SET count = count + 1, last_used_at = excluded.last_used_at
     RETURNING count`
  ).bind(email, feature, new Date().toISOString()).first();

  return json({ logged: true, count: row ? row.count : null }, 200, request, env);
}

async function handleUsage(email, request, env){
  const user = await getUser(env, email);
  if(!user || user.active !== 1 || user.is_admin !== 1){
    return json({ error: 'forbidden' }, 403, request, env);
  }
  const { results } = await env.DB.prepare(
    'SELECT email, feature, count, last_used_at FROM usage ORDER BY last_used_at DESC'
  ).all();
  return json({ rows: results || [] }, 200, request, env);
}

/* ---------- cases ---------- */

function isPlainObject(v){ return v !== null && typeof v === 'object' && !Array.isArray(v); }

async function handleCreateCase(email, request, env){
  const user = await getUser(env, email);
  if(!user || user.active !== 1) return json({ error: 'unauthorized' }, 403, request, env);

  let body;
  try{ body = await request.json(); }catch(e){ return json({ error: 'bad_json' }, 400, request, env); }
  const tool = String((body && body.tool) || '').trim();
  const title = String((body && body.title) || '').trim().slice(0, MAX_TITLE_LENGTH);
  if(!/^[a-z0-9_-]{1,30}$/.test(tool)) return json({ error: 'bad_tool' }, 400, request, env);
  if(!isPlainObject(body.state) || !isPlainObject(body.summary) || !Array.isArray(body.summary.sections)){
    return json({ error: 'bad_payload' }, 400, request, env);
  }
  const state = JSON.stringify(body.state);
  const summary = JSON.stringify(body.summary);
  if(state.length > MAX_CASE_JSON || summary.length > MAX_CASE_JSON) return json({ error: 'too_large' }, 413, request, env);

  const cnt = await env.DB.prepare('SELECT COUNT(*) AS c FROM cases WHERE email = ?').bind(email).first();
  if(cnt && cnt.c >= MAX_CASES_PER_USER) return json({ error: 'limit_reached' }, 409, request, env);

  const createdAt = new Date().toISOString();
  const row = await env.DB.prepare(
    'INSERT INTO cases (email, tool, title, state, summary, created_at) VALUES (?, ?, ?, ?, ?, ?) RETURNING id'
  ).bind(email, tool, title, state, summary, createdAt).first();
  return json({ id: row.id, created_at: createdAt }, 201, request, env);
}

async function handleListCases(email, request, env){
  const user = await getUser(env, email);
  if(!user || user.active !== 1) return json({ error: 'unauthorized' }, 403, request, env);
  const { results } = await env.DB.prepare(
    'SELECT id, tool, title, created_at FROM cases WHERE email = ? ORDER BY id DESC LIMIT 200'
  ).bind(email).all();
  return json({ cases: results || [] }, 200, request, env);
}

async function handleGetCase(email, request, env, params){
  const user = await getUser(env, email);
  if(!user || user.active !== 1) return json({ error: 'unauthorized' }, 403, request, env);
  const row = await env.DB.prepare(
    'SELECT id, tool, title, state, summary, created_at FROM cases WHERE id = ? AND email = ?'
  ).bind(Number(params.id), email).first();
  if(!row) return json({ error: 'not_found' }, 404, request, env);
  return json({
    id: row.id, tool: row.tool, title: row.title, created_at: row.created_at,
    state: JSON.parse(row.state), summary: JSON.parse(row.summary),
  }, 200, request, env);
}

async function handleDeleteCase(email, request, env, params){
  const user = await getUser(env, email);
  if(!user || user.active !== 1) return json({ error: 'unauthorized' }, 403, request, env);
  const res = await env.DB.prepare('DELETE FROM cases WHERE id = ? AND email = ?').bind(Number(params.id), email).run();
  const changes = res && res.meta ? res.meta.changes : (res && res.changes) || 0;
  return json({ deleted: changes > 0 }, 200, request, env);
}

/* ---------- admin: จัดการผู้ใช้ ---------- */

async function requireAdmin(email, env){
  const user = await getUser(env, email);
  return !!(user && user.active === 1 && user.is_admin === 1);
}

async function handleAdminUsers(email, request, env){
  if(!await requireAdmin(email, env)) return json({ error: 'forbidden' }, 403, request, env);
  const { results } = await env.DB.prepare(
    `SELECT u.email AS email, u.active AS active, u.is_admin AS is_admin, u.created_at AS created_at,
            COALESCE(SUM(g.count), 0) AS total_count, MAX(g.last_used_at) AS last_used_at
     FROM users u LEFT JOIN usage g ON g.email = u.email
     GROUP BY u.email ORDER BY u.email`
  ).all();
  return json({ users: results || [] }, 200, request, env);
}

async function handleAdminUpsertUser(email, request, env){
  if(!await requireAdmin(email, env)) return json({ error: 'forbidden' }, 403, request, env);
  let body;
  try{ body = await request.json(); }catch(e){ return json({ error: 'bad_json' }, 400, request, env); }
  const target = parseEmails(body && body.email)[0];
  if(!target) return json({ error: 'bad_email' }, 400, request, env);

  const hasActive = body.active === 0 || body.active === 1 || typeof body.active === 'boolean';
  const hasAdmin = body.is_admin === 0 || body.is_admin === 1 || typeof body.is_admin === 'boolean';
  const active = hasActive ? (body.active ? 1 : 0) : null;
  const isAdmin = hasAdmin ? (body.is_admin ? 1 : 0) : null;

  // กันแอดมินล็อกตัวเองออกจากระบบ
  if(target === email && (active === 0 || isAdmin === 0)){
    return json({ error: 'cannot_modify_self' }, 400, request, env);
  }

  const existing = await getUser(env, target);
  if(!existing){
    await env.DB.prepare('INSERT INTO users (email, active, is_admin) VALUES (?, ?, ?)')
      .bind(target, active === null ? 1 : active, isAdmin === null ? 0 : isAdmin).run();
    return json({ ok: true, created: true }, 201, request, env);
  }
  await env.DB.prepare('UPDATE users SET active = ?, is_admin = ? WHERE email = ?')
    .bind(active === null ? existing.active : active, isAdmin === null ? existing.is_admin : isAdmin, target).run();
  return json({ ok: true, created: false }, 200, request, env);
}

async function handleAdminDeleteUser(email, request, env){
  if(!await requireAdmin(email, env)) return json({ error: 'forbidden' }, 403, request, env);
  let body;
  try{ body = await request.json(); }catch(e){ return json({ error: 'bad_json' }, 400, request, env); }
  const target = parseEmails(body && body.email)[0];
  if(!target) return json({ error: 'bad_email' }, 400, request, env);
  if(target === email) return json({ error: 'cannot_modify_self' }, 400, request, env);
  const res = await env.DB.prepare('DELETE FROM users WHERE email = ?').bind(target).run();
  const changes = res && res.meta ? res.meta.changes : (res && res.changes) || 0;
  return json({ deleted: changes > 0 }, 200, request, env);
}

/* ---------- router ---------- */

const ROUTES = [
  { method: 'POST',   re: /^\/api\/check-access$/,        handler: handleCheckAccess },
  { method: 'POST',   re: /^\/api\/log-usage$/,           handler: handleLogUsage },
  { method: 'GET',    re: /^\/api\/usage$/,               handler: handleUsage },
  { method: 'POST',   re: /^\/api\/cases$/,               handler: handleCreateCase },
  { method: 'GET',    re: /^\/api\/cases$/,               handler: handleListCases },
  { method: 'GET',    re: /^\/api\/cases\/(?<id>\d{1,12})$/,    handler: handleGetCase },
  { method: 'DELETE', re: /^\/api\/cases\/(?<id>\d{1,12})$/,    handler: handleDeleteCase },
  { method: 'GET',    re: /^\/api\/admin\/users$/,        handler: handleAdminUsers },
  { method: 'POST',   re: /^\/api\/admin\/users$/,        handler: handleAdminUpsertUser },
  { method: 'POST',   re: /^\/api\/admin\/users\/delete$/, handler: handleAdminDeleteUser },
];

export default {
  async fetch(request, env){
    const url = new URL(request.url);

    if(request.method === 'OPTIONS'){
      return new Response(null, { status: 204, headers: corsHeaders(request, env) });
    }

    let matched = null, params = {};
    for(const r of ROUTES){
      if(r.method !== request.method) continue;
      const m = url.pathname.match(r.re);
      if(m){ matched = r; params = (m.groups || {}); break; }
    }
    if(!matched) return json({ error: 'not_found' }, 404, request, env);

    try{
      await ensureInit(env);
    }catch(e){
      return json({ error: 'db_init_failed' }, 500, request, env);
    }

    const email = await authenticate(request, env);
    if(!email) return json({ error: 'invalid_token' }, 401, request, env);

    try{
      return await matched.handler(email, request, env, params);
    }catch(e){
      return json({ error: 'server_error' }, 500, request, env);
    }
  },
};
