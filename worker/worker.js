/**
 * HomeMetric API — Cloudflare Worker + D1
 * ---------------------------------------------------------------------------
 * แทนที่ Google Apps Script + Google Sheets เดิม
 *
 * Endpoints (ทุกอันต้องแนบ  Authorization: Bearer <Firebase ID token>)
 *   POST /api/check-access   -> { authorized, isAdmin }
 *   POST /api/log-usage      -> body { feature }  -> { logged, count }
 *   GET  /api/usage          -> เฉพาะแอดมิน: สถิติการใช้งานทั้งหมด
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

function parseEmails(text){
  return String(text || '').split(/[\s,;]+/).map(x => x.trim().toLowerCase())
    .filter(x => /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(x));
}

async function initDb(env){
  await env.DB.batch([env.DB.prepare(SCHEMA_USERS), env.DB.prepare(SCHEMA_USAGE)]);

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
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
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

/* ---------- router ---------- */

export default {
  async fetch(request, env){
    const url = new URL(request.url);

    if(request.method === 'OPTIONS'){
      return new Response(null, { status: 204, headers: corsHeaders(request, env) });
    }

    const routes = {
      'POST /api/check-access': handleCheckAccess,
      'POST /api/log-usage': handleLogUsage,
      'GET /api/usage': handleUsage,
    };
    const handler = routes[request.method + ' ' + url.pathname];
    if(!handler) return json({ error: 'not_found' }, 404, request, env);

    try{
      await ensureInit(env);
    }catch(e){
      return json({ error: 'db_init_failed' }, 500, request, env);
    }

    const email = await authenticate(request, env);
    if(!email) return json({ error: 'invalid_token' }, 401, request, env);

    try{
      return await handler(email, request, env);
    }catch(e){
      return json({ error: 'server_error' }, 500, request, env);
    }
  },
};
