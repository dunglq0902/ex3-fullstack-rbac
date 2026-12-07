import { digest, randomToken, verifyPassword } from './crypto.js';
import { empty, json, readBody, reject } from './http.js';

const AUTH_PATH = '/api/v1/auth';
const FIFTEEN_MINUTES = 15 * 60 * 1000;
const REFRESH_LIFETIME = 7 * 24 * 60 * 60 * 1000;
const tokenPattern = /^[a-f0-9]{64}$/;

export function rateLimited(expiresAt) {
  const seconds = Math.max(1, Math.ceil((expiresAt - Date.now()) / 1000));
  reject(429, 'RATE_LIMITED', 'Thử lại sau ' + seconds + ' giây.', { 'Retry-After': String(seconds) });
}

function unauthorized() {
  reject(401, 'UNAUTHENTICATED', 'Phiên đăng nhập thiếu, hết hạn hoặc không hợp lệ.');
}

export async function bearerHash(request) {
  const match = /^Bearer ([a-f0-9]{64})$/i.exec(request.headers.get('Authorization') || '');
  if (!match) unauthorized();
  return digest(match[1]);
}

export function authenticate(db, accessHash) {
  const actor = db.one(`SELECT u.id,u.status,g.id AS grantId FROM grants g JOIN users u ON u.id=g.userId
    WHERE g.accessHash=? AND g.accessExpiry>? AND g.refreshExpiry>?`, accessHash, Date.now(), Date.now());
  if (!actor || actor.status === 'deleted') unauthorized();
  if (actor.status !== 'active') reject(403, 'ACCOUNT_DISABLED', 'Tài khoản bị khóa.');
  return { ...actor, permissions: new Set(db.actorPermissions(actor.id)) };
}

export function requirePermission(actor, permission) {
  if (permission && !actor.permissions.has(permission)) reject(403, 'FORBIDDEN', 'Tài khoản thiếu quyền thực hiện.');
}

export function requireSubset(actor, codes) {
  if (codes.some(code => !actor.permissions.has(code))) {
    reject(403, 'PRIVILEGE_ESCALATION', 'Vai trò hoặc tập quyền vượt quá quyền hiện có.');
  }
}

async function tokenPair() {
  const access = randomToken();
  const refresh = randomToken();
  return { access, refresh, accessHash: await digest(access), refreshHash: await digest(refresh) };
}

function cookie(url, value, maxAge) {
  const secure = url.protocol === 'https:' ? '; Secure' : '';
  return 'iam_refresh=' + value + '; Path=' + AUTH_PATH + '; HttpOnly; SameSite=Strict' + secure + '; Max-Age=' + maxAge;
}

function tokenResponse(url, pair, refreshLifetime, browserTokens) {
  const data = { accessToken: pair.access, tokenType: 'Bearer', expiresIn: FIFTEEN_MINUTES / 1000 };
  if (browserTokens) return json({ ...data, refreshToken: pair.refresh });
  return json(data, 200,
    { 'Set-Cookie': cookie(url, pair.refresh, Math.max(0, Math.floor(refreshLifetime / 1000))) });
}

export async function login({ db, env, request, url, requestId, browserTokens }) {
  const body = await readBody(request, ['email', 'password']);
  const email = typeof body.email === 'string' && body.email.length <= 254 ? body.email.trim().toLowerCase() : '';
  const password = typeof body.password === 'string' && body.password.length <= 128 ? body.password : '';
  const key = 'login:' + await digest(email);
  const now = Date.now();
  const user = db.one("SELECT id,passwordHash,status FROM users WHERE email=? AND status!='deleted'", email);
  const failure = outcome => db.audit(requestId, user?.id ?? null, 'auth.login', 'grant', null, outcome);
  const limit = db.one('SELECT count,expiresAt FROM rate_limits WHERE key=? AND expiresAt>?', key, now);
  if (limit && limit.count >= 5) {
    failure('throttled');
    rateLimited(limit.expiresAt);
  }
  const verified = await verifyPassword(password, user?.passwordHash, env.PASSWORD_PEPPER);
  const fresh = user && db.one('SELECT status,passwordHash FROM users WHERE id=?', user.id);
  if (!verified || fresh?.status !== 'active' || fresh.passwordHash !== user.passwordHash) {
    db.tx(() => {
      db.rate(key, FIFTEEN_MINUTES);
      failure('failed');
    });
    reject(401, 'INVALID_CREDENTIALS', 'Email hoặc mật khẩu không hợp lệ.');
  }
  const pair = await tokenPair();
  db.tx(() => {
    const current = db.one('SELECT status,passwordHash FROM users WHERE id=?', user.id);
    if (current.status !== 'active' || current.passwordHash !== user.passwordHash) return;
    const grant = crypto.randomUUID();
    db.run('DELETE FROM rate_limits WHERE key=?', key);
    db.run('INSERT INTO grants VALUES(?,?,?,?,?,?)', grant, user.id, pair.accessHash, pair.refreshHash,
      now + FIFTEEN_MINUTES, now + REFRESH_LIFETIME);
    db.audit(requestId, user.id, 'auth.login', 'grant', grant);
  });
  if (!db.one('SELECT 1 FROM grants WHERE accessHash=?', pair.accessHash)) {
    failure('failed');
    reject(401, 'INVALID_CREDENTIALS', 'Email hoặc mật khẩu không hợp lệ.');
  }
  return tokenResponse(url, pair, REFRESH_LIFETIME, browserTokens);
}

async function refreshHash(request, browserTokens) {
  const token = browserTokens ? request.headers.get('X-IAM-Refresh') :
    /(?:^|;\s*)iam_refresh=([^;]+)/.exec(request.headers.get('Cookie') || '')?.[1];
  if (!tokenPattern.test(token || '')) unauthorized();
  return digest(token);
}

export async function refresh({ db, request, url, requestId, browserTokens }) {
  const old = await refreshHash(request, browserTokens);
  const pair = await tokenPair();
  const now = Date.now();
  const grant = db.tx(() => {
    const reused = db.one('SELECT grantId FROM spent_tokens WHERE hash=?', old);
    if (reused) {
      db.run('DELETE FROM grants WHERE id=?', reused.grantId);
      db.audit(requestId, null, 'auth.refresh_reuse', 'grant', reused.grantId, 'revoked');
      return null;
    }
    const grant = db.one(`SELECT g.* FROM grants g JOIN users u ON u.id=g.userId
      WHERE g.refreshHash=? AND g.refreshExpiry>? AND u.status='active'`, old, now);
    if (!grant) return null;
    db.run('INSERT INTO spent_tokens VALUES(?,?,?)', old, grant.id, grant.refreshExpiry);
    db.run('UPDATE grants SET accessHash=?,refreshHash=?,accessExpiry=? WHERE id=?',
      pair.accessHash, pair.refreshHash, now + FIFTEEN_MINUTES, grant.id);
    db.audit(requestId, grant.userId, 'auth.refresh', 'grant', grant.id);
    return grant;
  });
  if (!grant) unauthorized();
  return tokenResponse(url, pair, grant.refreshExpiry - now, browserTokens);
}

export async function logout({ db, request, url, requestId, browserTokens }) {
  const hash = await refreshHash(request, browserTokens);
  db.tx(() => {
    const grant = db.one('SELECT id,userId FROM grants WHERE refreshHash=?', hash);
    if (!grant) unauthorized();
    db.run('DELETE FROM grants WHERE id=?', grant.id);
    db.audit(requestId, grant.userId, 'auth.logout', 'grant', grant.id);
  });
  return browserTokens ? empty() : empty(204, { 'Set-Cookie': cookie(url, '', 0) });
}
