import { hashPassword } from './crypto.js';
import { ADMIN, seedAccounts, systemRoles } from './policy.js';
import { reject } from './http.js';

const schema = `
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, fullName TEXT NOT NULL, phone TEXT,
  passwordHash TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('active','locked','deleted')),
  createdAt TEXT NOT NULL, updatedAt TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS roles (
  id TEXT PRIMARY KEY, code TEXT NOT NULL UNIQUE, name TEXT NOT NULL, description TEXT,
  isSystem INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS user_roles (
  userId TEXT NOT NULL REFERENCES users(id), roleId TEXT NOT NULL REFERENCES roles(id),
  PRIMARY KEY(userId, roleId)
);
CREATE INDEX IF NOT EXISTS user_roles_role ON user_roles(roleId,userId);
CREATE TABLE IF NOT EXISTS role_permissions (
  roleId TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE, code TEXT NOT NULL,
  PRIMARY KEY(roleId,code)
);
CREATE TABLE IF NOT EXISTS grants (
  id TEXT PRIMARY KEY, userId TEXT NOT NULL REFERENCES users(id),
  accessHash TEXT NOT NULL UNIQUE, refreshHash TEXT NOT NULL UNIQUE,
  accessExpiry INTEGER NOT NULL, refreshExpiry INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS grants_user ON grants(userId);
CREATE INDEX IF NOT EXISTS grants_expiry ON grants(refreshExpiry);
CREATE TABLE IF NOT EXISTS spent_tokens (
  hash TEXT PRIMARY KEY, grantId TEXT NOT NULL REFERENCES grants(id) ON DELETE CASCADE,
  expiresAt INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS rate_limits (
  key TEXT PRIMARY KEY, count INTEGER NOT NULL, expiresAt INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS rate_limits_expiry ON rate_limits(expiresAt);
CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY, actorId TEXT, action TEXT NOT NULL, targetType TEXT NOT NULL,
  targetId TEXT, outcome TEXT NOT NULL, occurredAt TEXT NOT NULL, requestId TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS users_status_date ON users(status,createdAt,id);
CREATE INDEX IF NOT EXISTS audit_date ON audit_logs(occurredAt,id);
CREATE INDEX IF NOT EXISTS audit_actor_date ON audit_logs(actorId,occurredAt,id);
CREATE INDEX IF NOT EXISTS audit_action_date ON audit_logs(action,occurredAt,id);
`;

export const publicFields = 'id,email,fullName,phone,status,createdAt,updatedAt';

export class Store {
  constructor(storage) {
    this.storage = storage;
    this.sql = storage.sql;
    this.sql.exec(schema);
  }

  all(sql, ...values) { return this.sql.exec(sql, ...values).toArray(); }
  one(sql, ...values) { return this.all(sql, ...values)[0]; }
  run(sql, ...values) { return this.sql.exec(sql, ...values).rowsWritten; }
  tx(work) { return this.storage.transactionSync(work); }

  async initialize(env) {
    if (!env.PASSWORD_PEPPER || env.PASSWORD_PEPPER.length < 24) throw new Error('PASSWORD_PEPPER is required');
    if (this.one('SELECT id FROM users LIMIT 1')) return;
    const seeds = [];
    for (const [role, email, name, secret] of seedAccounts) {
      const value = env[secret];
      if (!value || value.length < 12 || value.length > 128) throw new Error(secret + ' is required for initial seeding');
      seeds.push([role, email, name, await hashPassword(value, env.PASSWORD_PEPPER)]);
    }
    this.tx(() => {
      const ids = new Map();
      for (const [code, name, permissions] of systemRoles) {
        const id = crypto.randomUUID();
        this.run('INSERT INTO roles(id,code,name,isSystem) VALUES(?,?,?,1)', id, code, name);
        for (const permission of permissions) this.run('INSERT INTO role_permissions VALUES(?,?)', id, permission);
        ids.set(code, id);
      }
      const now = new Date().toISOString();
      for (const [role, email, name, hash] of seeds) {
        const id = crypto.randomUUID();
        this.run("INSERT INTO users VALUES(?,?,?,NULL,?,'active',?,?)", id, email, name, hash, now, now);
        this.run('INSERT INTO user_roles VALUES(?,?)', id, ids.get(role));
        this.audit('seed', null, 'user.seed', 'user', id);
      }
    });
  }

  actorPermissions(userId) {
    return this.all(`SELECT DISTINCT rp.code FROM user_roles ur JOIN role_permissions rp ON rp.roleId=ur.roleId
      WHERE ur.userId=? ORDER BY rp.code`, userId).map(row => row.code);
  }

  rolePermissions(roleId) {
    return this.all('SELECT code FROM role_permissions WHERE roleId=? ORDER BY code', roleId).map(row => row.code);
  }

  userRoles(userId) {
    return this.all(`SELECT r.id,r.code,r.name FROM roles r JOIN user_roles ur ON ur.roleId=r.id
      WHERE ur.userId=? ORDER BY r.code`, userId);
  }

  user(id) {
    const user = this.one(`SELECT ${publicFields} FROM users WHERE id=? AND status!='deleted'`, id);
    if (!user) reject(404, 'USER_NOT_FOUND', 'Không tìm thấy người dùng.');
    return user;
  }

  role(id) {
    const role = this.one(`SELECT r.*, (SELECT COUNT(*) FROM user_roles WHERE roleId=r.id) AS userCount,
      (SELECT COUNT(*) FROM role_permissions WHERE roleId=r.id) AS permissionCount FROM roles r WHERE r.id=?`, id);
    if (!role) reject(404, 'ROLE_NOT_FOUND', 'Không tìm thấy vai trò.');
    return { ...role, isSystem: Boolean(role.isSystem) };
  }

  profile(id) {
    return { ...this.user(id), roles: this.userRoles(id), effectivePermissions: this.actorPermissions(id) };
  }

  keepActiveAdmin(targetId) {
    const affected = this.one(`SELECT 1 FROM users u JOIN user_roles ur ON ur.userId=u.id
      JOIN roles r ON r.id=ur.roleId WHERE u.id=? AND u.status='active' AND r.code=?`, targetId, ADMIN);
    if (!affected) return;
    const remaining = this.one(`SELECT 1 FROM users u JOIN user_roles ur ON ur.userId=u.id
      JOIN roles r ON r.id=ur.roleId WHERE u.id!=? AND u.status='active' AND r.code=? LIMIT 1`, targetId, ADMIN);
    if (!remaining) reject(409, 'LAST_ACTIVE_ADMIN', 'Cần giữ ít nhất một quản trị viên tối cao đang hoạt động.');
  }

  audit(requestId, actorId, action, targetType, targetId, outcome = 'success') {
    this.run('INSERT INTO audit_logs VALUES(?,?,?,?,?,?,?,?)', crypto.randomUUID(), actorId, action,
      targetType, targetId, outcome, new Date().toISOString(), requestId);
  }

  rate(key, interval) {
    const now = Date.now();
    return this.one(`INSERT INTO rate_limits VALUES(?,1,?) ON CONFLICT(key) DO UPDATE SET
      count=CASE WHEN expiresAt<=? THEN 1 ELSE count+1 END,
      expiresAt=CASE WHEN expiresAt<=? THEN excluded.expiresAt ELSE expiresAt END RETURNING count,expiresAt`,
    key, now + interval, now, now);
  }

  prune() {
    const now = Date.now();
    this.run('DELETE FROM grants WHERE refreshExpiry<=?', now);
    this.run('DELETE FROM rate_limits WHERE expiresAt<=?', now);
  }
}
