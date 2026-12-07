import { authenticate, requirePermission, requireSubset } from './auth.js';
import { hashPassword, verifyPassword } from './crypto.js';
import { dateFilter, email, empty, json, pageOptions, password, query, readBody, reject, string, uuid } from './http.js';
import { ADMIN, MEMBER } from './policy.js';
import { publicFields } from './store.js';

export function change(context, execute) {
  const { db, accessHash, permission } = context;
  return db.tx(() => {
    const actor = authenticate(db, accessHash);
    requirePermission(actor, permission);
    return execute(actor);
  });
}

export function list(db, columns, table, filters, params, order, pagination) {
  const where = filters.length ? ' WHERE ' + filters.join(' AND ') : '';
  const from = ' FROM ' + table + where;
  const { page, limit, offset } = pagination;
  const total = db.one('SELECT COUNT(*) AS total' + from, ...params).total;
  const data = db.all('SELECT ' + columns + from + ' ORDER BY ' + order + ' LIMIT ? OFFSET ?', ...params, limit, offset);
  return { data, meta: { page, limit, total, totalPages: Math.ceil(total / limit), hasMore: offset + data.length < total } };
}

export function searchUsers({ db, url }, attachedRole) {
  const input = query(url, ['q', 'status', 'roleId', 'createdFrom', 'createdTo', 'sort', 'page', 'limit']);
  const filters = ["status!='deleted'"];
  const params = [];
  if (input.q) {
    filters.push('(instr(lower(fullName),lower(?))>0 OR instr(email,lower(?))>0)');
    params.push(input.q.trim(), input.q.trim());
  }
  if (input.status) {
    if (!['active', 'locked'].includes(input.status)) reject(400, 'INVALID_QUERY_PARAMETER', 'Trạng thái không hợp lệ.');
    filters.push('status=?');
    params.push(input.status);
  }
  for (const roleId of new Set([attachedRole, input.roleId].filter(Boolean))) {
    filters.push('id IN (SELECT userId FROM user_roles WHERE roleId=?)');
    params.push(uuid(roleId));
  }
  const start = input.createdFrom && dateFilter(input.createdFrom);
  const end = input.createdTo && dateFilter(input.createdTo);
  if (start && end && start >= end) reject(400, 'INVALID_QUERY_PARAMETER', 'Khoảng ngày không hợp lệ.');
  if (start) { filters.push('createdAt>=?'); params.push(start); }
  if (end) { filters.push('createdAt<?'); params.push(end); }
  const sort = input.sort || '-createdAt';
  const field = sort.replace(/^-/, '');
  if (!['createdAt', 'fullName', 'email'].includes(field)) reject(400, 'INVALID_QUERY_PARAMETER', 'Cột sắp xếp không hợp lệ.');
  const order = field + (sort.startsWith('-') ? ' DESC' : ' ASC') + ',id';
  const result = list(db, publicFields, 'users', filters, params, order, pageOptions(input));
  for (const user of result.data) user.roles = db.userRoles(user.id);
  return Response.json(result);
}

function profileInputs(body, allowEmail = false) {
  const updates = {};
  if (Object.hasOwn(body, 'fullName')) updates.fullName = string(body.fullName, 'Họ tên', 100, 2);
  if (Object.hasOwn(body, 'phone')) {
    if (body.phone !== null && (typeof body.phone !== 'string' || !/^[+]?\d[\d .()-]{5,19}$/.test(body.phone.trim()))) {
      reject(400, 'INVALID_INPUT', 'Số điện thoại không hợp lệ.');
    }
    updates.phone = body.phone?.trim() ?? null;
  }
  if (allowEmail && Object.hasOwn(body, 'email')) updates.email = email(body.email);
  if (!Object.keys(updates).length) reject(400, 'INVALID_INPUT', 'Cần ít nhất một trường cập nhật.');
  return updates;
}

function emailAvailable(db, value, except = '') {
  if (db.one('SELECT 1 FROM users WHERE email=? AND id!=?', value, except)) {
    reject(409, 'EMAIL_ALREADY_EXISTS', 'Email đã được sử dụng.');
  }
}

function forbidSelf(actor, id) {
  if (actor.id === id) reject(403, 'SELF_ACTION_FORBIDDEN', 'Không thể thực hiện thao tác này với tài khoản của mình.');
}

function protectTarget(db, actor, userId) {
  if (actor.id !== userId) requireSubset(actor, db.actorPermissions(userId));
}

export async function createUser(context) {
  const { db, env, request, requestId } = context;
  const body = await readBody(request, ['email', 'fullName', 'password'], ['phone', 'roleIds']);
  const value = email(body.email);
  const { fullName, phone = null } = profileInputs(body);
  const secret = password(body.password);
  if (body.roleIds !== undefined && (!Array.isArray(body.roleIds) || body.roleIds.length > 30)) {
    reject(400, 'INVALID_INPUT', 'Danh sách vai trò không hợp lệ.');
  }
  const roleIds = (body.roleIds || []).map(uuid);
  const hash = await hashPassword(secret, env.PASSWORD_PEPPER);
  return change(context, actor => {
    emailAvailable(db, value);
    const defaults = db.one('SELECT id FROM roles WHERE code=?', MEMBER);
    const roles = [...new Set([defaults.id, ...roleIds])];
    for (const id of roles) {
      db.role(id);
      requireSubset(actor, db.rolePermissions(id));
    }
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    db.run("INSERT INTO users VALUES(?,?,?,?,?,'active',?,?)", id, value, fullName, phone, hash, now, now);
    for (const role of roles) db.run('INSERT INTO user_roles VALUES(?,?)', id, role);
    db.audit(requestId, actor.id, 'user.create', 'user', id);
    return json(db.profile(id), 201, { Location: '/api/v1/users/' + id });
  });
}

export async function editProfile(context, userId, own = false) {
  const { db, request, requestId } = context;
  const changes = profileInputs(await readBody(request, [], own ? ['fullName', 'phone'] : ['fullName', 'phone', 'email', 'status']), !own);
  return updateUser(context, userId, changes);
}

export async function patchUser(context, userId) {
  const changes = await readBody(context.request, [], ['fullName', 'phone', 'email', 'status']);
  if (Object.hasOwn(changes, 'status')) {
    if (Object.keys(changes).length !== 1) reject(400, 'INVALID_INPUT', 'Cập nhật trạng thái bằng yêu cầu riêng.');
    return updateStatus(context, userId, changes.status);
  }
  return updateUser(context, userId, profileInputs(changes, true));
}

function updateUser(context, userId, changes) {
  const { db, requestId } = context;
  return change(context, actor => {
    db.user(userId);
    protectTarget(db, actor, userId);
    if (changes.email) emailAvailable(db, changes.email, userId);
    const keys = Object.keys(changes);
    db.run('UPDATE users SET ' + keys.map(key => key + '=?').join(',') + ',updatedAt=? WHERE id=?',
      ...Object.values(changes), new Date().toISOString(), userId);
    db.audit(requestId, actor.id, 'user.update', 'user', userId);
    return json(db.profile(userId));
  });
}

export async function setStatus(context, userId) {
  const { status } = await readBody(context.request, ['status']);
  return updateStatus(context, userId, status);
}

function updateStatus(context, userId, status) {
  const { db, requestId } = context;
  if (!['active', 'locked'].includes(status)) reject(400, 'INVALID_INPUT', 'Trạng thái không hợp lệ.');
  return change(context, actor => {
    requirePermission(actor, 'users.lock');
    const target = db.user(userId);
    if (status === 'locked') forbidSelf(actor, userId);
    if (target.status === status) return json(db.profile(userId));
    if (status === 'locked') db.keepActiveAdmin(userId);
    protectTarget(db, actor, userId);
    db.run('UPDATE users SET status=?,updatedAt=? WHERE id=?', status, new Date().toISOString(), userId);
    if (status === 'locked') db.run('DELETE FROM grants WHERE userId=?', userId);
    db.audit(requestId, actor.id, 'user.' + status, 'user', userId);
    return json(db.profile(userId));
  });
}

export function deleteUser(context, userId) {
  const { db, requestId } = context;
  return change(context, actor => {
    db.user(userId);
    forbidSelf(actor, userId);
    db.keepActiveAdmin(userId);
    protectTarget(db, actor, userId);
    db.run("UPDATE users SET status='deleted',updatedAt=? WHERE id=?", new Date().toISOString(), userId);
    db.run('DELETE FROM user_roles WHERE userId=?', userId);
    db.run('DELETE FROM grants WHERE userId=?', userId);
    db.audit(requestId, actor.id, 'user.delete', 'user', userId);
    return empty();
  });
}

export function assignRole(context, userId, roleId) {
  const { db, requestId } = context;
  return change(context, actor => {
    db.user(userId);
    db.role(roleId);
    requireSubset(actor, db.rolePermissions(roleId));
    const inserted = db.run('INSERT OR IGNORE INTO user_roles VALUES(?,?)', userId, roleId);
    if (inserted) db.audit(requestId, actor.id, 'user.role.assign', 'user_role', userId + '/' + roleId);
    return empty();
  });
}

export function revokeRole(context, userId, roleId) {
  const { db, requestId } = context;
  return change(context, actor => {
    db.user(userId);
    forbidSelf(actor, userId);
    const role = db.role(roleId);
    if (role.code === ADMIN && db.one('SELECT 1 FROM user_roles WHERE userId=? AND roleId=?', userId, roleId)) {
      db.keepActiveAdmin(userId);
    }
    requireSubset(actor, db.rolePermissions(roleId));
    const removed = db.run('DELETE FROM user_roles WHERE userId=? AND roleId=?', userId, roleId);
    if (removed) db.audit(requestId, actor.id, 'user.role.revoke', 'user_role', userId + '/' + roleId);
    return empty();
  });
}

export async function changePassword(context) {
  const { db, env, request, requestId, actor } = context;
  const { currentPassword, newPassword } = await readBody(request, ['currentPassword', 'newPassword']);
  const existing = db.one('SELECT passwordHash FROM users WHERE id=?', actor.id).passwordHash;
  if (typeof currentPassword !== 'string' || currentPassword.length > 128 ||
      !await verifyPassword(currentPassword, existing, env.PASSWORD_PEPPER)) {
    reject(403, 'INVALID_CURRENT_PASSWORD', 'Mật khẩu hiện tại không đúng.');
  }
  const hash = await hashPassword(password(newPassword), env.PASSWORD_PEPPER);
  return change(context, fresh => {
    const written = db.run('UPDATE users SET passwordHash=?,updatedAt=? WHERE id=? AND passwordHash=?',
      hash, new Date().toISOString(), fresh.id, existing);
    if (!written) reject(409, 'PASSWORD_CHANGED', 'Mật khẩu đã thay đổi. Hãy đăng nhập lại.');
    db.run('DELETE FROM grants WHERE userId=?', fresh.id);
    db.audit(requestId, fresh.id, 'user.password.change', 'user', fresh.id);
    return empty();
  });
}
