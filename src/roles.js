import { requireSubset } from './auth.js';
import { dateFilter, empty, json, pageOptions, query, readBody, reject, string, uuid } from './http.js';
import { permissions } from './policy.js';
import { change, list } from './users.js';

export function searchRoles({ db, url }) {
  const input = query(url, ['q', 'sort', 'page', 'limit']);
  const filters = input.q ? ["instr(lower(name || ' ' || code),lower(?))>0"] : [];
  const params = input.q ? [input.q.trim()] : [];
  const sort = input.sort || 'name';
  if (!['name', '-name', 'code', '-code'].includes(sort)) reject(400, 'INVALID_QUERY_PARAMETER', 'Cột sắp xếp không hợp lệ.');
  const result = list(db, `r.*, (SELECT COUNT(*) FROM user_roles WHERE roleId=r.id) AS userCount,
    (SELECT COUNT(*) FROM role_permissions WHERE roleId=r.id) AS permissionCount`,
  'roles r', filters, params, sort.replace(/^-/, '') + (sort.startsWith('-') ? ' DESC' : '') + ',id', pageOptions(input));
  result.data = result.data.map(role => ({ ...role, isSystem: Boolean(role.isSystem) }));
  return Response.json(result);
}

function roleFields(body) {
  const fields = {};
  if (Object.hasOwn(body, 'name')) fields.name = string(body.name, 'Tên vai trò', 100);
  if (Object.hasOwn(body, 'description')) {
    fields.description = body.description === null ? null : string(body.description, 'Mô tả', 500, 0);
  }
  return fields;
}

export async function createRole(context) {
  const { db, request, requestId } = context;
  const body = await readBody(request, ['code', 'name'], ['description']);
  const code = string(body.code, 'Mã vai trò', 50, 3).toUpperCase();
  if (!/^[A-Z][A-Z0-9_]+$/.test(code)) reject(400, 'INVALID_INPUT', 'Mã vai trò chỉ gồm chữ, số và dấu gạch dưới.');
  const { name, description = null } = roleFields(body);
  return change(context, actor => {
    if (db.one('SELECT 1 FROM roles WHERE code=?', code)) reject(409, 'ROLE_CODE_EXISTS', 'Mã vai trò đã tồn tại.');
    const id = crypto.randomUUID();
    db.run('INSERT INTO roles(id,code,name,description) VALUES(?,?,?,?)', id, code, name, description);
    db.audit(requestId, actor.id, 'role.create', 'role', id);
    return json(db.role(id), 201, { Location: '/api/v1/roles/' + id });
  });
}

export async function patchRole(context, roleId) {
  const { db, request, requestId } = context;
  const changes = roleFields(await readBody(request, [], ['name', 'description']));
  if (!Object.keys(changes).length) reject(400, 'INVALID_INPUT', 'Cần ít nhất một trường cập nhật.');
  return change(context, actor => {
    const role = db.role(roleId);
    db.run('UPDATE roles SET name=?,description=? WHERE id=?', changes.name ?? role.name,
      Object.hasOwn(changes, 'description') ? changes.description : role.description, roleId);
    db.audit(requestId, actor.id, 'role.update', 'role', roleId);
    return json(db.role(roleId));
  });
}

export async function replacePermissions(context, roleId) {
  const { db, request, requestId } = context;
  const { permissionCodes } = await readBody(request, ['permissionCodes']);
  if (!Array.isArray(permissionCodes) || permissionCodes.some(code => !permissions.includes(code))) {
    reject(400, 'PERMISSION_NOT_FOUND', 'Có quyền không thuộc danh mục.');
  }
  const codes = [...new Set(permissionCodes)].sort();
  return change(context, actor => {
    if (db.role(roleId).isSystem) reject(409, 'SYSTEM_ROLE_PROTECTED', 'Tập quyền mặc định được bảo vệ.');
    const previous = db.rolePermissions(roleId);
    requireSubset(actor, [...previous, ...codes]);
    if (codes.join(',') !== previous.join(',')) {
      db.run('DELETE FROM role_permissions WHERE roleId=?', roleId);
      for (const code of codes) db.run('INSERT INTO role_permissions VALUES(?,?)', roleId, code);
      db.audit(requestId, actor.id, 'role.permissions.replace', 'role', roleId);
    }
    return json(codes);
  });
}

export function deleteRole(context, roleId) {
  const { db, requestId } = context;
  return change(context, actor => {
    const role = db.role(roleId);
    if (role.isSystem) reject(409, 'SYSTEM_ROLE_PROTECTED', 'Không thể xóa vai trò hệ thống.');
    if (role.userCount) reject(409, 'ROLE_IN_USE', 'Vai trò đang được gán cho người dùng.');
    requireSubset(actor, db.rolePermissions(roleId));
    db.run('DELETE FROM roles WHERE id=?', roleId);
    db.audit(requestId, actor.id, 'role.delete', 'role', roleId);
    return empty();
  });
}

export function searchAudit({ db, url }) {
  const input = query(url, ['actorId', 'action', 'targetType', 'targetId', 'from', 'to', 'page', 'limit']);
  const filters = [];
  const params = [];
  for (const key of ['actorId', 'action', 'targetType', 'targetId']) {
    if (!input[key]) continue;
    filters.push(key + '=?');
    params.push(key === 'actorId' ? uuid(input[key]) : input[key]);
  }
  const start = input.from && dateFilter(input.from);
  const end = input.to && dateFilter(input.to);
  if (start && end && start >= end) reject(400, 'INVALID_QUERY_PARAMETER', 'Khoảng thời gian không hợp lệ.');
  if (start) { filters.push('occurredAt>=?'); params.push(start); }
  if (end) { filters.push('occurredAt<?'); params.push(end); }
  return Response.json(list(db, '*', 'audit_logs', filters, params, 'occurredAt DESC,id DESC', pageOptions(input, 50)));
}
