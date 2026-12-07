import { DurableObject } from 'cloudflare:workers';
import { authenticate, bearerHash, login, logout, rateLimited, refresh, requirePermission } from './auth.js';
import { empty, errorResponse, json, pageOptions, query, reject, uuid } from './http.js';
import { permissions } from './policy.js';
import { createRole, deleteRole, patchRole, replacePermissions, searchAudit, searchRoles } from './roles.js';
import { Store } from './store.js';
import { assignRole, changePassword, createUser, deleteUser, editProfile, patchUser, revokeRole, searchUsers, setStatus } from './users.js';

const methods = 'GET, POST, PATCH, PUT, DELETE, OPTIONS';
const allowedHeaders = new Set(['authorization', 'content-type']);
const routes = [
  ['GET', '/health', false, () => json({ status: 'ok' })],
  ['POST', '/auth/tokens', false, login],
  ['POST', '/auth/token-refreshes', false, refresh],
  ['DELETE', '/auth/grants/current', false, logout],
  ['GET', '/me', null, c => json(c.db.profile(c.actor.id))],
  ['PATCH', '/me', null, c => editProfile(c, c.actor.id, true)],
  ['POST', '/me/password-changes', null, changePassword],
  ['GET', '/users', 'users.read', searchUsers],
  ['POST', '/users', 'users.create', createUser],
  ['GET', '/users/:user', 'users.read', (c, user) => json(c.db.profile(user))],
  ['PATCH', '/users/:user', 'users.update', patchUser],
  ['PATCH', '/users/:user/status', 'users.lock', setStatus],
  ['DELETE', '/users/:user', 'users.delete', deleteUser],
  ['GET', '/users/:user/roles', 'user_roles.read', (c, user) => {
    c.db.user(user);
    return json(c.db.userRoles(user));
  }],
  ['PUT', '/users/:user/roles/:role', 'user_roles.assign', assignRole],
  ['DELETE', '/users/:user/roles/:role', 'user_roles.revoke', revokeRole],
  ['GET', '/users/:user/permissions', 'user_permissions.read', (c, user) => {
    c.db.user(user);
    return json(c.db.actorPermissions(user));
  }],
  ['GET', '/roles', 'roles.read', searchRoles],
  ['POST', '/roles', 'roles.create', createRole],
  ['GET', '/roles/:role', 'roles.read', (c, role) => json(c.db.role(role))],
  ['PATCH', '/roles/:role', 'roles.update', patchRole],
  ['DELETE', '/roles/:role', 'roles.delete', deleteRole],
  ['GET', '/roles/:role/permissions', 'role_permissions.read', (c, role) => {
    c.db.role(role);
    return json(c.db.rolePermissions(role));
  }],
  ['PUT', '/roles/:role/permissions', 'role_permissions.update', replacePermissions],
  ['GET', '/roles/:role/users', 'role_users.read', (c, role) => {
    c.db.role(role);
    return searchUsers(c, role);
  }],
  ['GET', '/permissions', 'permissions.read', c => {
    const input = query(c.url, ['q', 'page', 'limit']);
    const list = permissions.filter(code => !input.q || code.includes(input.q.toLowerCase()));
    const { page, limit, offset } = pageOptions(input, 100);
    const data = list.slice(offset, offset + limit);
    return Response.json({ data, meta: { page, limit, total: list.length, totalPages: Math.ceil(list.length / limit),
      hasMore: offset + data.length < list.length } });
  }],
  ['GET', '/audit-logs', 'audit_logs.read', searchAudit],
].map(([method, path, permission, handler]) => ({
  method, permission, handler, matcher: new RegExp('^/api/v1' + path.replace(/:\w+/g, '([^/]+)') + '$'),
}));

function cors(request, url, env) {
  const origin = request.headers.get('Origin');
  const accepted = [url.origin, ...(env.CORS_ORIGINS || '').split(',').map(value => value.trim()).filter(Boolean)];
  return { origin, allowed: origin && accepted.includes(origin) };
}

function preflight(request, allowed, candidates) {
  const method = request.headers.get('Access-Control-Request-Method');
  const headers = (request.headers.get('Access-Control-Request-Headers') || '').toLowerCase().split(',')
    .map(header => header.trim()).filter(Boolean);
  if (!allowed || !candidates.some(candidate => candidate.method === method) ||
      headers.some(header => !allowedHeaders.has(header))) {
    reject(403, 'CORS_DENIED', 'Preflight không được phép.');
  }
  return empty(204, {
    'Access-Control-Allow-Methods': methods,
    'Access-Control-Allow-Headers': 'Authorization, Content-Type',
    'Access-Control-Max-Age': '600',
  });
}

export class Iam extends DurableObject {
  constructor(state, env) {
    super(state, env);
    this.db = new Store(state.storage);
    this.nextPrune = 0;
    state.blockConcurrencyWhile(() => this.db.initialize(env));
  }

  async fetch(request) {
    const requestId = crypto.randomUUID();
    const url = new URL(request.url);
    const { origin, allowed } = cors(request, url, this.env);
    let response;
    try {
      if (origin && !allowed) reject(403, 'CORS_DENIED', 'Origin không được phép.');
      const candidates = routes.filter(route => route.matcher.test(url.pathname));
      if (!candidates.length) reject(404, 'NOT_FOUND', 'Không tìm thấy endpoint.');
      if (request.method === 'OPTIONS') {
        response = preflight(request, allowed, candidates);
      } else {
        response = await this.dispatch(request, url, candidates, requestId);
      }
    } catch (error) {
      response = errorResponse(error, requestId);
    }
    response.headers.set('Cache-Control', 'no-store');
    response.headers.set('X-Request-Id', requestId);
    response.headers.set('X-Content-Type-Options', 'nosniff');
    response.headers.set('Vary', request.method === 'OPTIONS'
      ? 'Origin, Access-Control-Request-Method, Access-Control-Request-Headers' : 'Origin');
    if (allowed) {
      response.headers.set('Access-Control-Allow-Origin', origin);
      response.headers.set('Access-Control-Allow-Credentials', 'true');
      response.headers.set('Access-Control-Expose-Headers', 'Location, Retry-After, X-Request-Id');
    }
    return response;
  }

  async dispatch(request, url, candidates, requestId) {
    const route = candidates.find(candidate => candidate.method === request.method);
    if (!route) {
      reject(405, 'METHOD_NOT_ALLOWED', 'Phương thức không được hỗ trợ.',
        { Allow: [...candidates.map(candidate => candidate.method), 'OPTIONS'].join(', ') });
    }
    if (Date.now() >= this.nextPrune) {
      this.db.prune();
      this.nextPrune = Date.now() + 60000;
    }
    const ip = request.headers.get('CF-Connecting-IP') || 'local';
    const raw = this.db.rate('ip:' + ip, 60000);
    if (raw.count > 240) {
      if (route.handler === login) this.db.audit(requestId, null, 'auth.login', 'grant', null, 'throttled');
      rateLimited(raw.expiresAt);
    }
    const context = { db: this.db, request, url, env: this.env, requestId, permission: route.permission };
    if (route.permission !== false) {
      context.accessHash = await bearerHash(request);
      context.actor = authenticate(this.db, context.accessHash);
      const user = this.db.rate('user:' + context.actor.id, 60000);
      if (user.count > 180) rateLimited(user.expiresAt);
      requirePermission(context.actor, route.permission);
    }
    const args = route.matcher.exec(url.pathname).slice(1).map(uuid);
    try {
      return await route.handler(context, ...args);
    } catch (error) {
      if (route.handler === login && [400, 413, 415].includes(error.status)) {
        this.db.audit(requestId, null, 'auth.login', 'grant', null, 'invalid_request');
      }
      throw error;
    }
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith('/api/')) return env.ASSETS.fetch(request);
    if (url.protocol !== 'https:' && !['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)) {
      return Response.redirect(url.href.replace(/^http:/, 'https:'), 308);
    }
    try {
      return await env.IAM.getByName('iam-primary').fetch(request);
    } catch (error) {
      console.error('IAM storage unavailable', error);
      const requestId = crypto.randomUUID();
      return Response.json({ error: { code: 'SERVICE_UNAVAILABLE', message: 'Dịch vụ tạm thời không khả dụng.',
        details: [], requestId } }, { status: 503, headers: { 'Cache-Control': 'no-store', 'X-Request-Id': requestId } });
    }
  },
};
