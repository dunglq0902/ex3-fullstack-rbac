let accessToken;
let refreshToken;
let refreshing;
let onExpired = () => {};
const configured = document.querySelector('meta[name="iam-api"]')?.content;
const endpoint = new URL(configured || './api/v1', location.href);
const separate = endpoint.origin !== location.origin;

export function expired(callback) {
  onExpired = callback;
}

async function request(path, { method = 'GET', body, authenticated = true, retry = true, withRefresh = false } = {}) {
  const headers = new Headers();
  if (body !== undefined) headers.set('Content-Type', 'application/json');
  if (authenticated && accessToken) headers.set('Authorization', 'Bearer ' + accessToken);
  if (separate && withRefresh && refreshToken) headers.set('X-IAM-Refresh', refreshToken);
  const response = await fetch(endpoint.href + path, {
    method, headers, credentials: separate ? 'omit' : 'same-origin', body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (response.status === 401 && authenticated && retry) {
    if (await refresh()) return request(path, { method, body, authenticated, retry: false });
    onExpired();
  }
  const payload = response.status === 204 ? null : await response.json().catch(() => null);
  if (!response.ok) {
    throw Object.assign(new Error(payload?.error?.message || 'Không thể hoàn thành yêu cầu.'), {
      status: response.status, code: payload?.error?.code, requestId: payload?.error?.requestId,
    });
  }
  return payload;
}

export function api(path, method = 'GET', body) {
  return request(path, { method, body });
}

export async function signIn(body) {
  const { data } = await request('/auth/tokens', { method: 'POST', body, authenticated: false });
  accessToken = data.accessToken;
  refreshToken = data.refreshToken;
}

export function refresh() {
  if (separate && !refreshToken) return Promise.resolve(false);
  if (!refreshing) {
    refreshing = request('/auth/token-refreshes', { method: 'POST', authenticated: false, withRefresh: true })
      .then(({ data }) => { accessToken = data.accessToken; refreshToken = data.refreshToken; return true; })
      .catch(() => { accessToken = undefined; refreshToken = undefined; return false; })
      .finally(() => { refreshing = undefined; });
  }
  return refreshing;
}

export async function signOut() {
  try {
    await request('/auth/grants/current', { method: 'DELETE', authenticated: false, withRefresh: true });
  } catch (error) {
    if (error.status !== 401) throw error;
  }
  accessToken = undefined;
  refreshToken = undefined;
}
