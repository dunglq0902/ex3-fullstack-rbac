let accessToken;
let refreshing;
let onExpired = () => {};

export function expired(callback) {
  onExpired = callback;
}

async function request(path, { method = 'GET', body, authenticated = true, retry = true } = {}) {
  const headers = new Headers();
  if (body !== undefined) headers.set('Content-Type', 'application/json');
  if (authenticated && accessToken) headers.set('Authorization', 'Bearer ' + accessToken);
  const response = await fetch('./api/v1' + path, {
    method, headers, credentials: 'same-origin', body: body === undefined ? undefined : JSON.stringify(body),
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
}

export function refresh() {
  if (!refreshing) {
    refreshing = request('/auth/token-refreshes', { method: 'POST', authenticated: false })
      .then(({ data }) => { accessToken = data.accessToken; return true; })
      .catch(() => { accessToken = undefined; return false; })
      .finally(() => { refreshing = undefined; });
  }
  return refreshing;
}

export async function signOut() {
  try {
    await request('/auth/grants/current', { method: 'DELETE', authenticated: false });
  } catch (error) {
    if (error.status !== 401) throw error;
  }
  accessToken = undefined;
}
