import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { accounts, samplePassword, scenarios, setup } from './scenarios.mjs';

test('IAM Portal API', async t => {
  const remote = process.env.TEST_BASE_URL;
  const directory = remote ? null : await mkdtemp(join(tmpdir(), 'ex3-rbac-'));
  const base = (remote || 'http://127.0.0.1:8797/api/v1').replace(/\/$/, '');
  const origin = new URL(base).origin;
  const otherOrigin = process.env.TEST_CORS_ORIGIN || 'http://localhost:8798';
  const vars = { run: crypto.randomUUID().slice(0, 8) };
  vars.sampleEmail = 'user-' + vars.run + '@iam.example';
  for (const [key, [, localPassword]] of Object.entries(accounts)) {
    const configured = process.env[key.toUpperCase() + '_PASSWORD'];
    if (remote && !configured) throw new Error('Missing remote test secret: ' + key);
    vars[key + 'Password'] = configured || localPassword;
  }
  if (!remote) {
    const child = spawn(process.execPath, ['src/server.mjs'], {
      env: { ...process.env, PORT: '8797', DATABASE_PATH: join(directory, 'iam.sqlite'),
        PASSWORD_PEPPER: 'Test-Only-Pepper-B4MLN9Re5w', CORS_ORIGINS: otherOrigin,
        BROWSER_TOKEN_ORIGINS: 'https://pages.example',
        ...Object.fromEntries(Object.keys(accounts).map(key => [key.toUpperCase() + '_PASSWORD', vars[key + 'Password']])) },
      stdio: ['ignore', 'ignore', 'inherit'],
    });
    t.after(async () => {
      const closed = new Promise(resolve => child.once('close', resolve));
      if (child.exitCode === null && child.signalCode === null) { child.kill(); await closed; }
      await rm(directory, { recursive: true, force: true });
    });
  }
  for (let attempt = 0; ; attempt++) {
    const healthy = await fetch(base + '/health').then(response => response.ok).catch(() => false);
    if (healthy) break;
    if (attempt === 49) throw new Error('API không sẵn sàng: ' + base);
    await new Promise(resolve => setTimeout(resolve, 100));
  }

  const interpolate = value => value.replace(/{{(\w+)}}/g, (_, key) => vars[key] || '');
  async function send(path, { method = 'GET', body, raw, auth, headers = {} } = {}) {
    const options = { ...headers };
    if (auth) options.Authorization = 'Bearer ' + vars[auth + 'Token'];
    const payload = raw ?? (body === undefined ? undefined : interpolate(JSON.stringify(body)));
    if (payload !== undefined) options['Content-Type'] = 'application/json';
    const response = await fetch(base + interpolate(path), { method, headers: options, body: payload });
    return { status: response.status, headers: response.headers, payload: response.status === 204 ? null : await response.json() };
  }

  for (const scenario of [...setup, ...scenarios]) await t.test(scenario.name, async () => {
    const { status, headers, payload } = await send(scenario.path, scenario);
    assert.equal(status, scenario.status, JSON.stringify(payload));
    if (scenario.code) assert.equal(payload.error.code, scenario.code);
    if (scenario.save) {
      const [key, path] = scenario.save;
      vars[key] = path.split('.').reduce((ref, segment) => ref[segment], payload);
      assert.ok(vars[key]);
    }
    if (scenario.roles) for (const [code, key] of Object.entries(scenario.roles)) {
      vars[key] = payload.data.find(role => role.code === code).id;
    }
    if (scenario.assert) assert.ok(new Function('payload', 'headers', 'vars', 'return (' + scenario.assert + ')')(payload, headers, vars));
  });

  await t.test('CORS preflight và origin bị từ chối', async () => {
    const requested = { 'Access-Control-Request-Method': 'PATCH', 'Access-Control-Request-Headers': 'authorization,content-type' };
    const approved = await send('/users/{{managerId}}', { method: 'OPTIONS',
      headers: { Origin: remote && !process.env.TEST_CORS_ORIGIN ? origin : otherOrigin, ...requested } });
    assert.equal(approved.status, 204);
    assert.equal(approved.headers.get('access-control-allow-headers'), 'Authorization, Content-Type, X-IAM-Refresh');
    const rejected = await send('/users/{{managerId}}', { method: 'OPTIONS', headers: { Origin: 'https://example.org', ...requested } });
    assert.equal(rejected.status, 403);
    assert.equal(rejected.headers.get('access-control-allow-origin'), null);
  });

  await t.test('Hồ sơ thành viên và quyền kiểm toán', async () => {
    const profile = await send('/me', { auth: 'member' });
    assert.deepEqual(profile.payload.data.effectivePermissions, []);
    assert.equal((await send('/audit-logs?action=user.delete', { auth: 'auditor' })).status, 200);
    assert.equal((await send('/audit-logs', { auth: 'manager' })).status, 403);
  });

  if (!remote) await t.test('Frontend GitHub Pages tách origin làm mới và đăng xuất không cần cookie', async () => {
    const origin = { Origin: 'https://pages.example' };
    const body = { email: accounts.member[0], password: vars.memberPassword };
    const login = await send('/auth/tokens', { method: 'POST', headers: origin, body });
    assert.equal(login.status, 200);
    assert.equal(login.headers.get('set-cookie'), null);
    assert.ok(login.payload.data.refreshToken);
    const refresh = await send('/auth/token-refreshes', { method: 'POST',
      headers: { ...origin, 'X-IAM-Refresh': login.payload.data.refreshToken } });
    assert.equal(refresh.status, 200);
    assert.ok(refresh.payload.data.refreshToken !== login.payload.data.refreshToken);
    const logout = await send('/auth/grants/current', { method: 'DELETE',
      headers: { ...origin, 'X-IAM-Refresh': refresh.payload.data.refreshToken } });
    assert.equal(logout.status, 204);
    const revoked = await send('/me', { headers: { ...origin, Authorization: 'Bearer ' + refresh.payload.data.accessToken } });
    assert.equal(revoked.status, 401);
  });

  await t.test('Refresh luân phiên và phát hiện sử dụng lại', async () => {
    const [, localPassword] = accounts.member;
    const login = await send('/auth/tokens', { method: 'POST',
      body: { email: accounts.member[0], password: vars.memberPassword || localPassword } });
    assert.equal(login.status, 200);
    const cookie = login.headers.get('set-cookie').split(';')[0];
    const refresh = () => send('/auth/token-refreshes', { method: 'POST', headers: { Cookie: cookie } });
    const fresh = await refresh();
    assert.equal(fresh.status, 200);
    assert.equal((await refresh()).status, 401);
    const revoked = await send('/me', { headers: { Authorization: 'Bearer ' + fresh.payload.data.accessToken } });
    assert.equal(revoked.status, 401);
  });

  await t.test('Giới hạn lỗi đăng nhập và nhật ký', async () => {
    for (let attempt = 0; attempt < 6; attempt++) {
      const login = await send('/auth/tokens', { method: 'POST', body: { email: 'rate-{{run}}@iam.example', password: 'wrong' } });
      assert.equal(login.status, attempt === 5 ? 429 : 401);
      if (attempt === 5) assert.ok(Number(login.headers.get('retry-after')) > 0);
    }
    const audit = await send('/audit-logs?action=auth.login', { auth: 'auditor' });
    assert.equal(audit.status, 200);
    assert.ok(audit.payload.data.some(record => record.outcome === 'throttled'));
  });

  await t.test('Đổi mật khẩu và kết thúc grant cũ', async () => {
    const { payload } = await send('/users', { auth: 'admin', method: 'POST',
      body: { email: 'password-{{run}}@iam.example', fullName: 'Password test', password: samplePassword } });
    const login = await send('/auth/tokens', { method: 'POST', body: { email: 'password-{{run}}@iam.example', password: samplePassword } });
    vars.changeToken = login.payload.data.accessToken;
    assert.equal((await send('/me/password-changes', { auth: 'change', method: 'POST',
      body: { currentPassword: samplePassword, newPassword: samplePassword + 'Updated!' } })).status, 204);
    assert.equal((await send('/me', { auth: 'change' })).status, 401);
    await send('/users/' + payload.data.id, { method: 'DELETE', auth: 'admin' });
  });
});
