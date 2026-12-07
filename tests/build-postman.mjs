import { writeFileSync } from 'node:fs';
import { accounts, setup, scenarios } from './scenarios.mjs';

const item = scenario => {
  const events = [];
  if (scenario === setup[0]) {
    events.push({ listen: 'prerequest', script: { exec: [
      'const run = pm.variables.replaceIn("{{$guid}}").slice(0, 8);',
      'pm.collectionVariables.set("run", run);',
      'pm.collectionVariables.set("sampleEmail", "user-" + run + "@iam.example");',
    ] } });
  }
  const assertions = [`pm.test("HTTP ${scenario.status}", () => pm.response.to.have.status(${scenario.status}));`];
  if (scenario.status !== 204) assertions.push('const payload = pm.response.json();');
  if (scenario.code) assertions.push(`pm.test("Mã lỗi", () => pm.expect(payload.error.code).to.eql("${scenario.code}"));`);
  if (scenario.save) assertions.push(`pm.collectionVariables.set("${scenario.save[0]}", payload.${scenario.save[1]});`);
  if (scenario.roles) {
    for (const [code, key] of Object.entries(scenario.roles)) {
      assertions.push(`pm.collectionVariables.set("${key}", payload.data.find(role => role.code === "${code}").id);`);
    }
  }
  if (scenario.assert) assertions.push('const vars = { memberRole: pm.variables.get("memberRole"), sampleEmail: pm.variables.get("sampleEmail") };',
    'const headers = pm.response.headers;', 'pm.test("Hợp đồng", () => pm.expect(' + scenario.assert + ').to.eql(true));');
  events.push({ listen: 'test', script: { exec: assertions } });
  const request = {
    method: scenario.method || 'GET',
    header: Object.entries(scenario.headers || {}).map(([key, value]) => ({ key, value })),
    url: '{{baseUrl}}' + scenario.path,
  };
  if (scenario.auth) request.header.push({ key: 'Authorization', value: 'Bearer {{' + scenario.auth + 'Token}}' });
  if (scenario.body || scenario.raw) {
    request.header.push({ key: 'Content-Type', value: 'application/json' });
    request.body = { mode: 'raw', raw: scenario.raw || JSON.stringify(scenario.body, null, 2), options: { raw: { language: 'json' } } };
  }
  return { name: scenario.name, request, event: events };
};
const result = {
  info: { name: 'IT4409 Ex3 Fullstack RBAC · T01–T24',
    schema: 'https://schema.getpostman.com/json/collection/v2.1.0/collection.json' },
  variable: [{ key: 'baseUrl', value: 'http://127.0.0.1:8794/api/v1' },
    ...Object.entries(accounts).map(([role, [, password]]) => ({ key: role + 'Password', value: password }))],
  item: [{ name: 'Chuẩn bị phiên và vai trò', item: setup.map(item) }, { name: 'T01–T24', item: scenarios.map(item) }],
};
writeFileSync('postman/rbac.postman_collection.json', JSON.stringify(result, null, 2) + '\n');
