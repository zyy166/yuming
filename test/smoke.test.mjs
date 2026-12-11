import test from 'node:test';
import assert from 'node:assert/strict';
import worker from '../src/worker.js';

class MockKV {
  constructor() { this.map = new Map(); }
  async get(key) { return this.map.has(key) ? this.map.get(key) : null; }
  async put(key, value) { this.map.set(key, value); }
  async delete(key) { this.map.delete(key); }
}

function makeEnv(extra = {}) {
  return { DOMAIN_MONITOR: new MockKV(), TOKEN: 'secret', TIMEZONE: 'Asia/Shanghai', ...extra };
}

function request(path, options = {}, env) {
  return worker.fetch(new Request('https://example.com' + path, options), env);
}

async function login(env) {
  const response = await request('/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: 'secret' })
  }, env);
  const data = await response.json();
  return {
    cookie: response.headers.get('Set-Cookie').split(';')[0],
    csrf: data.csrfToken
  };
}

test('未配置 TOKEN 时禁止登录', async () => {
  const env = makeEnv({ TOKEN: '' });
  const response = await request('/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: 'domain' })
  }, env);
  assert.equal(response.status, 503);
});

test('登录后可以创建、续期并导出域名', async () => {
  const env = makeEnv();
  const { cookie, csrf } = await login(env);
  const headers = { 'Content-Type': 'application/json', Cookie: cookie, 'X-CSRF-Token': csrf };

  const dashboard = await request('/dashboard', { headers: { Cookie: cookie } }, env);
  assert.equal(dashboard.status, 200);
  const html = await dashboard.text();
  assert.match(html, /name="csrf-token"/);
  // 模板字符串中的正则必须保留反斜杠，否则前端日期计算会得到 NaN
  assert.ok(html.includes('const match = /^(\\d{4})-(\\d{2})-(\\d{2})/'));
  assert.ok(!html.includes('const match = /^(d{4})-(d{2})-(d{2})/'));

  const create = await request('/api/domains', {
    method: 'POST',
    headers,
    body: JSON.stringify({
      name: 'example.com',
      registrationDate: '2024-01-01',
      expiryDate: '2027-01-01',
      renewLink: 'javascript:alert(1)',
      noteColor: 'x" onmouseover="alert(1)'
    })
  }, env);
  assert.equal(create.status, 201);
  const domain = await create.json();
  assert.equal(domain.renewLink, '');
  assert.equal(domain.noteColor, '');

  const renewed = await request('/api/domains/' + domain.id + '/renew', {
    method: 'POST',
    headers,
    body: JSON.stringify({ value: 1, unit: 'year', newExpiryDate: '2028-01-01' })
  }, env);
  assert.equal(renewed.status, 200);
  assert.equal((await renewed.json()).expiryDate, '2028-01-01');

  const exported = await (await request('/api/export', { headers: { Cookie: cookie } }, env)).json();
  assert.equal(exported.data.telegramConfig.botToken, undefined);
});

test('导入时重写分类 ID', async () => {
  const env = makeEnv();
  const { cookie, csrf } = await login(env);
  const headers = { 'Content-Type': 'application/json', Cookie: cookie, 'X-CSRF-Token': csrf };
  const response = await request('/api/import', {
    method: 'POST',
    headers,
    body: JSON.stringify({
      data: {
        categories: [{ id: 'oldcat', name: '测试分类' }],
        domains: [{ name: 'imported.com', registrationDate: '2025-01-01', expiryDate: '2026-12-31', categoryId: 'oldcat' }]
      }
    })
  }, env);
  assert.equal(response.status, 200);
  const categories = await (await request('/api/categories', { headers: { Cookie: cookie } }, env)).json();
  const category = categories.find(item => item.name === '测试分类');
  const domains = await (await request('/api/domains', { headers: { Cookie: cookie } }, env)).json();
  assert.equal(domains[0].categoryId, category.id);
});

test('同一提醒级别只发送一次', async () => {
  const env = makeEnv({ TG_TOKEN: '123:abc', TG_ID: '999' });
  const { cookie, csrf } = await login(env);
  const headers = { 'Content-Type': 'application/json', Cookie: cookie, 'X-CSRF-Token': csrf };
  await request('/api/domains', {
    method: 'POST',
    headers,
    body: JSON.stringify({
      name: 'soon.com',
      registrationDate: '2024-01-01',
      expiryDate: new Date(Date.now() + 10 * 86400000).toISOString().slice(0, 10)
    })
  }, env);
  await request('/api/telegram/config', {
    method: 'POST',
    headers,
    body: JSON.stringify({ enabled: true, chatId: '', notifyDays: 30, summaryReportEnabled: false })
  }, env);

  let calls = 0;
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => {
    calls++;
    return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'Content-Type': 'application/json' } });
  };
  try {
    for (let i = 0; i < 2; i++) {
      const waits = [];
      await worker.scheduled({}, env, { waitUntil: promise => waits.push(promise) });
      await Promise.all(waits);
    }
  } finally {
    globalThis.fetch = originalFetch;
  }
  assert.equal(calls, 1);
});

test('静默时段跳过并在结束后补发', async () => {
  const env = makeEnv({ TG_TOKEN: '123:abc', TG_ID: '999' });
  const { cookie, csrf } = await login(env);
  const headers = { 'Content-Type': 'application/json', Cookie: cookie, 'X-CSRF-Token': csrf };
  await request('/api/domains', {
    method: 'POST',
    headers,
    body: JSON.stringify({
      name: 'quiet.com',
      registrationDate: '2024-01-01',
      expiryDate: new Date(Date.now() + 10 * 86400000).toISOString().slice(0, 10)
    })
  }, env);

  const parts = new Intl.DateTimeFormat('en-US', {
    timeZone: 'Asia/Shanghai', hour: '2-digit', minute: '2-digit', hourCycle: 'h23'
  }).formatToParts(new Date());
  const hour = Number(parts.find(part => part.type === 'hour').value) % 24;
  const minute = Number(parts.find(part => part.type === 'minute').value);
  const start = String(hour).padStart(2, '0') + ':' + String(minute).padStart(2, '0');
  const endHour = String((hour + 2) % 24).padStart(2, '0');
  const end = endHour + ':' + String(minute).padStart(2, '0');

  await request('/api/telegram/config', {
    method: 'POST',
    headers,
    body: JSON.stringify({
      enabled: true, chatId: '', notifyDays: 30, summaryReportEnabled: false,
      quietHoursEnabled: true, quietHoursStart: start, quietHoursEnd: end
    })
  }, env);

  let calls = 0;
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => {
    calls++;
    return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'Content-Type': 'application/json' } });
  };
  try {
    let waits = [];
    await worker.scheduled({}, env, { waitUntil: promise => waits.push(promise) });
    await Promise.all(waits);
    assert.equal(calls, 0);
    assert.ok(await env.DOMAIN_MONITOR.get('pending_notification'));

    await request('/api/telegram/config', {
      method: 'POST',
      headers,
      body: JSON.stringify({ enabled: true, chatId: '', notifyDays: 30, summaryReportEnabled: false, quietHoursEnabled: false })
    }, env);

    waits = [];
    await worker.scheduled({}, env, { waitUntil: promise => waits.push(promise) });
    await Promise.all(waits);
    assert.equal(calls, 1);
  } finally {
    globalThis.fetch = originalFetch;
  }
});
