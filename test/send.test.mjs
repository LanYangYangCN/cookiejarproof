import test from 'node:test';
import assert from 'node:assert/strict';
import { SEND, createJar, decideSend, selectCookies } from '../src/jar.mjs';

const NOW = Date.UTC(2026, 2, 1, 8, 0, 0);

const mk = (over = {}) => ({
  name: 'sid',
  value: 'v',
  domain: 'app.example.com',
  hostOnly: true,
  path: '/',
  secure: false,
  httpOnly: false,
  sameSite: null,
  partitioned: false,
  expiresAt: null,
  expiryUnknown: false,
  immediateDelete: false,
  seq: 1,
  createdAt: NOW,
  storedAt: 0,
  raw: '',
  ...over,
});

const req = (over = {}) => ({
  host: 'app.example.com',
  path: '/',
  secure: true,
  method: 'GET',
  site: 'same-origin',
  mode: null,
  nowMs: NOW,
  ...over,
});

function jarOf(...cookies) {
  const jar = createJar();
  jar.cookies.push(...cookies);
  return jar;
}

test('排序：路径长的在前，同长按创建序号', () => {
  const jar = jarOf(mk({ path: '/', seq: 1, value: 'root' }), mk({ path: '/api', seq: 2, value: 'api' }));
  const sel = selectCookies(jar, req({ path: '/api/me' }));
  assert.equal(sel.header, 'sid=api; sid=root');
});

test('排序：同路径时创建早的在前（替换不改变顺序）', () => {
  const jar = jarOf(mk({ seq: 2, value: 'late' }), mk({ seq: 1, value: 'early' }));
  const sel = selectCookies(jar, req());
  assert.equal(sel.header, 'sid=early; sid=late');
});

test('过期的不进候选（排序前就剔除）', () => {
  const jar = jarOf(mk({ expiresAt: NOW - 1, value: 'dead' }), mk({ seq: 2, value: 'live' }));
  const sel = selectCookies(jar, req());
  assert.equal(sel.header, 'sid=live');
});

test('Secure 遇到非安全上下文 → CJ033', () => {
  const sel = selectCookies(jarOf(mk({ secure: true })), req({ secure: false }));
  assert.equal(sel.items[0].decision, SEND.BLOCKED);
  assert.equal(sel.items[0].code, 'CJ033');
});

test('SameSite=None 总是放行（跨站也是）', () => {
  const sel = selectCookies(jarOf(mk({ sameSite: 'none', secure: true })), req({ site: 'cross-site', method: 'POST' }));
  assert.equal(sel.items[0].decision, SEND.SENT);
});

test('SameSite=Strict：同站放行，跨站拦截', () => {
  const c = mk({ sameSite: 'strict' });
  assert.equal(decideSend(c, req({ site: 'same-origin' })).decision, SEND.SENT);
  assert.equal(decideSend(c, req({ site: 'same-site' })).decision, SEND.SENT);
  const blocked = decideSend(c, req({ site: 'cross-site' }));
  assert.equal(blocked.decision, SEND.BLOCKED);
  assert.equal(blocked.code, 'CJ032');
});

test('SameSite=Lax：跨站非安全方法一律拦截', () => {
  const c = mk({ sameSite: 'lax' });
  const r = decideSend(c, req({ site: 'cross-site', method: 'POST' }));
  assert.equal(r.decision, SEND.BLOCKED);
  assert.equal(r.code, 'CJ032');
});

test('SameSite=Lax：跨站 GET 要看是不是顶层导航', () => {
  const c = mk({ sameSite: 'lax' });
  assert.equal(decideSend(c, req({ site: 'cross-site', method: 'GET', mode: 'navigate' })).decision, SEND.SENT);
  assert.equal(decideSend(c, req({ site: 'cross-site', method: 'GET', mode: 'cors' })).decision, SEND.BLOCKED);
  const unknown = decideSend(c, req({ site: 'cross-site', method: 'GET', mode: null }));
  assert.equal(unknown.decision, SEND.UNKNOWN);
  assert.equal(unknown.code, 'CJ040');
});

test('SameSite=Lax：直接导航（site=none）放行 GET，拦 POST', () => {
  const c = mk({ sameSite: 'lax' });
  assert.equal(decideSend(c, req({ site: 'none', method: 'GET' })).decision, SEND.SENT);
  assert.equal(decideSend(c, req({ site: 'none', method: 'POST' })).decision, SEND.BLOCKED);
});

test('站点上下文缺失 → 弃权，不许猜成同站', () => {
  const r = decideSend(mk({ sameSite: 'lax' }), req({ site: null }));
  assert.equal(r.decision, SEND.UNKNOWN);
  assert.equal(r.code, 'CJ040');
});

test('过期时间未知的 cookie 一律弃权', () => {
  const r = decideSend(mk({ expiryUnknown: true }), req());
  assert.equal(r.decision, SEND.UNKNOWN);
  assert.equal(r.code, 'CJ041');
});

test('有绝对过期时间但没有时钟 → 弃权', () => {
  const r = decideSend(mk({ expiresAt: NOW + 1000 }), req({ nowMs: null }));
  assert.equal(r.decision, SEND.UNKNOWN);
  assert.equal(r.code, 'CJ041');
});

test('域名不匹配或路径不匹配的 cookie 不进候选', () => {
  const jar = jarOf(mk({ domain: 'other.com', hostOnly: true }), mk({ path: '/admin' }));
  const sel = selectCookies(jar, req({ path: '/api/me' }));
  assert.equal(sel.items.length, 0);
  assert.equal(sel.header, '');
});

test('域 cookie 会发到子域，host-only 不会', () => {
  const jar = jarOf(mk({ domain: 'example.com', hostOnly: false, value: 'parent' }), mk({ domain: 'app.example.com', hostOnly: true, seq: 2, value: 'child' }));
  const sel = selectCookies(jar, req({ host: 'api.example.com' }));
  assert.equal(sel.header, 'sid=parent');
});
