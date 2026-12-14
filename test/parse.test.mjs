import test from 'node:test';
import assert from 'node:assert/strict';
import { formatAge, formatInstant, hasCtl, isToken, parseCookieDate, parseSetCookie } from '../src/parse.mjs';

test('parseSetCookie 拆出 name/value 与属性', () => {
  const r = parseSetCookie('sid=abc; Path=/api; HttpOnly; Secure; SameSite=Lax');
  assert.equal(r.ok, true);
  assert.equal(r.name, 'sid');
  assert.equal(r.value, 'abc');
  assert.equal(r.attrs.path, '/api');
  assert.equal(r.attrs.httpOnly, true);
  assert.equal(r.attrs.secure, true);
  assert.equal(r.attrs.sameSite, 'lax');
});

test('parseSetCookie 允许空 value（删除指令就是空 value）', () => {
  const r = parseSetCookie('sid=; Max-Age=0');
  assert.equal(r.ok, true);
  assert.equal(r.value, '');
  assert.equal(r.attrs.maxAge, 0);
});

test('parseSetCookie 没有 = 的整条丢弃', () => {
  assert.equal(parseSetCookie('novalue').ok, false);
  assert.equal(parseSetCookie('=1').ok, false);
  assert.equal(parseSetCookie('').ok, false);
});

test('parseSetCookie：同名属性最后一个胜出（RFC 6265 §5.3）', () => {
  const r = parseSetCookie('a=1; Path=/x; Path=/');
  assert.equal(r.attrs.path, '/');
});

test('parseSetCookie：Expires 里的逗号不能被当成分隔符', () => {
  const r = parseSetCookie('a=1; Expires=Wed, 09 Jun 2021 10:18:14 GMT; Path=/');
  assert.equal(r.attrs.expires, 'Wed, 09 Jun 2021 10:18:14 GMT');
  assert.equal(r.attrs.path, '/');
});

test('parseSetCookie：Max-Age 不是整数时被标记为 invalid', () => {
  const r = parseSetCookie('a=1; Max-Age=abc');
  assert.equal(typeof r.attrs.maxAge, 'object');
  assert.equal(r.attrs.maxAge.invalid, 'abc');
});

test('parseSetCookie：未知 SameSite 取值被单独记下', () => {
  const r = parseSetCookie('a=1; SameSite=weird');
  assert.equal(r.attrs.sameSite, 'weird');
  assert.deepEqual(r.problems.map((p) => p.code), ['same-site-unknown-value']);
});

test('parseCookieDate 解析 RFC 1123 形式', () => {
  assert.equal(parseCookieDate('Wed, 09 Jun 2021 10:18:14 GMT'), Date.UTC(2021, 5, 9, 10, 18, 14));
});

test('parseCookieDate：两位年份按 70 分界', () => {
  assert.equal(parseCookieDate('09 Jun 21 10:18:14'), Date.UTC(2021, 5, 9, 10, 18, 14));
  assert.equal(parseCookieDate('09 Jun 99 10:18:14'), Date.UTC(1999, 5, 9, 10, 18, 14));
});

test('parseCookieDate：月份名大小写不敏感，可带前导空白', () => {
  assert.equal(parseCookieDate('  09 JUN 2021 10:18:14 GMT'), Date.UTC(2021, 5, 9, 10, 18, 14));
});

test('parseCookieDate：无法解析必须返回 null，而不是 Date.parse 的"2000 年"', () => {
  // 这条是整个项目的地基：Date.parse('0') 在 V8 里是 2000-01-01，
  // 于是 "Expires=0" 会从「属性无效」变成「2000 年就过期了」—— 结论方向整个反了。
  assert.equal(Number.isFinite(Date.parse('0')), true);
  assert.equal(parseCookieDate('0'), null);
  assert.equal(parseCookieDate(''), null);
  assert.equal(parseCookieDate('not a date'), null);
});

test('parseCookieDate：越界值一律拒绝', () => {
  assert.equal(parseCookieDate('01 Jan 1600 00:00:00'), null);
  assert.equal(parseCookieDate('01 Jan 2021 24:00:00'), null);
  assert.equal(parseCookieDate('01 Jan 2021 10:60:00'), null);
  assert.equal(parseCookieDate('32 Jan 2021 10:00:00'), null);
});

test('parseCookieDate：纪元零点本身是合法值', () => {
  assert.equal(parseCookieDate('Thu, 01 Jan 1970 00:00:00 GMT'), 0);
});

test('isToken / hasCtl', () => {
  assert.equal(isToken('sid'), true);
  assert.equal(isToken('__Host-sid'), true);
  assert.equal(isToken('bad name'), false);
  assert.equal(isToken('a=b'), false);
  assert.equal(hasCtl('a\u0001b'), true);
  assert.equal(hasCtl('abc'), false);
});

test('formatInstant / formatAge', () => {
  assert.equal(formatInstant(Date.UTC(2026, 2, 1, 8, 0, 0)), '2026-03-01T08:00:00Z');
  assert.equal(formatInstant(null), '会话');
  assert.equal(formatAge(500), '500ms');
  assert.equal(formatAge(5000), '5s');
  assert.equal(formatAge(120000), '2min');
  assert.equal(formatAge(-3600000), '-1h');
  assert.equal(formatAge(86400000 * 2), '2d');
  assert.equal(formatAge(null), '—');
});
