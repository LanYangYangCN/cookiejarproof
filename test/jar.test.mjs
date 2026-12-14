import test from 'node:test';
import assert from 'node:assert/strict';
import { applySetCookie, createJar, identityOf, MAX_COOKIE_BYTES } from '../src/jar.mjs';

const NOW = Date.UTC(2026, 2, 1, 8, 0, 0);

function apply(jar, line, over = {}) {
  return applySetCookie(jar, {
    host: 'app.example.com',
    requestPath: '/',
    secure: true,
    line,
    nowMs: NOW,
    entryIndex: 0,
    ...over,
  });
}

const codesOf = (r) => r.codes.map((c) => c.code);

test('存储：基本字段与 host-only 默认值', () => {
  const jar = createJar();
  const r = apply(jar, 'sid=abc; Path=/; HttpOnly');
  assert.equal(r.action, 'stored');
  assert.equal(jar.cookies.length, 1);
  const c = jar.cookies[0];
  assert.equal(c.domain, 'app.example.com');
  assert.equal(c.hostOnly, true);
  assert.equal(c.path, '/');
  assert.equal(c.httpOnly, true);
  assert.equal(c.secure, false);
  assert.equal(c.seq, 1);
});

test('身份是 (name, domain, path)：同身份原地替换且保留创建序号', () => {
  const jar = createJar();
  apply(jar, 'sid=v1; Path=/');
  const first = jar.cookies[0].seq;
  apply(jar, 'sid=v2; Path=/');
  assert.equal(jar.cookies.length, 1);
  assert.equal(jar.cookies[0].value, 'v2');
  // 丢掉创建序号会让同名 cookie 的先后顺序漂移 → 症状是"偶发取到旧值"
  assert.equal(jar.cookies[0].seq, first);
});

test('同身份但 hostOnly 变了 → 覆盖，且报 CJ034（作用域被悄悄放大）', () => {
  const jar = createJar();
  apply(jar, 'pref=1; Path=/', { host: 'example.com' });
  assert.equal(jar.cookies[0].hostOnly, true);
  const r = apply(jar, 'pref=2; Domain=example.com; Path=/', { host: 'example.com' });
  assert.equal(r.action, 'stored');
  assert.equal(jar.cookies.length, 1);
  assert.equal(jar.cookies[0].hostOnly, false);
  assert.deepEqual(codesOf(r), ['CJ034']);
});

test('删除：命中则移出 jar，不报 CJ020', () => {
  const jar = createJar();
  apply(jar, 'sid=1; Path=/api');
  const r = apply(jar, 'sid=; Max-Age=0; Path=/api');
  assert.equal(r.action, 'deleted');
  assert.equal(jar.cookies.length, 0);
  assert.equal(codesOf(r).includes('CJ020'), false);
});

test('删除：没命中 → orphan-delete + CJ020', () => {
  const jar = createJar();
  apply(jar, 'sid=1; Path=/');
  const r = apply(jar, 'sid=; Max-Age=0; Path=/api');
  assert.equal(r.action, 'orphan-delete');
  assert.deepEqual(codesOf(r), ['CJ020']);
  assert.equal(jar.cookies.length, 1);
  assert.match(r.codes[0].detail, /domain\/path 与这条删除不匹配/);
});

test('删除：只删掉一半 → CJ021 且残留仍在', () => {
  const jar = createJar();
  apply(jar, 'sid=1; Path=/');
  apply(jar, 'sid=2; Path=/api');
  const r = apply(jar, 'sid=; Max-Age=0; Path=/api');
  assert.equal(r.action, 'deleted');
  assert.deepEqual(codesOf(r), ['CJ021']);
  assert.equal(jar.cookies.length, 1);
  assert.equal(jar.cookies[0].path, '/');
});

test('Max-Age=0 是绝对删除：没有时钟也能删', () => {
  const jar = createJar();
  apply(jar, 'sid=1; Path=/', { nowMs: null });
  const r = apply(jar, 'sid=; Max-Age=0; Path=/', { nowMs: null });
  assert.equal(r.action, 'deleted');
  assert.equal(jar.cookies.length, 0);
  assert.equal(codesOf(r).includes('CJ041'), false);
});

test('Expires 已过期 → 等价于删除', () => {
  const jar = createJar();
  apply(jar, 'sid=1; Path=/');
  const r = apply(jar, 'sid=; Expires=Wed, 09 Jun 2021 10:18:14 GMT; Path=/');
  assert.equal(r.action, 'deleted');
});

test('Max-Age 是相对时间且没有时钟 → CJ041，不许猜', () => {
  const jar = createJar();
  const r = apply(jar, 's=1; Path=/; Max-Age=3600', { nowMs: null });
  assert.equal(r.action, 'stored');
  assert.equal(jar.cookies[0].expiryUnknown, true);
  assert.deepEqual(codesOf(r), ['CJ041']);
});

test('Max-Age 优先于 Expires', () => {
  const jar = createJar();
  apply(jar, 's=1; Path=/; Max-Age=60; Expires=Wed, 09 Jun 2021 10:18:14 GMT');
  assert.equal(jar.cookies[0].expiresAt, NOW + 60000);
});

test('拒收：SameSite=None 缺 Secure（CJ001）', () => {
  const jar = createJar();
  const r = apply(jar, 's=1; SameSite=None; Path=/');
  assert.equal(r.action, 'rejected');
  assert.deepEqual(codesOf(r), ['CJ001']);
  assert.equal(jar.cookies.length, 0);
});

test('拒收：__Host- 三种违规都归 CJ002', () => {
  const cases = [
    '__Host-a=1; Path=/; Secure',
    '__Host-b=1; Path=/api; Secure',
    '__Host-c=1; Path=/; Secure; Domain=app.example.com',
  ];
  // 第一种其实是合法的（Secure + Path=/ + 无 Domain），必须放行
  const jar = createJar();
  assert.equal(apply(jar, cases[0]).action, 'stored');
  assert.equal(apply(jar, cases[1]).action, 'rejected');
  assert.deepEqual(codesOf(apply(createJar(), cases[1])), ['CJ002']);
  assert.deepEqual(codesOf(apply(createJar(), cases[2])), ['CJ002']);
});

test('拒收：__Secure- 缺 Secure（CJ003）', () => {
  assert.deepEqual(codesOf(apply(createJar(), '__Secure-a=1; Path=/')), ['CJ003']);
});

test('拒收：Domain 不覆盖主机（CJ004）', () => {
  assert.deepEqual(codesOf(apply(createJar(), 'a=1; Domain=other.com; Path=/')), ['CJ004']);
  assert.deepEqual(codesOf(apply(createJar(), 'a=1; Domain=; Path=/')), ['CJ004']);
});

test('拒收：IP 主机不能设置 Domain（CJ004）', () => {
  const r = apply(createJar(), 'a=1; Domain=127.0.0.1; Path=/', { host: '127.0.0.1' });
  assert.deepEqual(codesOf(r), ['CJ004']);
});

test('拒收：Domain 是公共后缀（CJ005）', () => {
  assert.deepEqual(codesOf(apply(createJar(), 'a=1; Domain=com; Path=/')), ['CJ005']);
});

test('拒收：超过 4096 字节（CJ006）', () => {
  // 这里刻意用字面量 4096，不用 MAX_COOKIE_BYTES。
  // 拿被测常量当输入长度，常量改错了测试会跟着一起改，这个用例就永远抓不到"上限写错"。
  assert.equal(MAX_COOKIE_BYTES, 4096);
  // 边界：name（3 字节）+ value 恰好 4096 是允许的，多一个字节就整条拒收。
  const fits = 'x'.repeat(4096 - 3);
  assert.deepEqual(codesOf(apply(createJar(), `big=${fits}; Path=/`)), []);
  const over = 'x'.repeat(4096 - 2);
  assert.deepEqual(codesOf(apply(createJar(), `big=${over}; Path=/`)), ['CJ006']);
});

test('拒收：name 不是 token（CJ007）', () => {
  assert.deepEqual(codesOf(apply(createJar(), 'bad name=1; Path=/')), ['CJ007']);
});

test('拒收：不安全上下文写 Secure（CJ008）', () => {
  assert.deepEqual(codesOf(apply(createJar(), 's=1; Secure; Path=/', { secure: false })), ['CJ008']);
});

test('拒收：Partitioned 缺 Secure（CJ010）', () => {
  assert.deepEqual(codesOf(apply(createJar(), 'p=1; Partitioned; Path=/')), ['CJ010']);
});

test('Path 缺失 → 用默认路径并报 CJ011；默认路径是 / 时不报', () => {
  const jar = createJar();
  const r = apply(jar, 'theme=dark', { requestPath: '/app/settings' });
  assert.equal(jar.cookies[0].path, '/app');
  assert.deepEqual(codesOf(r), ['CJ011']);
  const jar2 = createJar();
  const r2 = apply(jar2, 'theme=dark', { requestPath: '/settings' });
  assert.equal(jar2.cookies[0].path, '/');
  assert.deepEqual(codesOf(r2), []);
});

test('Path 不以 / 开头 → 退化成默认路径并报 CJ011', () => {
  const jar = createJar();
  const r = apply(jar, 'a=1; Path=api', { requestPath: '/api/x' });
  assert.equal(jar.cookies[0].path, '/api');
  assert.deepEqual(codesOf(r), ['CJ011']);
});

test('Expires 无法解析 → 只警告，cookie 仍然存成会话 cookie', () => {
  const jar = createJar();
  const r = apply(jar, 'a=1; Expires=0; Path=/');
  assert.equal(r.action, 'stored');
  assert.equal(jar.cookies[0].expiresAt, null);
  assert.deepEqual(codesOf(r), ['CJ009']);
});

test('identityOf 对分隔符不敏感', () => {
  assert.notEqual(identityOf('a', 'b.c', '/d'), identityOf('a', 'b', '.c/d'));
  assert.equal(identityOf('a', 'b', '/'), identityOf('a', 'b', '/'));
});
