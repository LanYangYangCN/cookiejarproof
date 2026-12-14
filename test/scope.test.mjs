import test from 'node:test';
import assert from 'node:assert/strict';
import { alwaysBefore, scopeCovers, shadowedBy } from '../src/scope.mjs';

const mk = (over = {}) => ({
  name: 'sid',
  value: 'v',
  domain: 'app.example.com',
  hostOnly: true,
  path: '/',
  seq: 1,
  ...over,
});

test('host-only 的匹配集被父域 cookie 覆盖', () => {
  const child = mk({ domain: 'app.example.com', hostOnly: true });
  const parent = mk({ domain: 'example.com', hostOnly: false });
  assert.equal(scopeCovers(child, parent), true);
  assert.equal(scopeCovers(parent, child), false);
});

test('域 cookie 之间按标签边界比较', () => {
  const a = mk({ domain: 'a.example.com', hostOnly: false });
  const b = mk({ domain: 'example.com', hostOnly: false });
  assert.equal(scopeCovers(a, b), true);
  assert.equal(scopeCovers(b, a), false);
  // example.com 与 notexample.com 不是包含关系
  const c = mk({ domain: 'notexample.com', hostOnly: false });
  assert.equal(scopeCovers(c, b), false);
});

test('同主机同 host-only 互为覆盖', () => {
  const a = mk({ domain: 'example.com', hostOnly: true });
  const b = mk({ domain: 'example.com', hostOnly: true });
  assert.equal(scopeCovers(a, b), true);
});

test('路径更长不构成遮蔽（长路径只会让匹配集更小）', () => {
  const short = mk({ path: '/api', seq: 2 });
  const long = mk({ path: '/api/v1', seq: 1 });

  // scopeCovers 只判「域的可达集合」，路径不在它这一维里。
  // 两枚都是 app.example.com 的 host-only，所以域这一维互相覆盖 —— 这不是 bug，
  // 拦截遮蔽的是 shadowedBy 里的同路径守卫。
  assert.equal(scopeCovers(short, long), true);
  assert.equal(scopeCovers(long, short), true);

  // 尽管 long 创建更早（seq 更小，排序更靠前），路径不同就不算遮蔽：
  // 请求 /api/x 时 long 根本不发送，short 一定是第一个，它没有被压住。
  assert.equal(shadowedBy(short, long), false);
  assert.equal(shadowedBy(long, short), false);
});

test('遮蔽要求同名 + 同路径 + 覆盖 + 更早创建', () => {
  const child = mk({ domain: 'app.example.com', hostOnly: true, seq: 2 });
  const parent = mk({ domain: 'example.com', hostOnly: false, seq: 1 });
  assert.equal(shadowedBy(child, parent), true);

  // 创建更晚的盖不住更早的
  const late = mk({ domain: 'example.com', hostOnly: false, seq: 3 });
  assert.equal(shadowedBy(child, late), false);
  // 名字不同不算
  assert.equal(shadowedBy({ ...child, name: 'other' }, parent), false);
  // 路径不同不算
  assert.equal(shadowedBy({ ...child, path: '/api' }, parent), false);
});

test('alwaysBefore 只在同路径时有意义', () => {
  assert.equal(alwaysBefore(mk({ seq: 2 }), mk({ seq: 1 })), true);
  assert.equal(alwaysBefore(mk({ seq: 1 }), mk({ seq: 2 })), false);
  assert.equal(alwaysBefore(mk({ seq: 2 }), mk({ seq: 1, path: '/api' })), false);
});
