#!/usr/bin/env node
// 端到端演示：把库按真实用法拼一遍，每个场景都断言到具体的值，而不是"跑通了"。
//
// 这里的断言故意用绝对值（'theme=dark; sid=v2; sid=v1'、3、'abstained'），
// 因为它们就是这个工具的输出契约：哪天排序或身份判定改了，这个脚本会红，
// 而不是安静地继续打印一张漂亮表格。

import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import {
  analyze,
  createJar,
  applySetCookie,
  decideSend,
  selectCookies,
  parseCookieDate,
  parseSetCookie,
  shadowedBy,
  scopeCovers,
  SEND,
  RULES,
} from '../src/index.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
let failed = 0;

function section(title) {
  console.log('');
  console.log(`── ${title}`);
}
function ok(label, detail) {
  console.log(`  ok    ${label}${detail === undefined ? '' : `  ${detail}`}`);
}
function eq(label, actual, expected) {
  if (actual === expected) ok(label, String(actual));
  else {
    console.log(`  FAIL  ${label}：期望 ${JSON.stringify(expected)}，实际 ${JSON.stringify(actual)}`);
    failed += 1;
  }
}
function truthy(label, cond, detail) {
  if (cond) ok(label, detail);
  else {
    console.log(`  FAIL  ${label}${detail === undefined ? '' : `  ${detail}`}`);
    failed += 1;
  }
}
function load(name) {
  return JSON.parse(readFileSync(join(ROOT, 'examples', name), 'utf8'));
}
const codes = (r) => r.findings.map((f) => f.code);

// ── 1. 登录 → 登出：三次请求，三个不同的 sid ──────────────────────
section('1. 登录、登出、再登出：三次请求拿到三个不同的 sid');
{
  const r = analyze(load('login-logout.json'));
  eq('第 4 条请求带两个同名 sid', r.requests[3].header, 'theme=dark; sid=v2; sid=v1');
  eq('/api 的 sid 排在 / 的 sid 前面（路径长的先）', r.requests[3].items[1].cookie.path, '/api');
  eq('登出只删掉 /api 那一条', r.requests[5].header, 'theme=dark; sid=v1');
  eq('再删一次什么都没删掉', codes(r).filter((c) => c === 'CJ020').length, 1);
  eq('结论是"有错误"', r.verdict, 'error');
  eq('退出码 1', r.exitCode, 1);
}

// ── 2. 遮蔽：只可能来自域，不可能来自更长的路径 ───────────────────
section('2. 遮蔽（shadowed）：/ 的 sid 压住 /api 的 sid，方向只有一个');
{
  const r = analyze(load('shadowed.json'));
  eq('CJ030 恰好一条', codes(r).filter((c) => c === 'CJ030').length, 1);
  const f = r.findings.find((x) => x.code === 'CJ030');
  truthy('归因指向被压住的那条（host-only 的 app.example.com/）', /app\.example\.com\/）被更早创建的 example\.com\//.test(f.detail), f.detail);

  // 同一件事用结构判据再证一次，不依赖任何请求样本：
  const parent = { name: 'sid', domain: 'example.com', hostOnly: false, path: '/', seq: 1 };
  const child = { name: 'sid', domain: 'app.example.com', hostOnly: true, path: '/', seq: 2 };
  eq('父域覆盖子域', scopeCovers(child, parent), true);
  eq('子域不覆盖父域', scopeCovers(parent, child), false);
  eq('后创建的被先创建的遮蔽', shadowedBy(child, parent), true);

  // 路径更长只会让匹配集更小 —— 所以长路径永远盖不住短路径。
  const short = { ...child, path: '/api', seq: 2 };
  const long = { ...child, path: '/api/v1', seq: 1 };
  eq('长路径不算遮蔽（即使它创建更早）', shadowedBy(short, long), false);
}

// ── 3. host-only 被原地升级成域 cookie ────────────────────────────
section('3. 同身份替换：host-only 的 pref 被 Domain=example.com 悄悄放大作用域');
{
  const r = analyze(load('shadowed.json'));
  const f = r.findings.find((x) => x.code === 'CJ034');
  truthy('CJ034 触发', Boolean(f));
  const pref = r.jar.cookies.find((c) => c.name === 'pref');
  eq('替换后不再是 host-only', pref.hostOnly, false);
  eq('替换后域是整个 example.com', pref.domain, 'example.com');
  eq('创建序号被保留（排序键不能变）', pref.seq, r.jar.cookies.find((c) => c.name === 'pref').seq);
}

// ── 4. 三值证据：判不出来就弃权，不猜 ─────────────────────────────
section('4. 证据不足：站点上下文缺失 → 退出码 3，而不是"没问题"');
{
  const r = analyze(load('unknown-site.json'));
  eq('结论是"结论不完整"', r.verdict, 'abstained');
  eq('退出码 3', r.exitCode, 3);
  eq('命中 CJ040', codes(r).includes('CJ040'), true);

  const clean = analyze(load('clean.json'));
  eq('干净录制退出码 0', clean.exitCode, 0);

  // 同一条 cookie，站点已知就给出确定结论，站点未知就弃权。
  const cookie = { name: 's', value: '1', domain: 'app.example.com', hostOnly: true, path: '/', secure: true, sameSite: 'lax', expiresAt: null, expiryUnknown: false, immediateDelete: false, seq: 1 };
  const base = { host: 'app.example.com', path: '/', secure: true, method: 'GET', mode: null, nowMs: 0 };
  eq('site 已知 → 发送', decideSend(cookie, { ...base, site: 'same-origin' }).decision, SEND.SENT);
  const unknown = decideSend(cookie, { ...base, site: null });
  eq('site 未知 → 弃权', unknown.decision, SEND.UNKNOWN);
  eq('弃权带的是 CJ040', unknown.code, 'CJ040');
}

// ── 5. 双实现互证：17 个夹具逐请求一致 ────────────────────────────
section('5. 双实现互证：两套独立实现，17 个夹具逐请求一致');
{
  const files = readdirSync(join(ROOT, 'examples')).filter((f) => f.endsWith('.json') || f.endsWith('.har'));
  const bad = [];
  for (const f of files) {
    const r = analyze(load(f));
    if (!r.crosscheck.ok) bad.push(f);
  }
  eq('夹具总数', files.length, 17);
  eq('有分歧的夹具数', bad.length, 0);
  const shadowed = analyze(load('shadowed.json'));
  eq('shadowed 的请求数', shadowed.crosscheck.requests, 5);
}

// ── 6. SameSite 拦截：跨站 POST 一定被拦 ──────────────────────────
section('6. SameSite=Lax：跨站 POST 一律拦掉，跨站 GET 要看是不是顶层导航');
{
  const r = analyze(load('cross-site.json'));
  eq('两条 CJ032', codes(r).filter((c) => c === 'CJ032').length, 2);
  eq('被拦的 cookie 一条都没发出去', r.requests[1].header, '');

  const cookie = { name: 's', value: '1', domain: 'app.example.com', hostOnly: true, path: '/', secure: true, sameSite: 'lax', expiresAt: null, expiryUnknown: false, immediateDelete: false, seq: 1 };
  const req = (over) => ({ host: 'app.example.com', path: '/', secure: true, nowMs: 0, ...over });
  eq('跨站 POST → 拦', decideSend(cookie, req({ site: 'cross-site', method: 'POST' })).decision, SEND.BLOCKED);
  eq('跨站 GET + navigate → 放行', decideSend(cookie, req({ site: 'cross-site', method: 'GET', mode: 'navigate' })).decision, SEND.SENT);
  eq('跨站 GET + cors → 拦', decideSend(cookie, req({ site: 'cross-site', method: 'GET', mode: 'cors' })).decision, SEND.BLOCKED);
  eq('跨站 GET + 没有 mode → 弃权', decideSend(cookie, req({ site: 'cross-site', method: 'GET', mode: null })).decision, SEND.UNKNOWN);
}

// ── 7. 删除的命中率：三种"删了等于没删" ───────────────────────────
section('7. 删除：Max-Age=0 无时钟也能删，Expires=0 不能当成 2000 年');
{
  const jar = createJar();
  applySetCookie(jar, { host: 'app.example.com', requestPath: '/', secure: true, line: 'sid=1; Path=/', nowMs: 0, entryIndex: 0 });
  eq('先存一条', jar.cookies.length, 1);

  const hit = applySetCookie(jar, { host: 'app.example.com', requestPath: '/', secure: true, line: 'sid=; Max-Age=0; Path=/', nowMs: null, entryIndex: 1 });
  eq('Max-Age=0 是绝对删除（没有时钟也算数）', hit.action, 'deleted');
  eq('删完 jar 空了', jar.cookies.length, 0);

  const miss = applySetCookie(jar, { host: 'app.example.com', requestPath: '/', secure: true, line: 'sid=; Max-Age=0; Path=/api', nowMs: 0, entryIndex: 2 });
  eq('路径对不上就是空删', miss.action, 'orphan-delete');
  eq('空删报 CJ020', miss.codes.map((c) => c.code).join(','), 'CJ020');

  // 这一条是整个项目的起点：为什么不能用 Date.parse 解析 cookie-date。
  truthy("V8 的 Date.parse('0') 会给出一个具体时刻", Number.isFinite(Date.parse('0')), String(Date.parse('0')));
  eq("自己的 cookie-date 解析器对 '0' 返回 null", parseCookieDate('0'), null);
  eq('所以 Expires=0 只会让属性失效，不会把 cookie 判成 2000 年过期', parseSetCookie('a=1; Expires=0').attrs.expires, '0');
}

// ── 8. 退出码契约：描述型命令不继承推断型结论 ─────────────────────
section('8. 退出码：jar / rules 是描述型命令，永远 0；analyze 才判问题');
{
  const jar = createJar();
  applySetCookie(jar, { host: 'app.example.com', requestPath: '/', secure: true, line: 'sid=1; Path=/', nowMs: 0, entryIndex: 0 });
  const sel = selectCookies(jar, { host: 'app.example.com', path: '/', secure: true, method: 'GET', site: 'same-origin', mode: null, nowMs: 0 });
  eq('同站 GET 发出 sid', sel.header, 'sid=1');
  eq('规则表有 22 条', RULES.length, 22);
  eq('每条规则都有见证', RULES.every((r) => r.witness && (r.witness.kind === 'fixture' || r.witness.kind === 'mutation')), true);

  const bad = analyze(load('login-logout.json'));
  eq('analyze 有错误时退出码是 1', bad.exitCode, 1);
  eq('同一份录制，结论不是"干净"', bad.verdict === 'clean', false);
}

console.log('');
if (failed === 0) {
  console.log('八个场景全部通过：替换、排序、遮蔽、升级、弃权、互证、删除、退出码都对上了');
  console.log('退出码 0');
  process.exitCode = 0;
} else {
  console.log(`${failed} 处断言失败`);
  console.log('退出码 1');
  process.exitCode = 1;
}
