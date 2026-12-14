import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const BIN = join(ROOT, 'bin/cookiejarproof.mjs');

function run(args) {
  const r = spawnSync(process.execPath, [BIN, ...args], { cwd: ROOT, encoding: 'utf8' });
  return { code: r.status, out: `${r.stdout}${r.stderr}` };
}

const EXIT_TABLE = [
  ['examples/clean.json', 0],
  ['examples/har-sample.har', 0],
  ['examples/default-path.json', 0],
  ['examples/login-logout.json', 1],
  ['examples/shadowed.json', 1],
  ['examples/samesite-none.json', 1],
  ['examples/oversize.json', 1],
  ['examples/cross-site.json', 1],
  ['examples/unknown-site.json', 3],
  ['examples/clock-missing.json', 3],
  ['examples/no-response.json', 3],
];

test('每个夹具的退出码都是契约的一部分', () => {
  for (const [file, expected] of EXIT_TABLE) {
    const r = run(['analyze', file]);
    assert.equal(r.code, expected, `${file} 期望 ${expected}，实际 ${r.code}\n${r.out.slice(0, 400)}`);
  }
});

test('analyze 的最后一行必须是退出码，且与进程返回码一致', () => {
  for (const [file, expected] of EXIT_TABLE) {
    const r = run(['analyze', file]);
    const last = r.out.trimEnd().split('\n').pop();
    assert.equal(last, `退出码 ${expected}`, `${file} 最后一行是 ${JSON.stringify(last)}`);
  }
});

test('--version 与 package.json 一致', () => {
  const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
  const r = run(['--version']);
  assert.equal(r.code, 0);
  assert.equal(r.out.trim(), `cookiejarproof ${pkg.version}`);
});

test('没有参数 → 用法错误 2', () => {
  const r = run([]);
  assert.equal(r.code, 2);
  assert.match(r.out, /用法/);
});

test('未知子命令 → 2；未知选项 → 2', () => {
  assert.equal(run(['nope', 'examples/clean.json']).code, 2);
  const bad = run(['analyze', 'examples/clean.json', '--nope']);
  assert.equal(bad.code, 2);
  assert.match(bad.out, /未知选项/);
});

test('文件不存在 / 不是 JSON → 2', () => {
  assert.equal(run(['analyze', 'examples/nonexistent.json']).code, 2);
  assert.equal(run(['analyze', 'README.md']).code, 2);
});

test('--json 输出可解析，且字段与屏幕结论一致', () => {
  const r = run(['analyze', 'examples/login-logout.json', '--json']);
  assert.equal(r.code, 1);
  const doc = JSON.parse(r.out);
  assert.equal(doc.verdict, 'error');
  assert.equal(doc.exitCode, 1);
  const codes = new Set(doc.findings.map((f) => f.code));
  assert.ok(codes.has('CJ020'));
  assert.equal(doc.crosscheck.ok, true);
  assert.equal(doc.requests.length, 7);
});

test('--fail-on none 把问题降级成 0，但不放过证据不足', () => {
  assert.equal(run(['analyze', 'examples/login-logout.json', '--fail-on', 'none']).code, 0);
  // 证据不足时仍然是 3：--fail-on 只调节问题层
  assert.equal(run(['analyze', 'examples/unknown-site.json', '--fail-on', 'none']).code, 3);
});

test('--fail-on any 把纯提示也算失败', () => {
  assert.equal(run(['analyze', 'examples/default-path.json']).code, 0);
  assert.equal(run(['analyze', 'examples/default-path.json', '--fail-on', 'any']).code, 1);
});

test('--fail-on 取值非法 → 2', () => {
  assert.equal(run(['analyze', 'examples/clean.json', '--fail-on', 'sometimes']).code, 2);
});

test('send 需要 --url；--site 非法 → 2', () => {
  assert.equal(run(['send', 'examples/clean.json']).code, 2);
  assert.equal(run(['send', 'examples/clean.json', '--url', 'https://app.example.com/', '--site', 'sometimes']).code, 2);
});

test('send 不传 --site 就弃权（不猜成同站）', () => {
  const r = run(['send', 'examples/clean.json', '--url', 'https://app.example.com/me']);
  assert.equal(r.code, 3);
  assert.match(r.out, /未知/);
});

test('send 传了 --site 就能给出确定结论', () => {
  const r = run(['send', 'examples/login-logout.json', '--url', 'https://app.example.com/api/me', '--site', 'same-site']);
  assert.equal(r.code, 0);
  assert.match(r.out, /Cookie  theme=dark; sid=v1/);
});

test('send 跨站 POST 会拦掉 Lax cookie', () => {
  const r = run(['send', 'examples/cross-site.json', '--url', 'https://app.example.com/api/pay', '--method', 'POST', '--site', 'cross-site']);
  assert.match(r.out, /拦截/);
});

test('jar 是描述型命令：成功即 0', () => {
  const r = run(['jar', 'examples/shadowed.json']);
  assert.equal(r.code, 0);
  assert.match(r.out, /jar 状态/);
  assert.match(r.out, /退出码 0/);
});

test('rules 把每一条规则都打印出来', () => {
  const r = run(['rules']);
  assert.equal(r.code, 0);
  const rows = r.out.split('\n').filter((l) => /^CJ\d{3}/.test(l));
  assert.equal(rows.length, 22);
});

test('analyze 输出里不出现裸控制字符（会被 grep 当二进制）', () => {
  const r = run(['analyze', 'examples/login-logout.json']);
  assert.equal(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(r.out), false);
});
