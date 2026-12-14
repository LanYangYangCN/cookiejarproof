#!/usr/bin/env node
// 变异测试：把源码改坏，看测试会不会红，而且红在**预期那一行**。
//
// 三条硬约束（都是踩过的坑）：
//   1. 先断言基线全绿 —— 基线本来就红的话，后面每个变异都"被抓"，等于什么都没测；
//   2. 变异必须真的被应用（锚点恰好出现一次），应用失败要报"没变异成"，不能静默跳过；
//   3. 会改写源码，所以必须加互斥锁 + 启动快照 + 退出时逐字节比对。
//      finally 不够：进程被 Ctrl-C 或者抛在 finally 之前，源码就留在改坏的状态里。
//
// 锚点为什么这么长：只写 `return false` 这种短片段，要么命中多处（应用失败），
// 要么命中的是另一条分支（变异了但改的是别处，测试照样绿 —— 那是假的"存活"）。

import { readFileSync, writeFileSync, readdirSync, existsSync, unlinkSync, openSync, closeSync, writeSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const SRC = join(ROOT, 'src');
const LOCK = join(ROOT, '.mutate.lock');
const NODE = process.execPath;

const MUTATIONS = [
  {
    id: 'M01',
    file: 'src/match.mjs',
    what: 'path-match 退化成纯前缀（/foo 会泄漏到 /foobar）',
    find: "  return p[c.length] === '/';",
    replace: '  return true;',
    test: 'test/match.test.mjs',
    expect: /path-match：\/foo 不匹配 \/foobar/,
  },
  {
    id: 'M02',
    file: 'src/match.mjs',
    what: 'domain-match 退化成纯后缀（example.com 会匹配 notexample.com）',
    find: '  return h.endsWith(`.${d}`);',
    replace: '  return h.endsWith(d);',
    test: 'test/match.test.mjs',
    expect: /domain-match 的边界/,
  },
  {
    id: 'M03',
    file: 'src/match.mjs',
    what: 'default-path 多留一个斜杠（/a/b 变成 /a/ 而不是 /a）',
    find: '  return p.slice(0, i);',
    replace: '  return p.slice(0, i + 1);',
    test: 'test/match.test.mjs',
    expect: /default-path 按最后一个斜杠截断/,
  },
  {
    id: 'M04',
    file: 'src/scope.mjs',
    what: 'alwaysBefore 的创建序号方向反了（后创建的排前面）',
    find: '  return b.seq < a.seq;',
    replace: '  return b.seq > a.seq;',
    test: 'test/scope.test.mjs',
    expect: /遮蔽要求同名 \+ 同路径 \+ 覆盖 \+ 更早创建/,
  },
  {
    id: 'M05',
    file: 'src/jar.mjs',
    what: '发送排序反了：路径短的排前面',
    find: '  live.sort((a, b) => (b.path.length - a.path.length) || (a.seq - b.seq));',
    replace: '  live.sort((a, b) => (a.path.length - b.path.length) || (a.seq - b.seq));',
    test: 'test/send.test.mjs',
    expect: /排序：路径长的在前/,
  },
  {
    id: 'M06',
    file: 'src/jar.mjs',
    what: 'CJ034 的判据反向（只在"域降级成 host-only"时报，升级时不报）',
    find: '    if (old.hostOnly && !cookie.hostOnly) {',
    replace: '    if (!old.hostOnly && cookie.hostOnly) {',
    test: 'test/jar.test.mjs',
    expect: /同身份但 hostOnly 变了/,
  },
  {
    id: 'M07',
    file: 'src/jar.mjs',
    what: 'Max-Age 不再优先于 Expires（Expires 会覆盖掉它）',
    find: '  if (expiresAt === null && !expiryUnknown && !immediateDelete && parsed.attrs.expires !== null) {',
    replace: '  if (!immediateDelete && parsed.attrs.expires !== null) {',
    test: 'test/jar.test.mjs',
    expect: /Max-Age 优先于 Expires/,
  },
  {
    id: 'M08',
    file: 'src/jar.mjs',
    what: 'Lax 的顶层导航例外放宽到"任何已知 mode"（跨站 XHR 被误放行）',
    find: "  if (req.mode === 'navigate') {",
    replace: '  if (req.mode !== null) {',
    test: 'test/send.test.mjs',
    expect: /SameSite=Lax：跨站 GET 要看是不是顶层导航/,
  },
  {
    id: 'M09',
    file: 'src/jar.mjs',
    what: '站点上下文未知时不再弃权，直接猜成放行',
    find: `  if (site === null) {
    return {
      decision: SEND.UNKNOWN,
      code: 'CJ040',
      reason: '缺少 sec-fetch-site 与可证明的 Origin/Referer，无法判定是否跨站',
    };
  }`,
    replace: `  if (site === null) {
    return { decision: SEND.SENT, reason: '站点未知，猜成放行' };
  }`,
    test: 'test/send.test.mjs',
    expect: /站点上下文缺失 → 弃权，不许猜成同站/,
  },
  {
    id: 'M10',
    file: 'src/jar.mjs',
    what: '4096 字节上限放宽十倍（超长 cookie 被当成合法）',
    find: 'export const MAX_COOKIE_BYTES = 4096;',
    replace: 'export const MAX_COOKIE_BYTES = 40960;',
    test: 'test/jar.test.mjs',
    expect: /拒收：超过 4096 字节/,
  },
  {
    id: 'M11',
    file: 'src/parse.mjs',
    what: '同名属性改成"第一个胜出"（RFC 6265 §5.3 是最后一个）',
    find: `    } else if (an === 'path') {
      attrs.path = av;`,
    replace: `    } else if (an === 'path') {
      if (attrs.path === null) attrs.path = av;`,
    test: 'test/parse.test.mjs',
    expect: /同名属性最后一个胜出/,
  },
  {
    id: 'M12',
    file: 'src/crosscheck.mjs',
    what: '双实现不再比对 Cookie 头（CJ043 从此永不可能发射）',
    find: '    if (a.header !== null && a.header !== b.header) {',
    replace: '    if (false) {',
    test: 'test/replay.test.mjs',
    expect: /crosscheck 在两边对不上时必须返回 ok:false/,
  },
];

function takeLock() {
  if (existsSync(LOCK)) {
    const other = readFileSync(LOCK, 'utf8').trim();
    console.error(`另一个 mutate 正在跑（锁里写着 pid ${other}）。`);
    console.error(`确认没有别的进程后删掉 ${LOCK} 再重试。`);
    process.exit(1);
  }
  const fd = openSync(LOCK, 'wx');
  writeSync(fd, String(process.pid));
  closeSync(fd);
}
function dropLock() {
  try {
    if (existsSync(LOCK) && readFileSync(LOCK, 'utf8').trim() === String(process.pid)) unlinkSync(LOCK);
  } catch {
    /* 退出路径上不抛 */
  }
}

// ── 快照 ──────────────────────────────────────────────────────────
const FILES = readdirSync(SRC).filter((f) => f.endsWith('.mjs')).map((f) => join(SRC, f));
const SNAPSHOT = new Map(FILES.map((f) => [f, readFileSync(f, 'utf8')]));
function restoreAll() {
  for (const [f, text] of SNAPSHOT) writeFileSync(f, text);
}
function verifyRestored() {
  return FILES.filter((f) => readFileSync(f, 'utf8') !== SNAPSHOT.get(f));
}

// 测试里 spawn 测试运行器必须清掉 NODE_TEST_CONTEXT：
// 父进程自己在 node --test 里跑时，子进程会以为自己是某个用例的子任务，静默返回 0。
const env = { ...process.env };
delete env.NODE_TEST_CONTEXT;

function runTests(files) {
  return spawnSync(NODE, ['--test', ...files], { cwd: ROOT, encoding: 'utf8', env });
}

function counts(out) {
  const pass = /# pass (\d+)/.exec(out);
  const fail = /# fail (\d+)/.exec(out);
  return { pass: pass ? Number(pass[1]) : -1, fail: fail ? Number(fail[1]) : -1 };
}

takeLock();
let exitCode = 0;
try {
  // ── 基线 ────────────────────────────────────────────────────────
  const testFiles = readdirSync(join(ROOT, 'test'))
    .filter((f) => f.endsWith('.test.mjs'))
    .map((f) => join('test', f));
  const base = runTests(testFiles);
  const bc = counts(base.stdout + base.stderr);
  if (base.status !== 0 || bc.fail !== 0 || bc.pass < 1) {
    console.log(`基线不是全绿：退出码 ${base.status}，pass ${bc.pass}，fail ${bc.fail}`);
    console.log('变异测试没有意义，先修基线。');
    exitCode = 1;
    throw new Error('baseline');
  }

  console.log('变异测试');
  console.log(`基线：${bc.pass} 个用例全绿（${testFiles.length} 个测试文件）`);
  console.log('');

  const rows = [];
  for (const m of MUTATIONS) {
    const path = join(ROOT, m.file);
    const original = SNAPSHOT.get(path);
    if (original === undefined) {
      rows.push({ ...m, ok: false, note: '文件不在快照里' });
      continue;
    }
    const hits = original.split(m.find).length - 1;
    if (hits !== 1) {
      rows.push({ ...m, ok: false, note: `变异锚点出现 ${hits} 次（要求恰好 1 次）` });
      continue;
    }
    let row;
    try {
      writeFileSync(path, original.replace(m.find, m.replace));
      const r = runTests([join(ROOT, m.test)]);
      const out = r.stdout + r.stderr;
      const c = counts(out);
      const red = r.status !== 0 && c.fail >= 1;
      const matched = m.expect.test(out);
      row = {
        ...m,
        ok: red && matched,
        note: !red ? '存活（测试没红）' : !matched ? '红了，但不在预期那一行' : `${c.fail} 个用例红`,
      };
    } finally {
      writeFileSync(path, original);
    }
    rows.push(row);
  }

  let width = 0;
  for (const r of rows) width = Math.max(width, r.what.length);
  for (const r of rows) {
    const flag = r.ok ? 'ok  ' : 'FAIL';
    console.log(`${flag}  ${r.id}  ${r.file.padEnd(18)}  ${r.what}`);
    if (!r.ok) console.log(`        ${r.note}`);
  }

  const survived = rows.filter((r) => !r.ok);
  console.log('');
  if (survived.length === 0) {
    console.log(`${rows.length} 个变异全部被抓住，且都红在预期的那一行`);
    console.log('退出码 0');
  } else {
    console.log(`${survived.length}/${rows.length} 个变异没有被抓住：${survived.map((r) => r.id).join(', ')}`);
    console.log('退出码 1');
    exitCode = 1;
  }
} catch (err) {
  if (err.message !== 'baseline') throw err;
} finally {
  restoreAll();
  const dirty = verifyRestored();
  if (dirty.length > 0) {
    console.error(`源码没有恢复干净：${dirty.join(', ')}`);
    exitCode = 1;
  }
  dropLock();
  process.exitCode = exitCode;
}
