// 渲染层。所有数字都从分析结果算出来，没有一处手写常量。
// 这一点是硬要求：手抄的示例"看起来对"是常态，而示例里的一个错数字比没有示例更糟。

import { displayWidth, padTo, truncateTo } from './text.mjs';
import { RULES, SEVERITY_LABEL } from './rules.mjs';
import { VERDICT_LABEL } from './verdict.mjs';
import { formatAge, formatInstant } from './parse.mjs';

// 列宽从内容算出来，不手写。手写列宽少给一个，那一列就不会被补齐，
// 后面的列直接贴上去 —— 曾经把「属性」和「过期」粘成 "Lax会话"，
// 屏幕上看起来像一个新值，而不是两列挤在一起。
const GAP = 2;
function table(rows) {
  const cols = rows[0].length;
  const width = Array.from({ length: cols }, (_, i) => Math.max(...rows.map((r) => displayWidth(r[i] ?? ''))));
  return rows
    .map((cells) =>
      `  ${cells.map((c, i) => (i === cols - 1 ? c : padTo(c, width[i] + GAP))).join('')}`.replace(/\s+$/, ''),
    )
    .join('\n');
}

export function renderAnalysis(result, opts = {}) {
  const label = opts.label ?? '（内存）';
  const out = [];
  const setCookieCount = result.entries.reduce((n, e) => n + e.setCookies.length, 0);
  const hostOnly = result.jar.cookies.filter((c) => c.hostOnly).length;

  out.push('Cookie Jar 回放');
  out.push(`  录制      ${label}（${result.format} 格式：${result.entries.length} 个请求 / ${setCookieCount} 条 Set-Cookie）`);
  out.push(`  最终 jar  ${result.jar.cookies.length} 条存活（host-only ${hostOnly} / 域 ${result.jar.cookies.length - hostOnly}）`);
  out.push(`  双实现    ${result.crosscheck.requests}/${result.entries.length} 个请求一致${result.crosscheck.ok ? '' : '（有分歧，见 CJ043）'}`);
  out.push('');

  // ── 请求表 ────────────────────────────────────────────────────
  out.push('请求');
  const head = ['#', '方法', '路径', '发送的 Cookie', '备注'];
  const rows = result.requests.map((r) => {
    const notes = [];
    if (r.unknownCount > 0) notes.push(`未知 ${r.unknownCount}`);
    if (r.blockedCount > 0) notes.push(`被拦 ${r.blockedCount}`);
    const dup = new Map();
    for (const it of r.items) {
      if (it.decision !== 'sent') continue;
      dup.set(it.cookie.name, (dup.get(it.cookie.name) ?? 0) + 1);
    }
    const repeated = [...dup.values()].filter((n) => n > 1);
    if (repeated.length > 0) notes.push(`同名 ${repeated.reduce((a, b) => a + b, 0)}`);
    return [
      String(r.index + 1),
      r.method,
      truncateTo(r.path, 20),
      r.header === null ? '（未知）' : r.header === '' ? '—' : truncateTo(r.header, 34),
      notes.length === 0 ? '—' : notes.join(' · '),
    ];
  });
  out.push(table([head, ...rows]));
  out.push('');

  // ── 问题 ──────────────────────────────────────────────────────
  out.push(result.findings.length === 0 ? '问题\n  （无）' : `问题（${result.findings.length} 个）`);
  result.findings.forEach((f, i) => {
    const where = f.raw
      ? `第 ${f.entry + 1} 条响应  ${f.raw}`
      : f.url
        ? `第 ${f.entry + 1} 条请求  ${f.url}`
        : `第 ${f.entry + 1} 条`;
    out.push(`  ${i + 1}. ${SEVERITY_LABEL[f.severity]}  ${f.code}  ${f.title}`);
    out.push(`     ${truncateTo(where, 96)}`);
    out.push(`     ${f.detail}`);
  });
  out.push('');

  // ── 结论 ──────────────────────────────────────────────────────
  const count = (sev) => result.findings.filter((f) => f.severity === sev).length;
  const tally = `错误 ${count('error')} / 警告 ${count('warning')} / 提示 ${count('info')}`;
  if (result.verdict === 'abstained') {
    out.push(`结论：${VERDICT_LABEL.abstained}（${tally}）—— 屏幕上的问题仍然成立，但发送集合不完整`);
  } else if (result.findings.length === 0) {
    out.push(`结论：未发现问题（${tally}）`);
  } else {
    out.push(`结论：${VERDICT_LABEL[result.verdict]}（${tally}）`);
  }
  out.push(`退出码 ${result.exitCode}`);
  return out.join('\n');
}

export function renderRules() {
  const out = [`规则表（${RULES.length} 条）`, ''];
  for (const r of RULES) {
    out.push(`${r.code}  ${r.severity.padEnd(8)}${r.title}`);
    out.push(`      触发：${r.when}`);
    out.push(`      见证：${r.witness.kind === 'fixture' ? r.witness.file : `变异 ${r.witness.id}`}`);
  }
  return out.join('\n');
}

export function renderJar(jar, opts = {}) {
  const when = opts.when ?? '回放结束';
  const nowMs = opts.nowMs ?? null;
  const out = [`jar 状态（${when}，共 ${jar.cookies.length} 条）`, ''];
  if (jar.cookies.length === 0) {
    out.push('  （空）');
    return out.join('\n');
  }
  const rows = jar.cookies.map((c, i) => {
    // 属性列只放"有没有"，SameSite 单独一列：塞在一起时最长的组合有 49 列宽，
    // 表格会宽到折行，反而看不清哪一条是哪一条。
    const flags = [c.hostOnly ? 'host-only' : '域'];
    if (c.secure) flags.push('Secure');
    if (c.httpOnly) flags.push('HttpOnly');
    if (c.partitioned) flags.push('Partitioned');
    const samesite = c.sameSite === null ? 'Lax(默认)' : c.sameSite[0].toUpperCase() + c.sameSite.slice(1);
    const exp =
      c.expiresAt === null
        ? '会话'
        : nowMs === null
          ? formatInstant(c.expiresAt)
          : `${formatInstant(c.expiresAt)}（${formatAge(c.expiresAt - nowMs)}）`;
    return [
      String(i + 1),
      truncateTo(c.name, 16),
      truncateTo(c.value === '' ? '(空)' : c.value, 12),
      truncateTo(`${c.domain}${c.path}`, 30),
      flags.join(' · '),
      samesite,
      exp,
    ];
  });
  out.push(table([['#', '名称', '值', '域 + 路径', '属性', 'SameSite', '过期'], ...rows]));
  return out.join('\n');
}

export function renderSend(selection, req, opts = {}) {
  const out = [];
  // 三种情况必须分开说：真的不发 / 判不出来 / 发了一部分。
  // 把"判不出来"打成"不发任何 cookie"就是屏幕在说谎 —— 读者会以为证据齐全。
  const head =
    selection.sentCount > 0
      ? selection.header
      : selection.unknownCount > 0
        ? `（无法判定：${selection.unknownCount} 条未知）`
        : '（不发任何 cookie）';
  out.push(`发送判定 ${req.method} ${opts.url ?? ''}（site=${req.site ?? '未知'}）`);
  out.push(`  Cookie  ${head}`);
  out.push('');
  if (selection.items.length === 0) {
    out.push('  没有匹配的 cookie');
  } else {
    selection.items.forEach((it, i) => {
      const verdict = it.decision === 'sent' ? '发送' : it.decision === 'blocked' ? '拦截' : '未知';
      out.push(
        `  ${i + 1}. ${verdict}  ${padTo(truncateTo(it.cookie.name, 16), 16)}${padTo(
          truncateTo(`${it.cookie.domain}${it.cookie.path}`, 30),
          30,
        )}${it.reason}`,
      );
    });
  }
  out.push('');
  out.push(`结论：${selection.sentCount} 条发送 / ${selection.blockedCount} 条被拦 / ${selection.unknownCount} 条未知`);
  const code = selection.unknownCount > 0 ? 3 : 0;
  out.push(`退出码 ${code}`);
  return { text: out.join('\n'), code };
}
