// 主流程：回放 → 逐请求判定 → 全局遮蔽分析 → 双实现互证 → 结论。
//
// 顺序不能换：请求的 Cookie 头必须在**应用本条响应的 Set-Cookie 之前**算出来，
// 因为请求发生在响应之前。写反了会让「登录响应设置的 sid」出现在登录请求上，
// 症状是第一个请求莫名其妙带着一个还没被种下的 cookie。

import { normalizeRecording } from './input.mjs';
import { SEND, applySetCookie, createJar, selectCookies } from './jar.mjs';
import { shadowedBy } from './scope.mjs';
import { RULE_BY_CODE, sortFindings } from './rules.mjs';
import { crosscheck } from './crosscheck.mjs';
import { verdictOf, exitCodeOf } from './verdict.mjs';

export function analyze(recording) {
  const norm = normalizeRecording(recording);
  const jar = createJar();
  const findings = [];
  const seen = new Set();
  const requests = [];
  const counters = { stored: 0, deleted: 0, rejected: 0, orphanDelete: 0 };
  let gapAt = null;
  let lastClock = null;

  const add = (code, entry, detail, extra = {}) => {
    const rule = RULE_BY_CODE.get(code);
    if (!rule) throw new Error(`未定义的规则 ${code}`);
    const key = `${code}|${entry}|${detail}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push({ code, severity: rule.severity, title: rule.title, entry, detail, ...extra });
  };

  for (const entry of norm.entries) {
    const nowMs = entry.timeMs ?? entry.dateMs ?? null;
    if (nowMs !== null) lastClock = nowMs;
    const req = {
      host: entry.host,
      path: entry.path,
      secure: entry.secure,
      method: entry.method,
      site: entry.site,
      mode: entry.mode,
      nowMs,
    };

    let selection = selectCookies(jar, req);
    if (gapAt !== null) {
      selection = {
        items: selection.items.map((it) => ({
          ...it,
          decision: SEND.UNKNOWN,
          code: 'CJ042',
          reason: `第 ${gapAt + 1} 条响应缺失，此后的 jar 状态不可知`,
        })),
        header: null,
        sentCount: 0,
        blockedCount: 0,
        unknownCount: selection.items.length,
      };
    }

    const byName = new Map();
    for (const it of selection.items) {
      if (it.decision !== SEND.SENT) continue;
      if (!byName.has(it.cookie.name)) byName.set(it.cookie.name, []);
      byName.get(it.cookie.name).push(it.cookie);
    }
    for (const [name, list] of byName) {
      if (list.length < 2) continue;
      const values = list.map((c) => `${c.value === '' ? '(空)' : c.value}@${c.domain}${c.path}`).join(' / ');
      add('CJ031', entry.index, `Cookie 头里 ${name} 出现 ${list.length} 次：${values}；服务端取第一个时永远是 ${list[0].value === '' ? '(空)' : list[0].value}`, { url: entry.url });
    }
    for (const it of selection.items) {
      if (it.decision === SEND.BLOCKED && it.code) {
        add(it.code, entry.index, `${it.cookie.name}（${it.cookie.domain}${it.cookie.path}）：${it.reason}`, { url: entry.url });
      }
      if (it.decision === SEND.UNKNOWN) {
        add(it.code ?? 'CJ040', entry.index, `${it.cookie.name}（${it.cookie.domain}${it.cookie.path}）：${it.reason}`, { url: entry.url });
      }
    }

    requests.push({
      index: entry.index,
      method: entry.method,
      url: entry.url,
      path: entry.path,
      host: entry.host,
      header: selection.header,
      items: selection.items,
      sentCount: selection.sentCount,
      blockedCount: selection.blockedCount,
      unknownCount: selection.unknownCount,
      conclusive: selection.unknownCount === 0 && gapAt === null,
    });

    if (!entry.hasResponse) {
      add('CJ042', entry.index, '这条录制没有响应，之后所有请求的 jar 状态都不可知');
      if (gapAt === null) gapAt = entry.index;
      continue;
    }

    for (const line of entry.setCookies) {
      const result = applySetCookie(jar, {
        host: entry.host,
        requestPath: entry.path,
        secure: entry.secure,
        line,
        nowMs,
        entryIndex: entry.index,
      });
      for (const c of result.codes) add(c.code, entry.index, c.detail, { raw: line });
      if (result.action === 'stored') counters.stored += 1;
      else if (result.action === 'deleted') counters.deleted += 1;
      else if (result.action === 'orphan-delete') counters.orphanDelete += 1;
      else counters.rejected += 1;
    }
  }

  // ── 全局：完全遮蔽 ──────────────────────────────────────────────
  // 这是结构性结论，不依赖任何请求样本：同名 + 同路径 + 匹配集被覆盖 + 创建更早。
  const live = jar.cookies.filter((c) => {
    if (c.immediateDelete) return false;
    if (c.expiresAt === null) return true;
    if (lastClock === null) return true;
    return c.expiresAt > lastClock;
  });
  for (const a of live) {
    const by = live.find((b) => b !== a && shadowedBy(a, b));
    if (!by) continue;
    add(
      'CJ030',
      a.storedAt ?? 0,
      `${a.name}（${a.domain}${a.path}）被更早创建的 ${by.domain}${by.path} 完全遮蔽：任何请求都不会先取到它`,
      { raw: a.raw },
    );
  }

  // ── 双实现互证 ──────────────────────────────────────────────────
  const cc = crosscheck(norm.entries, requests);
  if (!cc.ok) {
    const head = cc.mismatches.slice(0, 3);
    for (const m of head) {
      add('CJ043', m.index, `${m.field}：主实现 ${m.primary ?? '—'} / 第二实现 ${m.second ?? '—'}`);
    }
    if (cc.mismatches.length > head.length) {
      add('CJ043', cc.mismatches[head.length].index, `另有 ${cc.mismatches.length - head.length} 处不一致未逐条列出`);
    }
  }

  const ordered = sortFindings(findings);
  const verdict = verdictOf(ordered);
  return {
    format: norm.format,
    entries: norm.entries,
    requests,
    jar,
    findings: ordered,
    counters,
    crosscheck: cc,
    verdict,
    exitCode: exitCodeOf(verdict),
    lastClock,
  };
}
