// 录制归一化：HAR 与简化格式都收，输出同一种内部结构。
//
// 归一化阶段只做「事实提取」，不做任何判定。唯一的例外是站点上下文 ——
// 它必须是三值（same-origin / cross-site / null），因为从这里开始
// "判不出来" 就已经是一个需要被传递下去的状态，而不是一个可以兜底的默认值。

import { canonicalHost, secureContextOf, siteOf } from './match.mjs';

export class InputError extends Error {}

const SITE_VALUES = new Set(['same-origin', 'same-site', 'cross-site', 'none']);

function pairsOf(raw) {
  const out = [];
  if (Array.isArray(raw)) {
    for (const h of raw) {
      if (typeof h === 'string') {
        const i = h.indexOf(':');
        if (i > 0) out.push([h.slice(0, i).trim().toLowerCase(), h.slice(i + 1).trim()]);
        continue;
      }
      // 支持 ["set-cookie", "..."] 这种二元组，简化格式里同名头必须能重复出现。
      if (Array.isArray(h) && h.length === 2) {
        out.push([String(h[0]).toLowerCase(), String(h[1])]);
        continue;
      }
      if (!h || typeof h !== 'object') continue;
      const name = h.name ?? h.key;
      if (typeof name !== 'string' || h.value === undefined) continue;
      out.push([name.toLowerCase(), String(h.value)]);
    }
    return out;
  }
  if (raw && typeof raw === 'object') {
    for (const [k, v] of Object.entries(raw)) out.push([String(k).toLowerCase(), String(v)]);
  }
  return out;
}

function firstHeader(pairs, name) {
  const hit = pairs.find(([n]) => n === name);
  return hit ? hit[1] : null;
}

// 站点上下文：只采信能"证明"的来源。
//   sec-fetch-site  → 直接采信（浏览器自己标的）
//   Origin / Referer → 只能证明"同主机"或"确定不同站"；其余一律 null
// 这里故意不把「同站不同源」推断成 same-site：推断错会造出假的 CJ032 阻断告警，
// 而漏判只会让工具少说一句话。
export function siteContext(pairs, url) {
  const sfs = firstHeader(pairs, 'sec-fetch-site');
  if (sfs !== null && SITE_VALUES.has(sfs.toLowerCase())) {
    return { site: sfs.toLowerCase(), source: 'sec-fetch-site' };
  }
  const ref = firstHeader(pairs, 'origin') ?? firstHeader(pairs, 'referer');
  if (ref !== null) {
    let u = null;
    try {
      u = new URL(ref);
    } catch {
      u = null;
    }
    if (u) {
      if (canonicalHost(u.hostname) === canonicalHost(url.hostname)) {
        return { site: 'same-origin', source: 'origin-host-equal' };
      }
      if (siteOf(u.hostname) !== siteOf(url.hostname)) {
        return { site: 'cross-site', source: 'origin-site-differs' };
      }
      return { site: null, source: 'origin-same-site-unproven' };
    }
  }
  return { site: null, source: 'absent' };
}

function parseTime(value) {
  if (typeof value !== 'string' || value.trim() === '') return null;
  const ms = Date.parse(value);
  return Number.isFinite(ms) ? ms : null;
}

export function normalizeRecording(raw) {
  if (!raw || typeof raw !== 'object') throw new InputError('录制不是 JSON 对象');
  const har = raw.log && Array.isArray(raw.log.entries) ? raw.log.entries : null;
  const list = har ?? (Array.isArray(raw.entries) ? raw.entries : null);
  if (!list) throw new InputError('既不是 HAR（log.entries 数组）也不是简单格式（entries 数组）');
  if (list.length === 0) throw new InputError('entries 为空：没有可判定的对象');

  const entries = list.map((e, index) => {
    const req = har ? e.request ?? {} : e;
    const res = har ? e.response ?? null : e.response ?? null;
    const urlText = req.url;
    if (typeof urlText !== 'string') throw new InputError(`第 ${index + 1} 条缺少 request.url`);
    let url;
    try {
      url = new URL(urlText);
    } catch {
      throw new InputError(`第 ${index + 1} 条的 url 无法解析：${urlText}`);
    }

    const reqHeaders = pairsOf(req.headers);
    const resHeaders = res ? pairsOf(res.headers) : [];
    const setCookies = resHeaders.filter(([n]) => n === 'set-cookie').map(([, v]) => v);

    const hasResponse = Boolean(res) && (res.status === undefined || Number(res.status) !== 0);
    const timeMs = parseTime(har ? e.startedDateTime : e.startedAt ?? e.startedDateTime);
    const dateMs = parseTime(firstHeader(resHeaders, 'date'));
    const ctx = siteContext(reqHeaders, url);

    return {
      index,
      method: String(req.method ?? 'GET').toUpperCase(),
      url: urlText,
      host: canonicalHost(url.hostname),
      path: url.pathname === '' ? '/' : url.pathname,
      secure: secureContextOf(url),
      site: ctx.site,
      siteSource: ctx.source,
      mode: firstHeader(reqHeaders, 'sec-fetch-mode'),
      setCookies,
      hasResponse,
      timeMs,
      dateMs,
    };
  });

  return { format: har ? 'har' : 'simple', entries };
}
