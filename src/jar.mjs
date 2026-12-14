// Cookie jar 的状态机：接收（含拒收判定）、删除、排序、发送。
//
// 这里每一条分支都对应浏览器的一个真实行为，注释里标明依据。三处最容易写错：
//   1. 身份是 (name, domain, path)，**hostOnly 不参与身份** —— 所以
//      「host-only 的 sid」会被「Domain=example.com 的 sid」原地替换掉，
//      作用域悄悄从一台主机扩到整个域。这是 CJ034 的全部内容。
//   2. 替换时保留原创建时间（6265bis §5.7）。丢掉它会让排序键变，从而改变
//      同名 cookie 的先后 —— 症状是"偶发取到旧值"。
//   3. Max-Age 优先于 Expires，且 Max-Age<=0 是**绝对删除**，不需要时钟。
//      把两者顺序写反，"删除" 会变成"延长到 2038"。

import { hasCtl, isToken, parseCookieDate, parseSetCookie } from './parse.mjs';
import { canonicalHost, defaultPath, domainMatch, isIpHost, isPublicSuffix, pathMatch } from './match.mjs';

export const MAX_COOKIE_BYTES = 4096;

export const SEND = { SENT: 'sent', BLOCKED: 'blocked', UNKNOWN: 'unknown' };

export function createJar() {
  return { cookies: [], seq: 1 };
}

export function identityOf(name, domain, path) {
  return JSON.stringify([name, domain, path]);
}

// input: { host, requestPath, secure, line, nowMs, entryIndex }
// 返回 { action: 'stored'|'deleted'|'rejected', cookie, codes: [{code, detail}] }
export function applySetCookie(jar, input) {
  const host = canonicalHost(input.host);
  const requestPath = input.requestPath || '/';
  const nowMs = input.nowMs ?? null;
  const codes = [];
  const add = (code, detail) => codes.push({ code, detail });

  const parsed = parseSetCookie(input.line);
  if (!parsed.ok) {
    add('CJ007', `整条丢弃：${parsed.reason}`);
    return { action: 'rejected', cookie: null, codes };
  }
  if (!isToken(parsed.name) || hasCtl(parsed.name)) {
    add('CJ007', `name 含非 token 字符：${JSON.stringify(parsed.name)}`);
  }
  if (hasCtl(parsed.value) || parsed.value.includes(';')) {
    add('CJ007', 'value 含控制字符或分号');
  }
  if (parsed.name.length + parsed.value.length > MAX_COOKIE_BYTES) {
    add('CJ006', `name+value ${parsed.name.length + parsed.value.length} 字节 > ${MAX_COOKIE_BYTES}`);
  }

  // ── Domain ────────────────────────────────────────────────────
  const rawDomain = parsed.attrs.domain;
  let domain = null;
  let hostOnly = true;
  if (rawDomain !== null) {
    const d = rawDomain.toLowerCase().replace(/^\./, '').replace(/\.$/, '');
    if (d === '') add('CJ004', 'Domain 为空');
    else if (isIpHost(host)) add('CJ004', 'IP 主机不能设置 Domain 属性');
    else if (!domainMatch(host, d)) add('CJ004', `Domain=${d} 不覆盖当前主机 ${host}`);
    else if (isPublicSuffix(d)) add('CJ005', `Domain=${d} 是公共后缀，浏览器会拒绝`);
    else {
      domain = d;
      hostOnly = false;
    }
  } else {
    domain = host;
  }

  // ── Path ──────────────────────────────────────────────────────
  let path = '/';
  const rawPath = parsed.attrs.path;
  if (typeof rawPath === 'string' && rawPath.startsWith('/')) {
    path = rawPath;
  } else {
    path = defaultPath(requestPath);
    if (rawPath === null) {
      if (path !== '/') add('CJ011', `未写 Path，默认路径 ${path} 比 / 窄`);
    } else {
      add('CJ011', `Path=${JSON.stringify(rawPath)} 不以 / 开头，按默认路径 ${path} 处理`);
    }
  }

  // ── 前缀与安全属性 ────────────────────────────────────────────
  const secureAttr = parsed.attrs.secure === true;
  if (parsed.name.startsWith('__Secure-') && !secureAttr) {
    add('CJ003', '__Secure- 前缀要求 Secure');
  }
  if (parsed.name.startsWith('__Host-')) {
    if (!secureAttr) add('CJ002', '__Host- 前缀要求 Secure');
    else if (path !== '/') add('CJ002', `__Host- 前缀要求 Path=/，实际 ${path}`);
    else if (rawDomain !== null) add('CJ002', '__Host- 前缀禁止 Domain 属性');
  }
  if (parsed.attrs.sameSite === 'none' && !secureAttr) {
    add('CJ001', 'SameSite=None 必须同时带 Secure');
  }
  if (parsed.attrs.partitioned && !secureAttr) {
    add('CJ010', 'Partitioned 必须同时带 Secure');
  }
  if (secureAttr && !input.secure) {
    add('CJ008', '在不安全上下文（非 https、非 localhost）设置 Secure');
  }

  // ── 过期时间 ──────────────────────────────────────────────────
  let expiresAt = null;
  let expiryUnknown = false;
  let immediateDelete = false;
  const maxAge = parsed.attrs.maxAge;
  if (maxAge !== null) {
    if (typeof maxAge === 'number') {
      if (maxAge <= 0) immediateDelete = true;
      else if (nowMs === null) expiryUnknown = true;
      else expiresAt = nowMs + maxAge * 1000;
    } else {
      add('CJ009', `Max-Age=${JSON.stringify(maxAge.invalid)} 不是整数，已忽略`);
    }
  }
  if (expiresAt === null && !expiryUnknown && !immediateDelete && parsed.attrs.expires !== null) {
    const ms = parseCookieDate(parsed.attrs.expires);
    if (ms === null) add('CJ009', `Expires=${JSON.stringify(parsed.attrs.expires)} 无法解析，退化成会话 cookie`);
    else expiresAt = ms;
  }
  if (expiryUnknown) add('CJ041', 'Max-Age 是相对时间，录制里没有时间基准，无法判定是否过期');

  // ── 拒收 ──────────────────────────────────────────────────────
  const blocking = codes.filter((c) => c.code !== 'CJ009' && c.code !== 'CJ011' && c.code !== 'CJ041');
  if (blocking.length > 0) {
    return { action: 'rejected', cookie: null, codes: codes.sort(byCode) };
  }

  const cookie = {
    name: parsed.name,
    value: parsed.value,
    domain,
    hostOnly,
    path,
    secure: secureAttr,
    httpOnly: parsed.attrs.httpOnly === true,
    sameSite: parsed.attrs.sameSite,
    partitioned: parsed.attrs.partitioned === true,
    expiresAt,
    expiryUnknown,
    immediateDelete,
    seq: 0,
    createdAt: nowMs,
    storedAt: input.entryIndex ?? null,
    raw: input.line,
  };

  // ── 删除 ──────────────────────────────────────────────────────
  if (immediateDelete || (expiresAt !== null && nowMs !== null && expiresAt <= nowMs)) {
    const id = identityOf(cookie.name, cookie.domain, cookie.path);
    const idx = jar.cookies.findIndex((c) => identityOf(c.name, c.domain, c.path) === id);
    if (idx === -1) {
      const sameName = jar.cookies.filter((c) => c.name === cookie.name);
      add(
        'CJ020',
        sameName.length === 0
          ? `jar 里没有名为 ${cookie.name} 的 cookie，这条删除没有对象`
          : `同名存在 ${sameName.length} 条，但 domain/path 与这条删除不匹配（已存：${sameName
              .map((c) => `${c.domain}${c.path}`)
              .join(' / ')}）`,
      );
      return { action: 'orphan-delete', cookie, codes: codes.sort(byCode) };
    }
    const removed = jar.cookies.splice(idx, 1)[0];
    const leftover = jar.cookies.filter((c) => c.name === cookie.name);
    if (leftover.length > 0) {
      add(
        'CJ021',
        `只删掉 ${removed.domain}${removed.path}，同名还有 ${leftover.length} 条残留（${leftover
          .map((c) => `${c.domain}${c.path}`)
          .join(' / ')}）`,
      );
    }
    return { action: 'deleted', cookie: removed, codes: codes.sort(byCode) };
  }

  // ── 存储（身份相同即原地替换，保留创建序号） ──────────────────
  const id = identityOf(cookie.name, cookie.domain, cookie.path);
  const idx = jar.cookies.findIndex((c) => identityOf(c.name, c.domain, c.path) === id);
  if (idx === -1) {
    cookie.seq = jar.seq;
    jar.seq += 1;
    jar.cookies.push(cookie);
  } else {
    const old = jar.cookies[idx];
    cookie.seq = old.seq;
    cookie.createdAt = old.createdAt;
    if (old.hostOnly && !cookie.hostOnly) {
      add('CJ034', `同名同路径的 host-only cookie 被 Domain=${cookie.domain} 原地升级，作用域扩到整个域`);
    }
    jar.cookies[idx] = cookie;
  }

  return { action: 'stored', cookie, codes: codes.sort(byCode) };
}

function byCode(a, b) {
  return a.code < b.code ? -1 : a.code > b.code ? 1 : 0;
}

// ── 发送判定 ────────────────────────────────────────────────────
// req: { host, path, secure, method, site, mode, nowMs }
function sameSiteDecision(cookie, req) {
  const mode = cookie.sameSite ?? 'lax'; // 浏览器默认 Lax
  if (mode === 'none') return { decision: SEND.SENT, reason: 'SameSite=None' };

  const site = req.site;
  if (site === null) {
    return {
      decision: SEND.UNKNOWN,
      code: 'CJ040',
      reason: '缺少 sec-fetch-site 与可证明的 Origin/Referer，无法判定是否跨站',
    };
  }
  const sameSite = site === 'same-origin' || site === 'same-site';
  if (mode === 'strict') {
    return sameSite
      ? { decision: SEND.SENT, reason: 'SameSite=Strict 且同站' }
      : { decision: SEND.BLOCKED, code: 'CJ032', reason: 'SameSite=Strict 且跨站' };
  }
  // lax
  if (sameSite) return { decision: SEND.SENT, reason: 'SameSite=Lax 且同站' };
  if (site === 'none') {
    return req.method === 'GET' || req.method === 'HEAD'
      ? { decision: SEND.SENT, reason: 'SameSite=Lax + 顶层导航' }
      : { decision: SEND.BLOCKED, code: 'CJ032', reason: 'SameSite=Lax 且跨站非安全方法' };
  }
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    return { decision: SEND.BLOCKED, code: 'CJ032', reason: 'SameSite=Lax 且跨站非安全方法' };
  }
  // 跨站 + 安全方法：是否顶层导航决定放行，只有 sec-fetch-mode 能证明。
  if (req.mode === 'navigate') {
    return { decision: SEND.SENT, reason: 'SameSite=Lax + 顶层导航' };
  }
  if (req.mode === null) {
    return {
      decision: SEND.UNKNOWN,
      code: 'CJ040',
      reason: '跨站安全方法：缺 sec-fetch-mode，无法判定是否顶层导航',
    };
  }
  return { decision: SEND.BLOCKED, code: 'CJ032', reason: `SameSite=Lax 且跨站非导航（mode=${req.mode}）` };
}

export function decideSend(cookie, req) {
  if (cookie.expiryUnknown) {
    return { decision: SEND.UNKNOWN, code: 'CJ041', reason: '过期时间无法判定' };
  }
  if (cookie.expiresAt !== null) {
    if (req.nowMs === null || req.nowMs === undefined) {
      return { decision: SEND.UNKNOWN, code: 'CJ041', reason: '缺少时间基准，无法判定是否过期' };
    }
    if (cookie.expiresAt <= req.nowMs) {
      return { decision: SEND.BLOCKED, code: null, reason: '已过期' };
    }
  }
  if (cookie.secure && !req.secure) {
    return { decision: SEND.BLOCKED, code: 'CJ033', reason: 'Secure cookie 遇到非安全上下文' };
  }
  return sameSiteDecision(cookie, req);
}

export function selectCookies(jar, req) {
  const matched = jar.cookies.filter(
    (c) => domainMatch(req.host, c.domain) && pathMatch(req.path, c.path),
  );
  const live = matched.filter((c) => {
    if (c.immediateDelete) return false;
    if (c.expiresAt === null) return true;
    if (req.nowMs === null || req.nowMs === undefined) return true;
    return c.expiresAt > req.nowMs;
  });
  // 排序：路径长的在前；同长按创建序号（RFC 6265 §5.4 第 2 步）。
  live.sort((a, b) => (b.path.length - a.path.length) || (a.seq - b.seq));

  const items = live.map((cookie) => ({ cookie, ...decideSend(cookie, req) }));
  const sent = items.filter((i) => i.decision === SEND.SENT);
  return {
    items,
    header: sent.map((i) => `${i.cookie.name}=${i.cookie.value}`).join('; '),
    sentCount: sent.length,
    blockedCount: items.filter((i) => i.decision === SEND.BLOCKED).length,
    unknownCount: items.filter((i) => i.decision === SEND.UNKNOWN).length,
  };
}
