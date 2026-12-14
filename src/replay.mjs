// 独立实现（第二意见）。**不 import** jar.mjs / match.mjs / scope.mjs。
//
// 为什么要写两遍：这一族的判据全是"边界差一位就翻转"的类型，而写测试的人
// 和写实现的人是同一个大脑 —— 同一个误解会同时污染实现和测试。
// 两条独立路径（补尾斜杠法 / 标签数组法 / 查表法）在同一个录制上逐请求比对，
// 不一致就弃权（CJ043），而不是挑一个"看起来对"的。
//
// 互证覆盖的是「匹配 + 排序 + 发送判定」；Set-Cookie 的解析是两边共用的输入归一化，
// 不在互证范围内 —— 这一点写在 ARCHITECTURE.md 里，不许含糊。

import { parseCookieDate, parseSetCookie } from './parse.mjs';

const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;

function dirForm(p) {
  return p.endsWith('/') ? p : `${p}/`;
}

function hostCovers(host, cookieHost, hostOnly) {
  const h = String(host).toLowerCase();
  const c = String(cookieHost).toLowerCase();
  if (hostOnly) return h === c;
  if (h === c) return true;
  if (IPV4.test(h) || h.includes(':') || h.startsWith('[')) return false;
  const hl = h.split('.');
  const cl = c.split('.');
  if (cl.length > hl.length) return false;
  for (let i = 1; i <= cl.length; i += 1) {
    if (hl[hl.length - i] !== cl[cl.length - i]) return false;
  }
  return true;
}

function pathCovers(reqPath, cookiePath) {
  if (reqPath === cookiePath) return true;
  return reqPath.startsWith(dirForm(cookiePath));
}

const SAME_SITE_OK = { 'same-origin': true, 'same-site': true, 'cross-site': false, none: false };

function verdict(record, req) {
  if (record.expiryUnknown) return ['unknown', 'CJ041'];
  if (record.expire !== null && req.nowMs !== null && record.expire <= req.nowMs) return ['blocked', null];
  if (record.secure && !req.secure) return ['blocked', 'CJ033'];
  const mode = record.sameSite === null ? 'lax' : record.sameSite;
  if (mode === 'none') return ['sent', null];
  if (req.site === null) return ['unknown', 'CJ040'];
  const sameSite = SAME_SITE_OK[req.site] === true;
  if (mode === 'strict') return sameSite ? ['sent', null] : ['blocked', 'CJ032'];
  if (sameSite) return ['sent', null];
  const safe = req.method === 'GET' || req.method === 'HEAD';
  if (!safe) return ['blocked', 'CJ032'];
  if (req.site === 'none') return ['sent', null];
  if (req.mode === 'navigate') return ['sent', null];
  if (req.mode === null) return ['unknown', 'CJ040'];
  return ['blocked', 'CJ032'];
}

export function replayRecording(entries) {
  const store = [];
  let seq = 1;
  const requests = [];

  for (const entry of entries) {
    const nowMs = entry.timeMs ?? entry.dateMs ?? null;
    const req = { host: entry.host, path: entry.path, secure: entry.secure, method: entry.method, site: entry.site, mode: entry.mode, nowMs };

    const picked = [];
    for (const r of store) {
      if (!hostCovers(req.host, r.host, r.hostOnly)) continue;
      if (!pathCovers(req.path, r.path)) continue;
      if (r.expire !== null && req.nowMs !== null && r.expire <= req.nowMs) continue;
      if (r.immediateDelete) continue;
      picked.push(r);
    }
    picked.sort((a, b) => (b.path.length - a.path.length) || (a.seq - b.seq));

    const decisions = picked.map((r) => {
      const [decision, code] = verdict(r, req);
      return { key: `${r.name}@${r.host}${r.path}`, name: r.name, decision, code };
    });
    const header = decisions
      .filter((d) => d.decision === 'sent')
      .map((d) => `${d.name}=${picked.find((p) => `${p.name}@${p.host}${p.path}` === d.key).value}`)
      .join('; ');

    requests.push({ index: entry.index, header, decisions });

    if (!entry.hasResponse) continue;

    for (const line of entry.setCookies) {
      const parsed = parseSetCookie(line);
      if (!parsed.ok) continue;
      const name = parsed.name;
      const value = parsed.value;
      // 与主实现同样的接收侧硬约束：名字必须是 token，值不许带控制字符与分号，
      // 长度上限 4096。这里刻意重写一遍正则，而不是从主实现 import ——
      // 两边共用同一个校验函数时，校验本身的错误就永远不会被互证抓到。
      if (!/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(name)) continue;
      if (/[\u0000-\u001f\u007f;]/.test(value)) continue;
      if (name.length + value.length > 4096) continue;

      let cookieHost = req.host;
      let hostOnly = true;
      if (parsed.attrs.domain !== null) {
        const d = parsed.attrs.domain.toLowerCase().replace(/^\./, '').replace(/\.$/, '');
        if (d === '' || !hostCovers(req.host, d, false)) continue;
        cookieHost = d;
        hostOnly = false;
      }
      let cookiePath = null;
      if (typeof parsed.attrs.path === 'string' && parsed.attrs.path.startsWith('/')) cookiePath = parsed.attrs.path;
      else {
        const p = req.path.startsWith('/') ? req.path : '/';
        const cut = p.lastIndexOf('/');
        cookiePath = cut === 0 ? '/' : p.slice(0, cut);
      }

      const secure = parsed.attrs.secure === true;
      if (parsed.attrs.sameSite === 'none' && !secure) continue;
      if (parsed.attrs.partitioned && !secure) continue;
      if (name.startsWith('__Secure-') && !secure) continue;
      if (name.startsWith('__Host-') && (!secure || cookiePath !== '/' || parsed.attrs.domain !== null)) continue;
      if (secure && !req.secure) continue;

      let expire = null;
      let expiryUnknown = false;
      let immediateDelete = false;
      if (parsed.attrs.maxAge !== null && typeof parsed.attrs.maxAge === 'number') {
        if (parsed.attrs.maxAge <= 0) immediateDelete = true;
        else if (nowMs === null) expiryUnknown = true;
        else expire = nowMs + parsed.attrs.maxAge * 1000;
      } else if (parsed.attrs.expires !== null) {
        expire = parseCookieDate(parsed.attrs.expires);
      }

      const key = `${name}@${cookieHost}${cookiePath}`;
      const at = store.findIndex((r) => `${r.name}@${r.host}${r.path}` === key);
      if (immediateDelete || (expire !== null && nowMs !== null && expire <= nowMs)) {
        if (at !== -1) store.splice(at, 1);
        continue;
      }
      const record = {
        name,
        value,
        host: cookieHost,
        hostOnly,
        path: cookiePath,
        secure,
        sameSite: parsed.attrs.sameSite,
        expire,
        expiryUnknown,
        immediateDelete,
        seq: at === -1 ? seq : store[at].seq,
      };
      if (at === -1) {
        seq += 1;
        store.push(record);
      } else {
        store[at] = record;
      }
    }
  }

  return { requests };
}
