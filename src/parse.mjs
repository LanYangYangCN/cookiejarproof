// Set-Cookie 行与 cookie-date 的解析。纯叶子：不 import 任何内部模块。
//
// 这里刻意不自己发明宽松语法：
//   - name 必须是 token（RFC 7230），否则浏览器整条丢弃；
//   - value 允许逗号、引号、空格，但不允许控制字符与分号；
//   - 属性解析"最后一个同名属性胜出"（RFC 6265 §5.3 第 1 步原文就是 last）；
//   - cookie-date 用 §5.1.1 的逐 token 算法，而不是 Date.parse ——
//     V8 的 Date.parse 会把 "0" 解析成 2000-01-01，于是 "Expires=0" 从
//     「无法解析」变成「2000 年过期」，结论方向整个反了。

const TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const CTL_RE = /[\u0000-\u0008\u000a-\u001f\u007f]/;
const MONTHS = ['jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec'];

export function isToken(s) {
  return TOKEN_RE.test(String(s));
}

export function hasCtl(s) {
  return CTL_RE.test(String(s));
}

// RFC 6265 §5.2。返回 ok:false 表示"整条丢弃"，而不是"属性无效"。
export function parseSetCookie(line) {
  const raw = String(line ?? '');
  const semi = raw.indexOf(';');
  const head = semi === -1 ? raw : raw.slice(0, semi);
  const tail = semi === -1 ? '' : raw.slice(semi + 1);

  const eq = head.indexOf('=');
  if (eq <= 0) return { ok: false, reason: 'no-name-value-pair', raw };

  const name = head.slice(0, eq).trim();
  const value = head.slice(eq + 1).trim();
  if (name === '') return { ok: false, reason: 'empty-name', raw };

  const attrs = { domain: null, path: null, maxAge: null, expires: null, secure: false, httpOnly: false, sameSite: null, partitioned: false, unknown: [] };
  const problems = [];

  for (const part of tail.split(';')) {
    const text = part.trim();
    if (text === '') continue;
    const i = text.indexOf('=');
    const an = (i === -1 ? text : text.slice(0, i)).trim().toLowerCase();
    const av = i === -1 ? '' : text.slice(i + 1).trim();
    if (an === '') continue;
    if (an === 'expires') {
      attrs.expires = av;
    } else if (an === 'max-age') {
      attrs.maxAge = /^-?\d+$/.test(av) ? Number(av) : { invalid: av };
    } else if (an === 'domain') {
      attrs.domain = av;
    } else if (an === 'path') {
      attrs.path = av;
    } else if (an === 'secure') {
      attrs.secure = true;
    } else if (an === 'httponly') {
      attrs.httpOnly = true;
    } else if (an === 'samesite') {
      attrs.sameSite = av.toLowerCase();
    } else if (an === 'partitioned') {
      attrs.partitioned = true;
    } else {
      attrs.unknown.push(an);
    }
  }

  if (attrs.sameSite !== null && !['strict', 'lax', 'none'].includes(attrs.sameSite)) {
    problems.push({ code: 'same-site-unknown-value', value: attrs.sameSite });
  }

  return { ok: true, raw, name, value, attrs, problems };
}

// RFC 6265 §5.1.1 的 cookie-date 算法。解析失败返回 null（调用方必须当成"属性被忽略"，
// 不是"整条丢弃"）。
export function parseCookieDate(input) {
  const text = String(input ?? '');
  if (text.trim() === '') return null;
  const tokens = text.split(/[\u0009\u0020-\u002f\u003b-\u0040\u005b-\u0060\u007b-\u007e]+/).filter((t) => t !== '');

  let time = null;
  let day = null;
  let month = null;
  let year = null;

  for (const t of tokens) {
    if (time === null) {
      const m = /^(\d{1,2}):(\d{1,2}):(\d{1,2})/.exec(t);
      if (m) {
        time = [Number(m[1]), Number(m[2]), Number(m[3])];
        continue;
      }
    }
    if (day === null && /^\d{1,2}$/.test(t)) {
      day = Number(t);
      continue;
    }
    if (month === null && t.length >= 3 && MONTHS.includes(t.slice(0, 3).toLowerCase())) {
      month = MONTHS.indexOf(t.slice(0, 3).toLowerCase());
      continue;
    }
    if (year === null && /^\d{2,4}$/.test(t)) {
      year = Number(t);
      continue;
    }
  }

  if (time === null || day === null || month === null || year === null) return null;

  // 两位年份：70–99 → 19xx，0–69 → 20xx（§5.1.1 第 7 步）。
  if (String(year).length <= 2) year += year >= 70 ? 1900 : 2000;
  if (year < 1601) return null;
  if (day < 1 || day > 31) return null;
  if (time[0] > 23 || time[1] > 59 || time[2] > 59) return null;

  return Date.UTC(year, month, day, time[0], time[1], time[2]);
}

export function formatInstant(ms) {
  if (ms === null || ms === undefined) return '会话';
  return `${new Date(ms).toISOString().replace('.000Z', 'Z')}`;
}

export function formatAge(ms) {
  if (ms === null || ms === undefined) return '—';
  const abs = Math.abs(ms);
  const sign = ms < 0 ? '-' : '';
  if (abs < 1000) return `${sign}${abs}ms`;
  if (abs < 60000) return `${sign}${Math.round(abs / 1000)}s`;
  if (abs < 3600000) return `${sign}${Math.round(abs / 60000)}min`;
  if (abs < 86400000) return `${sign}${Math.round(abs / 3600000)}h`;
  return `${sign}${Math.round(abs / 86400000)}d`;
}
