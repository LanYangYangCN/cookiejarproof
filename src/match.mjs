// domain-match / path-match / default-path / 公共后缀。纯叶子：不 import 任何内部模块。
//
// 这三个函数是整个项目的判据底座，错一位结论就整个反了。三条最容易写错的地方：
//   1. path-match 的边界：cookie-path=/foo 不匹配 /foobar，但匹配 /foo/bar。
//      只写 startsWith 会让 /foo 的 cookie 泄漏到 /foobar —— 这是越权，不是小事。
//   2. domain-match 的边界：example.com 不匹配 notexample.com。
//      只写 endsWith 会把 .com 的 cookie 发给 notexample.com。
//   3. IP 主机不能做 domain-match（RFC 明确要求 string 是 host name）。
//      "127.0.0.1".endsWith("0.0.1") 为真，但那是错的。

const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;

export function isIpHost(host) {
  const h = String(host ?? '');
  if (IPV4_RE.test(h)) return true;
  return h.includes(':') || h.startsWith('[');
}

export function canonicalHost(host) {
  let h = String(host ?? '').toLowerCase();
  if (h.startsWith('[') && h.endsWith(']')) h = h.slice(1, -1);
  if (h.endsWith('.')) h = h.slice(0, -1);
  return h;
}

// RFC 6265 §5.1.3。domain 不带前导点。
export function domainMatch(host, domain) {
  const h = canonicalHost(host);
  const d = String(domain ?? '').toLowerCase().replace(/^\./, '');
  if (h === '' || d === '') return false;
  if (h === d) return true;
  if (isIpHost(h)) return false;
  return h.endsWith(`.${d}`);
}

// RFC 6265 §5.1.4。
export function pathMatch(reqPath, cookiePath) {
  const p = String(reqPath ?? '/');
  const c = String(cookiePath ?? '/');
  if (p === c) return true;
  if (!p.startsWith(c)) return false;
  if (c.endsWith('/')) return true;
  return p[c.length] === '/';
}

// RFC 6265 §5.1.4 的默认路径：截到最后一个 "/" 之前；不足两个 "/" 时就是 "/"。
export function defaultPath(reqPath) {
  const p = String(reqPath ?? '');
  if (!p.startsWith('/')) return '/';
  const i = p.lastIndexOf('/');
  if (i === 0) return '/';
  return p.slice(0, i);
}

// 内嵌的常见公共后缀，**不是完整 PSL**。
//
// 取舍：命中才报，未命中一律不报。宁可漏报 —— 把公司内部域名误判成公共后缀，
// 会让所有 cookie 被说成"浏览器会拒收"，工具当场失去可信度。
const PUBLIC_SUFFIXES = new Set([
  'com', 'net', 'org', 'edu', 'gov', 'mil', 'int', 'io', 'co', 'ai', 'dev', 'app', 'sh', 'so', 'run',
  'cn', 'uk', 'jp', 'de', 'fr', 'ru', 'br', 'in', 'au', 'ca', 'us', 'eu', 'nl', 'se', 'no', 'fi',
  'dk', 'pl', 'it', 'es', 'ch', 'at', 'be', 'cz', 'pt', 'gr', 'tr', 'kr', 'tw', 'hk', 'sg', 'nz',
  'za', 'mx', 'ar', 'cl', 'me', 'tv', 'cc', 'xyz', 'top', 'site', 'online', 'shop', 'cloud', 'info',
  'biz', 'name', 'pro', 'mobi', 'asia', 'ltd', 'group', 'tech', 'store', 'blog', 'page', 'link',
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'ltd.uk', 'plc.uk',
  'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp',
  'com.cn', 'net.cn', 'org.cn', 'gov.cn', 'edu.cn', 'ac.cn',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
  'co.nz', 'net.nz', 'org.nz', 'com.br', 'com.mx', 'com.ar', 'co.in', 'net.in', 'org.in',
  'co.za', 'com.tw', 'com.hk', 'com.sg', 'com.tr', 'com.ru', 'co.kr', 'or.kr',
  'github.io', 'gitlab.io', 'vercel.app', 'netlify.app', 'herokuapp.com', 'pages.dev',
  'workers.dev', 'web.app', 'firebaseapp.com', 'appspot.com', 'azurewebsites.net',
  's3.amazonaws.com', 'cloudfront.net', 'ngrok.io', 'ngrok-free.app', 'repl.co', 'glitch.me',
]);

export function isPublicSuffix(domain) {
  return PUBLIC_SUFFIXES.has(String(domain ?? '').toLowerCase().replace(/^\./, ''));
}

// 站点判定用的"可注册域"近似。**只用于把两个主机判成"确定不同站"**，
// 判不出来时必须返回 null 而不是猜 —— 猜错的代价是一条假的 CJ032。
export function siteOf(host) {
  const h = canonicalHost(host);
  if (h === '' || isIpHost(h)) return h;
  const labels = h.split('.');
  for (let take = 2; take <= Math.min(labels.length, 4); take += 1) {
    const tail = labels.slice(-take).join('.');
    if (PUBLIC_SUFFIXES.has(tail)) {
      const need = take + 1;
      return labels.length >= need ? labels.slice(-need).join('.') : h;
    }
  }
  return labels.length >= 2 ? labels.slice(-2).join('.') : h;
}

export function secureContextOf(url) {
  if (url.protocol === 'https:' || url.protocol === 'wss:') return true;
  const host = canonicalHost(url.hostname);
  return host === 'localhost' || host === '127.0.0.1' || host === '::1';
}
