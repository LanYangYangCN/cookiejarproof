// 规则表。每条规则都必须有一个"真的能让它触发"的见证：
// fixture（录制文件）或 mutation（变异编号）。
// scripts/check-rules-sync.mjs 会把每个 fixture 实跑一遍，断言这个 code 真的出现在输出里。
//
// 严重度只有三档，且与退出码的对应关系是单向的：
//   error / warning → 退出码 1；info → 退出码 0（除非它同时是弃权码）。
// 弃权码（CJ040/CJ041/CJ042/CJ043）不按严重度算，一律退出码 3 —— 见 verdict.mjs。

export const RULES = [
  {
    code: 'CJ001',
    severity: 'error',
    title: 'SameSite=None 缺少 Secure（浏览器整条拒收）',
    when: 'Set-Cookie 带 SameSite=None 但没有 Secure',
    witness: { kind: 'fixture', file: 'examples/samesite-none.json' },
  },
  {
    code: 'CJ002',
    severity: 'error',
    title: '__Host- 前缀违规',
    when: '名字以 __Host- 开头，但缺 Secure / Path 不是 / / 带了 Domain',
    witness: { kind: 'fixture', file: 'examples/host-prefix.json' },
  },
  {
    code: 'CJ003',
    severity: 'error',
    title: '__Secure- 前缀违规',
    when: '名字以 __Secure- 开头但没有 Secure',
    witness: { kind: 'fixture', file: 'examples/host-prefix.json' },
  },
  {
    code: 'CJ004',
    severity: 'error',
    title: 'Domain 不覆盖当前主机（或被用在 IP 上）',
    when: 'Domain 为空、Domain 不是 host 的后缀、或 host 是 IP',
    witness: { kind: 'fixture', file: 'examples/bad-domain.json' },
  },
  {
    code: 'CJ005',
    severity: 'error',
    title: 'Domain 是公共后缀',
    when: 'Domain 命中内嵌的公共后缀表（com / co.uk / github.io …）',
    witness: { kind: 'fixture', file: 'examples/bad-domain.json' },
  },
  {
    code: 'CJ006',
    severity: 'error',
    title: 'cookie 超过 4096 字节',
    when: 'name 长度 + value 长度 > 4096',
    witness: { kind: 'fixture', file: 'examples/oversize.json' },
  },
  {
    code: 'CJ007',
    severity: 'error',
    title: 'name 或 value 不合法',
    when: 'name 不是 token / name 为空 / value 含控制字符或分号',
    witness: { kind: 'fixture', file: 'examples/invalid-name.json' },
  },
  {
    code: 'CJ008',
    severity: 'error',
    title: '在不安全上下文设置 Secure',
    when: '响应来自 http:// 且非 localhost，却写了 Secure',
    witness: { kind: 'fixture', file: 'examples/secure-http.json' },
  },
  {
    code: 'CJ009',
    severity: 'warning',
    title: '过期属性无法解析（退化成会话 cookie）',
    when: 'Expires 解析失败，或 Max-Age 不是整数',
    witness: { kind: 'fixture', file: 'examples/expires-bad.json' },
  },
  {
    code: 'CJ010',
    severity: 'error',
    title: 'Partitioned 缺少 Secure',
    when: 'CHIPS 的 Partitioned 属性没有同时带 Secure',
    witness: { kind: 'fixture', file: 'examples/partitioned.json' },
  },
  {
    code: 'CJ011',
    severity: 'info',
    title: 'Path 退化为默认值，作用域变窄',
    when: '没写 Path（默认路径比 / 窄），或 Path 不以 / 开头',
    witness: { kind: 'fixture', file: 'examples/default-path.json' },
  },
  {
    code: 'CJ020',
    severity: 'error',
    title: '删除指令没有命中任何 cookie',
    when: 'Max-Age<=0 或已过期的 Set-Cookie，其 (name, domain, path) 在 jar 里找不到',
    witness: { kind: 'fixture', file: 'examples/login-logout.json' },
  },
  {
    code: 'CJ021',
    severity: 'warning',
    title: '删除只命中一部分同名 cookie',
    when: '删除成功，但 jar 里还有同名不同 domain/path 的残留',
    witness: { kind: 'fixture', file: 'examples/login-logout.json' },
  },
  {
    code: 'CJ030',
    severity: 'warning',
    title: 'cookie 被完全遮蔽（永远不是第一个）',
    when: '同名同路径、匹配集被另一条覆盖、且那条创建更早 —— 可判定，不靠抽样',
    witness: { kind: 'fixture', file: 'examples/shadowed.json' },
  },
  {
    code: 'CJ031',
    severity: 'warning',
    title: '单个请求携带多个同名 cookie',
    when: 'Cookie 头里同一个 name 出现两次以上',
    witness: { kind: 'fixture', file: 'examples/shadowed.json' },
  },
  {
    code: 'CJ032',
    severity: 'warning',
    title: 'SameSite 会拦掉这个请求',
    when: '跨站请求 + SameSite=Lax/Strict，且有 sec-fetch-site 或 Origin 作为证据',
    witness: { kind: 'fixture', file: 'examples/cross-site.json' },
  },
  {
    code: 'CJ033',
    severity: 'warning',
    title: 'Secure cookie 不会被发到非安全上下文',
    when: 'https 下设置的 Secure cookie，出现在 http 请求上',
    witness: { kind: 'fixture', file: 'examples/secure-http.json' },
  },
  {
    code: 'CJ034',
    severity: 'warning',
    title: 'host-only cookie 被原地升级成域 cookie',
    when: '同名同路径的 host-only cookie 被带 Domain 的 Set-Cookie 替换（作用域变大）',
    witness: { kind: 'fixture', file: 'examples/shadowed.json' },
  },
  {
    code: 'CJ040',
    severity: 'info',
    title: '跨站上下文无法判定（弃权）',
    when: '缺少 sec-fetch-site / Origin，或跨站安全方法缺少 sec-fetch-mode',
    witness: { kind: 'fixture', file: 'examples/unknown-site.json' },
  },
  {
    code: 'CJ041',
    severity: 'info',
    title: '缺少时间基准（弃权）',
    when: 'Max-Age 是相对时间，但录制里既没有 startedDateTime 也没有 Date 响应头',
    witness: { kind: 'fixture', file: 'examples/clock-missing.json' },
  },
  {
    code: 'CJ042',
    severity: 'info',
    title: 'jar 无法重建（弃权）',
    when: '录制缺少响应（HAR 里 status=0 或没有 response），之后的 jar 状态不可知',
    witness: { kind: 'fixture', file: 'examples/no-response.json' },
  },
  {
    code: 'CJ043',
    severity: 'info',
    title: '两套实现结论不一致（弃权）',
    when: '主实现与独立实现在某个请求的发送集合/顺序/判定上不同',
    witness: { kind: 'mutation', id: 'M12' },
  },
];

export const RULE_BY_CODE = new Map(RULES.map((r) => [r.code, r]));

export const SEVERITY_ORDER = { error: 0, warning: 1, info: 2 };

export const SEVERITY_LABEL = { error: '错误', warning: '警告', info: '提示' };

export function sortFindings(findings) {
  return [...findings].sort((a, b) => {
    const ea = a.entry ?? -1;
    const eb = b.entry ?? -1;
    if (ea !== eb) return ea - eb;
    const s = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    if (s !== 0) return s;
    return a.code < b.code ? -1 : a.code > b.code ? 1 : 0;
  });
}
