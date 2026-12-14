// 匹配集的包含关系 —— 「A 能到达的主机集合 ⊆ B 能到达的主机集合」。
// 这是"影子 cookie"能变成可判定定理的全部依据，不依赖任何请求样本。
//
// 直觉版本（"路径更长就更具体"）在这里是错的：路径更长只会让匹配集更小，
// 所以**长路径永远无法遮蔽短路径**。真正的遮蔽只能来自域：
// 同路径、同名字，一条 host-only 或子域 cookie 被父域 cookie 压住。

import { canonicalHost, domainMatch } from './match.mjs';

// outer 的匹配集是否覆盖 inner 的匹配集。
export function scopeCovers(inner, outer) {
  const a = { domain: canonicalHost(inner.domain), hostOnly: inner.hostOnly };
  const b = { domain: canonicalHost(outer.domain), hostOnly: outer.hostOnly };

  if (a.hostOnly) {
    // a 只到达 a.domain 这一个主机。
    if (b.hostOnly) return b.domain === a.domain;
    return domainMatch(a.domain, b.domain);
  }
  // a 是一个域 cookie：至少到达两个主机，任何 host-only 的 b 都盖不住它。
  if (b.hostOnly) return false;
  return a.domain === b.domain || a.domain.endsWith(`.${b.domain}`);
}

// 同名同路径下，b 是否一定排在 a 前面（从而 a 永远不是第一个）。
// 排序键是（路径长度降序，创建序号升序）；同路径时只剩创建序号。
export function alwaysBefore(a, b) {
  if (a.path !== b.path) return false;
  if (a.seq === b.seq) return false;
  return b.seq < a.seq;
}

export function shadowedBy(a, b) {
  if (a.name !== b.name) return false;
  if (a.path !== b.path) return false;
  if (!scopeCovers(a, b)) return false;
  return alwaysBefore(a, b);
}
