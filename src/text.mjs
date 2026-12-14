// 终端表格的列宽。纯叶子：不 import 任何内部模块。
//
// 用 [...s] 迭代而不是 s.length：后者按 UTF-16 码元计数，emoji 会算成 2，
// 而 CJK 明明占两列却只算 1 —— 两种错法方向相反，表格一定歪。
const WIDE =
  /[\u1100-\u115f\u2e80-\ua4cf\ua960-\ua97f\uac00-\ud7a3\uf900-\ufaff\ufe10-\ufe19\ufe30-\ufe6f\uff00-\uff60\uffe0-\uffe6\u{1f300}-\u{1f64f}\u{1f900}-\u{1f9ff}]/u;

export function displayWidth(s) {
  let n = 0;
  for (const ch of String(s)) n += WIDE.test(ch) ? 2 : 1;
  return n;
}

export function padTo(s, width) {
  const text = String(s);
  return text + ' '.repeat(Math.max(0, width - displayWidth(text)));
}

export function truncateTo(s, width) {
  const text = String(s);
  if (displayWidth(text) <= width) return text;
  let out = '';
  let used = 0;
  for (const ch of text) {
    const w = WIDE.test(ch) ? 2 : 1;
    if (used + w > width - 1) break;
    out += ch;
    used += w;
  }
  return `${out}…`;
}
