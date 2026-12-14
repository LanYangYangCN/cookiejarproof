// 双实现比对。不一致 = 这次分析的结论不可信，必须弃权，而不是挑一边。
import { replayRecording } from './replay.mjs';

export function crosscheck(entries, primary) {
  const second = replayRecording(entries);
  const mismatches = [];

  for (let i = 0; i < primary.length; i += 1) {
    const a = primary[i];
    const b = second.requests[i];
    if (!b) {
      mismatches.push({ index: a.index, field: 'missing-request', primary: a.header, second: null });
      continue;
    }
    if (a.header !== null && a.header !== b.header) {
      mismatches.push({ index: a.index, field: 'header', primary: a.header, second: b.header });
    }
    const mapB = new Map(b.decisions.map((d) => [d.key, d]));
    for (const item of a.items) {
      const key = `${item.cookie.name}@${item.cookie.domain}${item.cookie.path}`;
      const other = mapB.get(key);
      if (!other) {
        mismatches.push({ index: a.index, field: 'cookie-missing', primary: key, second: null });
        continue;
      }
      if (other.decision !== item.decision) {
        mismatches.push({ index: a.index, field: 'decision', primary: `${key}=${item.decision}`, second: `${key}=${other.decision}` });
      }
    }
    for (const key of mapB.keys()) {
      const exists = a.items.some((it) => `${it.cookie.name}@${it.cookie.domain}${it.cookie.path}` === key);
      if (!exists) mismatches.push({ index: a.index, field: 'cookie-extra', primary: null, second: key });
    }
  }

  return { ok: mismatches.length === 0, mismatches, requests: second.requests.length };
}
