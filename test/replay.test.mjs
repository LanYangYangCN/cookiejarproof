import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { analyze } from '../src/analyze.mjs';
import { replayRecording } from '../src/replay.mjs';
import { crosscheck } from '../src/crosscheck.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const EXAMPLES = join(ROOT, 'examples');

function load(name) {
  return JSON.parse(readFileSync(join(EXAMPLES, name), 'utf8'));
}

test('每个夹具上，两套实现的结论逐请求一致', () => {
  const files = readdirSync(EXAMPLES).filter((f) => f.endsWith('.json') || f.endsWith('.har'));
  assert.ok(files.length >= 14, `夹具太少（${files.length}），这项检查会真空通过`);
  for (const f of files) {
    const result = analyze(load(f));
    assert.equal(result.crosscheck.ok, true, `${f} 两套实现不一致：${JSON.stringify(result.crosscheck.mismatches.slice(0, 2))}`);
  }
});

test('独立实现对同一份录制给出同样的 Cookie 头（不经过 analyze）', () => {
  const rec = load('login-logout.json');
  const norm = analyze(rec);
  const second = replayRecording(norm.entries);
  assert.equal(second.requests.length, norm.requests.length);
  assert.equal(second.requests[3].header, norm.requests[3].header);
  assert.match(second.requests[3].header, /^theme=dark; sid=v2; sid=v1$/);
});

test('路径边界上的分歧会被抓到：/api 与 /api/v2', () => {
  const rec = {
    version: 1,
    entries: [
      {
        method: 'GET',
        url: 'https://app.example.com/api/v2/list',
        startedAt: '2026-03-01T08:00:00Z',
        headers: { 'sec-fetch-site': 'same-origin' },
        response: { status: 200, headers: { 'set-cookie': 'sid=deep; Path=/api/v2' } },
      },
      {
        method: 'GET',
        url: 'https://app.example.com/api/v2/list',
        startedAt: '2026-03-01T08:00:01Z',
        headers: { 'sec-fetch-site': 'same-origin' },
        response: { status: 200, headers: {} },
      },
      {
        method: 'GET',
        url: 'https://app.example.com/apix',
        startedAt: '2026-03-01T08:00:02Z',
        headers: { 'sec-fetch-site': 'same-origin' },
        response: { status: 200, headers: {} },
      },
    ],
  };
  const result = analyze(rec);
  assert.equal(result.crosscheck.ok, true);
  assert.equal(result.requests[1].header, 'sid=deep');
  // /apix 不是 /api 的子路径，绝不能带上 deep
  assert.equal(result.requests[2].header, '');
});

test('crosscheck 在两边对不上时必须返回 ok:false', () => {
  const entries = [
    { index: 0, host: 'app.example.com', path: '/', secure: true, method: 'GET', site: 'same-origin', mode: null, timeMs: 0, dateMs: null, hasResponse: true, setCookies: [] },
  ];
  const fakePrimary = [{ index: 0, header: 'sid=伪造', items: [] }];
  const cc = crosscheck(entries, fakePrimary);
  assert.equal(cc.ok, false);
  assert.equal(cc.mismatches[0].field, 'header');
});
