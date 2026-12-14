// CLI。所有退出码都走 process.exitCode，不用 process.exit()：
// 管道场景（`cookiejarproof analyze x | head`）下 process.exit() 会丢掉尚未 flush 的 stdout。
// 这条在 deadlineproof 上踩过：小输出测不出来，大输出才丢。

import { readFileSync } from 'node:fs';
import { analyze } from './analyze.mjs';
import { selectCookies } from './jar.mjs';
import { canonicalHost, secureContextOf } from './match.mjs';
import { renderAnalysis, renderJar, renderRules, renderSend } from './report.mjs';
import { gateExit } from './verdict.mjs';

export const VERSION = '0.1.0';

export const USAGE = `cookiejarproof ${VERSION} —— 从 HTTP 录制反推 cookie jar 的真实行为

用法
  cookiejarproof analyze <recording.json> [--json] [--fail-on warning|error|any|none]
  cookiejarproof send <recording.json> --url <url> [--method GET] [--site S] [--mode M]
  cookiejarproof jar <recording.json>
  cookiejarproof rules

  recording.json 支持 HAR（log.entries）与简化格式（entries）两种。
  --site   same-origin | same-site | cross-site | none   不传即为"未知"，会弃权
  --mode   navigate | cors | no-cors | same-origin        跨站安全方法需要它才能判定

退出码
  0  未发现问题（或只有提示）
  1  发现问题
  2  用法错误
  3  证据不足，结论不完整（屏幕上仍然列出所有已坐实的问题）
`;

const FLAGS = {
  analyze: new Set(['json', 'fail-on']),
  send: new Set(['url', 'method', 'site', 'mode']),
  jar: new Set([]),
  rules: new Set([]),
};

const FAIL_ON = new Set(['warning', 'error', 'any', 'none']);
const SITE_VALUES = new Set(['same-origin', 'same-site', 'cross-site', 'none']);

function parseArgv(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      const key = eq === -1 ? a.slice(2) : a.slice(2, eq);
      let value = eq === -1 ? true : a.slice(eq + 1);
      if (eq === -1 && i + 1 < argv.length && !argv[i + 1].startsWith('--')) {
        value = argv[i + 1];
        i += 1;
      }
      flags[key] = value;
    } else if (a.startsWith('-') && a.length > 1) {
      flags[a.slice(1)] = true;
    } else {
      positional.push(a);
    }
  }
  return { positional, flags };
}

function fail(message) {
  return { code: 2, output: `${message}\n\n${USAGE}` };
}

function loadRecording(path) {
  let text;
  try {
    text = readFileSync(path, 'utf8');
  } catch (err) {
    return { error: `读不到文件：${path}（${err.code ?? err.message}）` };
  }
  try {
    return { data: JSON.parse(text) };
  } catch (err) {
    return { error: `不是合法 JSON：${err.message}` };
  }
}

export function run(argv) {
  const { positional, flags } = parseArgv(argv);

  if (flags.version === true || flags.v === true) {
    return { code: 0, output: `cookiejarproof ${VERSION}` };
  }
  if (flags.help === true || flags.h === true || positional.length === 0) {
    return { code: positional.length === 0 ? 2 : 0, output: USAGE };
  }

  const [command, ...rest] = positional;
  if (!Object.hasOwn(FLAGS, command)) {
    return fail(`未知子命令：${command}`);
  }
  const unknown = Object.keys(flags).filter((k) => !FLAGS[command].has(k));
  if (unknown.length > 0) {
    return fail(`未知选项：${unknown.map((k) => `--${k}`).join(' ')}`);
  }
  // rules 是纯描述型命令：它不读任何录制文件。
  // 放在「需要且只需要一个录制文件」之前，否则一条正确的 `cookiejarproof rules`
  // 会被判成用法错误、退出 2 —— 屏幕上还会说「需要一个录制文件」，而这条命令根本不要文件。
  if (command === 'rules') {
    if (rest.length !== 0) return fail('rules 不接受录制文件');
    return { code: 0, output: renderRules() };
  }

  if (rest.length !== 1) {
    return fail(`${command} 需要且只需要一个录制文件`);
  }

  const loaded = loadRecording(rest[0]);
  if (loaded.error) return fail(loaded.error);

  let result;
  try {
    result = analyze(loaded.data);
  } catch (err) {
    return fail(`录制无法解析：${err.message}`);
  }

  if (command === 'analyze') {
    const failOn = flags['fail-on'] === undefined ? 'warning' : String(flags['fail-on']);
    if (!FAIL_ON.has(failOn)) return fail(`--fail-on 只能是 warning / error / any / none，收到 ${failOn}`);
    const code = gateExit(result, failOn);
    if (flags.json === true) {
      return {
        code,
        output: JSON.stringify(
          {
            verdict: result.verdict,
            exitCode: code,
            counters: result.counters,
            crosscheck: { ok: result.crosscheck.ok, mismatches: result.crosscheck.mismatches },
            findings: result.findings,
            requests: result.requests.map((r) => ({
              index: r.index,
              method: r.method,
              url: r.url,
              header: r.header,
              conclusive: r.conclusive,
              items: r.items.map((it) => ({
                name: it.cookie.name,
                domain: it.cookie.domain,
                path: it.cookie.path,
                decision: it.decision,
                code: it.code ?? null,
                reason: it.reason,
              })),
            })),
          },
          null,
          2,
        ),
      };
    }
    return { code, output: renderAnalysis(result, { label: rest[0] }) };
  }

  if (command === 'jar') {
    // 描述型命令：成功就是 0。继承推断型命令的退出码会让「jar 打出来一屏状态、
    // 退出 1，而屏幕上没有任何一行解释为什么」—— 这正是 shardproof 修过的那个坑。
    return {
      code: 0,
      output: `${renderJar(result.jar, { when: `回放结束（${result.entries.length} 条请求）`, nowMs: result.lastClock })}\n退出码 0`,
    };
  }

  // send
  if (typeof flags.url !== 'string') return fail('send 需要 --url');
  let url;
  try {
    url = new URL(flags.url);
  } catch {
    return fail(`--url 不是合法 URL：${flags.url}`);
  }
  const site = flags.site === undefined ? null : String(flags.site);
  if (site !== null && !SITE_VALUES.has(site)) return fail(`--site 只能是 ${[...SITE_VALUES].join(' / ')}`);
  const mode = flags.mode === undefined ? null : String(flags.mode);
  const method = String(flags.method ?? 'GET').toUpperCase();
  const req = {
    host: canonicalHost(url.hostname),
    path: url.pathname === '' ? '/' : url.pathname,
    secure: secureContextOf(url),
    method,
    site,
    mode,
    nowMs: result.lastClock,
  };
  const selection = selectCookies(result.jar, req);
  const rendered = renderSend(selection, req, { url: flags.url });
  return { code: rendered.code, output: rendered.text };
}
