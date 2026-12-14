// 公开 API。每个名字都必须真的能从对应模块导入 —— scripts/check-rules-sync.mjs 会逐个核。
export { isToken, hasCtl, parseSetCookie, parseCookieDate, formatInstant, formatAge } from './parse.mjs';
export {
  isIpHost,
  canonicalHost,
  domainMatch,
  pathMatch,
  defaultPath,
  isPublicSuffix,
  siteOf,
  secureContextOf,
} from './match.mjs';
export { scopeCovers, alwaysBefore, shadowedBy } from './scope.mjs';
export { InputError, siteContext, normalizeRecording } from './input.mjs';
export { MAX_COOKIE_BYTES, SEND, createJar, identityOf, applySetCookie, decideSend, selectCookies } from './jar.mjs';
export { replayRecording } from './replay.mjs';
export { crosscheck } from './crosscheck.mjs';
export { RULES, RULE_BY_CODE, SEVERITY_ORDER, SEVERITY_LABEL, sortFindings } from './rules.mjs';
export { analyze } from './analyze.mjs';
export { renderAnalysis, renderRules, renderJar, renderSend } from './report.mjs';
export { VERDICTS, VERDICT_LABEL, EXIT_CODES, verdictOf, exitCodeOf, gateExit } from './verdict.mjs';
export { displayWidth, padTo, truncateTo } from './text.mjs';
export { VERSION, USAGE, run } from './cli.mjs';
