// 结论与退出码。证据层优先于行为层 —— 这条规则在这里落地：
// 只要有弃权码，结论就是"不完整"，退出码 3，哪怕屏幕上同时躺着两条确凿的错误。
// 理由：结论不可信时，"门禁红了"这个结论本身不值得信；但屏幕上的每一条错误仍然成立，
// 所以报告必须照常列出它们，CI 也必须把 3 当成失败（非 0 即失败）。

const ABSTAIN_CODES = new Set(['CJ040', 'CJ041', 'CJ042', 'CJ043']);

export const VERDICTS = {
  CLEAN: 'clean',
  NOTES: 'notes',
  WARNING: 'warning',
  ERROR: 'error',
  ABSTAINED: 'abstained',
};

export const VERDICT_LABEL = {
  clean: '未发现问题',
  notes: '只有提示',
  warning: '有警告',
  error: '有错误',
  abstained: '结论不完整',
};

export const EXIT_CODES = {
  clean: 0,
  notes: 0,
  warning: 1,
  error: 1,
  abstained: 3,
  usage: 2,
};

export function verdictOf(findings) {
  if (findings.some((f) => ABSTAIN_CODES.has(f.code))) return VERDICTS.ABSTAINED;
  if (findings.some((f) => f.severity === 'error')) return VERDICTS.ERROR;
  if (findings.some((f) => f.severity === 'warning')) return VERDICTS.WARNING;
  if (findings.length > 0) return VERDICTS.NOTES;
  return VERDICTS.CLEAN;
}

export function exitCodeOf(verdict) {
  return EXIT_CODES[verdict] ?? 2;
}

// --fail-on 只调节"问题层"的严格度，不碰证据层。
export function gateExit(result, failOn = 'warning') {
  if (result.verdict === VERDICTS.ABSTAINED) return EXIT_CODES.abstained;
  if (failOn === 'none') return 0;
  if (failOn === 'any') return result.findings.length > 0 ? 1 : 0;
  if (failOn === 'error') return result.findings.some((f) => f.severity === 'error') ? 1 : 0;
  return result.exitCode;
}
