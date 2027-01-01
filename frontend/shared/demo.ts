export const SEVERITIES = ['Critical', 'High', 'Medium', 'Low', 'Unrated'] as const;
export type Severity = (typeof SEVERITIES)[number];
export interface Finding { id: string; severity: Severity; title: string; scanner: string; file: string; evidence: string; diff: string; check?: Check; fix?: string; outcome?: Outcome }
// `fix` is the solution Agent 4 can apply; findings with the same value are fixed together.
// `outcome` is Agent 4's result for this finding.
export interface Outcome { status: string; reason: string }
export interface FixResult { folder?: string; findings: Finding[]; problems: string[]; others: string[]; leftOut: string[]; nextSteps: string[] }
// Agent 3's result. Only a 'correct' solution can be approved.
export interface Check { detection: string; solution: string; reason: string; rejected: string[] }
// Wording of the results, used by the page and the PDF report.
export const VERDICT: Record<string, string> = {
  correct: 'Solution verified', manual_review: 'Needs manual review', missing: 'No solution', not_needed: 'No solution needed',
};
export const DETECTED: Record<string, string> = {
  confirmed: 'Problem confirmed in the source code', not_confirmed: 'Problem not found in the source code', not_checked: 'Problem could not be checked again',
};
export const outcomeLabel = (o: Outcome) => (o.status === 'fixed' ? 'Fixed' : 'Not fixed');
export type ScanEvent =
  | { type: 'agent'; agent: number; state: 'running' | 'done' | 'skipped'; note: string }
  | { type: 'error'; message: string }
  | { type: 'findings'; findings: Finding[]; notes?: string[]; summary?: string }; // replaces the whole list
const fixed: Check = { detection: 'confirmed', solution: 'correct', reason: 'The new scan no longer finds the problem.', rejected: [] };
export const findings: Finding[] = [
  { id: 'F-001', severity: 'High', title: 'requests 2.19.0: CVE-2018-18074', scanner: 'OSV-Scanner', file: 'requirements.txt', evidence: 'This version can send the Authorization header after a redirect from HTTPS to HTTP.', diff: '-requests==2.19.0\n+requests==2.32.4', check: fixed, fix: 'FIX-1' },
  { id: 'F-002', severity: 'Unrated', title: 'Hardcoded secret (value hidden)', scanner: 'Gitleaks', file: 'app.py', evidence: 'A credential-like value is written in the source code.', diff: '-API_KEY = "[REDACTED]"\n+API_KEY = os.environ["API_KEY"]', check: fixed, fix: 'FIX-2' },
  { id: 'F-003', severity: 'Medium', title: 'Weak hash: MD5', scanner: 'Semgrep', file: 'demo.py', evidence: 'hashlib.md5 is not safe for security use.', diff: '-hashlib.md5(data)\n+hashlib.sha256(data)', check: { detection: 'confirmed', solution: 'manual_review', reason: 'Check whether stored MD5 values need migration.', rejected: [] } },
];
// Sample data only: shows what a result looks like, no folder is created.
export function demoFix(selected: string[]): FixResult {
  return {
    folder: 'Sample only, no folder was created', problems: [], others: [], leftOut: [], nextSteps: ['Test the fixed project before you use it.'],
    findings: findings.map((f) => ({
      ...f, outcome: !f.fix ? { status: 'manual_review', reason: f.check!.reason }
        : selected.includes(f.fix) ? { status: 'fixed', reason: 'The final scan no longer finds the problem.' }
          : { status: 'not_selected', reason: 'You did not select this issue.' },
    })),
  };
}
export function runDemo(send: (e: ScanEvent) => void) {
  const agent = (n: number, state: 'running' | 'done', note: string): ScanEvent => ({ type: 'agent', agent: n, state, note });
  const steps: ScanEvent[] = [
    agent(0, 'running', 'Running scanners'),
    { type: 'findings', findings: findings.map(({ check, fix, ...f }) => f) },
    agent(0, 'done', '3 findings'),
    agent(1, 'running', 'Preparing fixes'), agent(1, 'done', '3 patches'),
    agent(2, 'running', 'Checking fixes'), { type: 'findings', findings }, agent(2, 'done', '2 correct, 1 need review'),
  ];
  const timers = steps.map((s, i) => setTimeout(() => send(s), 600 * (i + 1)));
  return () => timers.forEach(clearTimeout);
}
