import { execFile, spawn, type ChildProcess } from 'node:child_process';
import { readFileSync, existsSync } from 'node:fs';
import path from 'node:path';
import type { Finding, FixResult, ScanEvent, Severity } from '../shared/demo';

// Inside the team repo the agents are one folder up. SAMPLE=1 forces sample data.
const parent = path.resolve(import.meta.dirname, '..', '..');
export const REPO = process.env.SAMPLE === '1' ? undefined
  : process.env.AGENT_REPO ?? (existsSync(path.join(parent, 'src', 'detection_agent.py')) ? parent : undefined);

function python() {
  const venv = path.join(REPO!, '.ve_SecureDev', 'Scripts', 'python.exe');
  return process.env.PYTHON ?? (existsSync(venv) ? venv : 'python');
}

// Agent 1 looks for semgrep on PATH; a virtual environment has it next to python.exe.
function agentEnv() {
  const env: NodeJS.ProcessEnv = { ...process.env, PYTHONIOENCODING: 'utf-8' };
  if (path.isAbsolute(python())) {
    const key = Object.keys(env).find((k) => k.toUpperCase() === 'PATH') ?? 'PATH';
    env[key] = path.dirname(python()) + path.delimiter + (env[key] ?? '');
  }
  return env;
}

function severity(f: any): Severity {
  const score = parseFloat(f.severity_score);
  if (!Number.isNaN(score)) return score >= 9 ? 'Critical' : score >= 7 ? 'High' : score >= 4 ? 'Medium' : 'Low';
  return ({ ERROR: 'High', WARNING: 'Medium', INFO: 'Low' } as Record<string, Severity>)[f.severity] ?? 'Unrated';
}

// Combines the agents' reports into the findings shown on the page.
function toFindings(target: string, detection: any, remediation?: any, verification?: any, fixed?: any): Finding[] {
  const explained = new Map<string, string>((detection.analysis.findings ?? []).map((a: any) => [a.finding_id, a.explanation]));
  const seen = new Map<string, number>();
  const rows: any[] = [...(fixed?.fixed ?? []).map((x: any) => ({ ...x, status: 'fixed' })), ...(fixed?.unfixed ?? [])];
  // Agent 4 accepts a solution only when it is correct for every finding it solves.
  const fixable = (id: string) => verification.results.every((x: any) => x.proposal_id !== id || x.solution_check.verdict === 'correct');
  return detection.normalized_evidence.findings.map((f: any): Finding => {
    const raw = f.file ?? f.source_file ?? 'Unknown file';
    const file = (path.isAbsolute(raw) ? path.relative(target, raw) : raw).replaceAll('\\', '/');
    const p = remediation?.proposals.find((x: any) => x.finding_ids.includes(f.finding_id) && (!x.file || x.file === file));
    const r = verification?.results.find((x: any) => x.finding_id === f.finding_id && x.file === file);
    const o = rows.find((x) => x.finding_id === f.finding_id && x.file === file);
    // One advisory can occur in several files; the page needs unique ids.
    const count = (seen.get(f.finding_id) ?? 0) + 1;
    seen.set(f.finding_id, count);
    return {
      id: count > 1 ? `${f.finding_id}-${count}` : f.finding_id, severity: severity(f), title: f.title,
      scanner: f.evidence_sources.map((s: any) => s.scanner).join(' + '), file,
      evidence: explained.get(f.finding_id) ?? (p?.feedback && !p.automated ? undefined : p?.description) ?? 'No explanation available.',
      diff: p ? p.diff ?? p.manual_steps.join('\n') : '',
      check: r && {
        detection: r.detection_check.status, solution: r.solution_check.verdict,
        reason: r.solution_check.reason, rejected: r.rejected_before,
      },
      fix: r?.proposal_id && fixable(r.proposal_id) ? r.proposal_id : undefined,
      outcome: o && { status: o.status, reason: o.reason },
    };
  });
}

const load = (file: string | null) => (file ? JSON.parse(readFileSync(file, 'utf8')) : undefined);

// Runs Agent 4 with the selected solutions. The original project is never changed.
export function runFix(verificationPath: string, selected: string[]) {
  return new Promise<FixResult>((resolve, reject) => {
    const child = spawn(python(), ['-u', 'src/fix_agent.py', '--report', verificationPath, '--select', ...selected], { cwd: REPO, env: agentEnv() });
    let output = '', errors = '';
    child.stdout.setEncoding('utf8').on('data', (d: string) => { output += d; });
    child.stderr.on('data', (d) => { errors = (errors + d).slice(-600); });
    child.on('error', reject);
    child.on('close', (code) => {
      try {
        const saved = output.match(/^\[REPORT\] Saved to: (.+)$/m);
        if (!saved) throw new Error(output.match(/^\[ERROR\] (.+)$/m)?.[1].trim() ?? (errors || `Agent 4 saved no report (exit code ${code})`));
        const report = load(saved[1].trim()), third = load(verificationPath);
        resolve({
          folder: report.fixed_project ?? undefined, problems: report.problems, leftOut: report.left_out, nextSteps: report.next_steps,
          others: report.other_findings.map((f: any) => `${f.title} (${f.file})`),
          findings: toFindings(third.target, load(third.final_detection_report), load(third.final_remediation_report), third, report),
        });
      } catch (e) { reject(e); }
    });
  });
}

export function runAgents(send: (e: ScanEvent) => void, end: () => void, target: string, verified: (reportPath: string) => void) {
  let child: ChildProcess | undefined;
  let stopped = false;

  // Runs one Python agent, forwards its progress lines and returns the report it saved.
  const run = (agent: number, args: string[]) => new Promise<any>((resolve, reject) => {
    if (stopped) return reject(new Error('Scan stopped'));
    send({ type: 'agent', agent, state: 'running', note: 'Starting' });
    child = spawn(python(), ['-u', ...args], { cwd: REPO, env: agentEnv() });
    let report = '', buffer = '', errors = '';
    child.stdout!.setEncoding('utf8').on('data', (chunk: string) => {
      const lines = (buffer + chunk).split(/\r?\n/);
      buffer = lines.pop()!;
      for (const line of lines) {
        const saved = line.match(/^\[REPORT\] Saved to: (.+)$/);
        if (saved) report = saved[1].trim();
        if (/^\[(DETECTION|DONE|WARNING|ERROR|PROCESSOR|AI|AGENT 1|REMEDIATION|VERIFY|FEEDBACK)\]/.test(line)) send({ type: 'agent', agent, state: 'running', note: line });
      }
    });
    child.stderr!.on('data', (d) => { errors = (errors + d).slice(-600); });
    child.on('error', reject);
    child.on('close', (code) => {
      if (report) resolve({ path: report, data: JSON.parse(readFileSync(report, 'utf8')) });
      else reject(new Error(errors || `Agent ${agent + 1} saved no report (exit code ${code})`));
    });
  });

  (async () => {
    const noAi = process.env.NO_AI === '1' ? ['--no-ai'] : [];
    const first = await run(0, ['src/detection_agent.py', target]);
    const found: any[] = first.data.normalized_evidence.findings;
    const failed = first.data.scanner_evidence.filter((s: any) => s.status !== 'completed').map((s: any) => s.scanner);
    if (failed.length) send({ type: 'error', message: `These scanners did not complete: ${failed.join(', ')}. Results are incomplete.` });
    send({ type: 'findings', findings: toFindings(target, first.data) });
    send({ type: 'agent', agent: 0, state: 'done', note: `${found.length} findings` });

    // Agent 2 saves no report when there is nothing to solve.
    let second: any;
    if (found.length) {
      second = await run(1, ['src/remediation_agent.py', '--report', first.path, '--target', target, ...noAi]);
      send({ type: 'findings', findings: toFindings(target, first.data, second.data) });
    }
    send({ type: 'agent', agent: 1, state: 'done', note: `${second?.data.proposals.length ?? 0} solutions` });

    // Agent 3 may have Agents 1 and 2 correct their reports, so show the final ones.
    const { path: thirdPath, data: third } = await run(2, ['src/verification_agent.py', '--report', first.path, '--target', target,
      ...(second ? ['--remediation', second.path] : []), ...noAi]);
    verified(thirdPath);
    send({
      type: 'findings',
      findings: toFindings(target, load(third.final_detection_report), load(third.final_remediation_report), third),
      notes: [
        ...third.removed_findings.map((f: any) => `Removed, not in the source code: ${f.title} (${f.file})`),
        ...third.new_findings.map((f: any) => `${f.origin === 'created_by_solution' ? 'Created by a suggested change' : 'Missed by Agent 1, now added'}: ${f.title} (${f.file})`),
      ],
      summary: third.ai_summary ?? undefined,
    });
    const verdicts = third.summary.agent2;
    const rounds = third.summary.feedback_rounds;
    send({ type: 'agent', agent: 2, state: 'done', note: `${verdicts.correct ?? 0} correct, ${third.results.length - (verdicts.correct ?? 0)} need review${rounds ? `, after ${rounds} feedback round${rounds > 1 ? 's' : ''}` : ''}` });
  })()
    .catch((e) => send({ type: 'error', message: String(e.message ?? e) }))
    .finally(end);

  return () => {
    stopped = true;
    if (!child?.pid || child.exitCode !== null) return;
    // Also stops the scanners and agents that this agent started.
    if (process.platform === 'win32') execFile('taskkill', ['/pid', String(child.pid), '/T', '/F'], () => {});
    else child.kill();
  };
}
