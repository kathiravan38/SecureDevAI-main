import { useEffect, useRef, useState } from 'react';
import { startScan, decide, fixSelected, pickFolder, useFolder as sendFolder, DEMO } from './api';
import { DETECTED, SEVERITIES, VERDICT, outcomeLabel, type Finding, type FixResult, type ScanEvent } from '../shared/demo';
const AGENTS = [
  ['Detection', 'OSV-Scanner, Semgrep and Gitleaks find problems.'],
  ['Solution', 'Qwen3 on Ollama explains them and suggests fixes.'],
  ['Verification', 'Findings and fixes are checked on a copy before you approve them.'],
  ['Fix', 'The issues you select are fixed in a new folder. Your project is not changed.'],
];
const saved = () => { try { return localStorage.getItem('theme'); } catch { return null; } };
export default function App() {
  const [theme, setTheme] = useState(saved() ?? 'dark');
  const [page, setPage] = useState<'home' | 'dash'>('home');
  const [items, setItems] = useState<Finding[]>([]);
  const [review, setReview] = useState<{ notes: string[]; summary?: string }>({ notes: [] });
  const [agents, setAgents] = useState<{ state: string; note: string }[]>([]);
  const [open, setOpen] = useState('F-001');
  const [query, setQuery] = useState('');
  const [status, setStatus] = useState<Record<string, string>>({});
  const [asking, setAsking] = useState('');
  const [note, setNote] = useState('');
  const [error, setError] = useState('');
  const [typed, setTyped] = useState('');
  const [picking, setPicking] = useState(false);
  const [folder, setFolder] = useState<{ path: string; sample: boolean }>();
  const [selected, setSelected] = useState<string[]>([]);
  const [fixing, setFixing] = useState(false);
  const [result, setResult] = useState<FixResult>();
  const stop = useRef<() => void>();
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem('theme', theme); } catch { /* storage blocked */ }
  }, [theme]);
  useEffect(() => () => stop.current?.(), []);
  const scan = () => {
    stop.current?.();
    setPage('dash'); setItems([]); setReview({ notes: [] }); setAgents([]); setStatus({}); setError(''); setAsking(''); setSelected([]); setResult(undefined);
    stop.current = startScan((e: ScanEvent) => {
      if (e.type === 'findings') { setItems(e.findings); setReview({ notes: e.notes ?? [], summary: e.summary }); }
      else if (e.type === 'error') setError(e.message);
      else setAgents((p) => { const n = [...p]; n[e.agent] = e; return n; });
    }, () => setError('Lost the backend connection. Start it with npm run dev, then rescan.'));
  };
  const choose = async () => {
    setPicking(true); setError('');
    try {
      const chosen = await pickFolder();
      if (chosen.path) { setFolder(chosen); scan(); }
    } catch (e) { setError((e as Error).message); setPage('dash'); }
    finally { setPicking(false); }
  };
  const scanTyped = async () => {
    try { setFolder(await sendFolder(typed)); scan(); }
    catch (e) { setError((e as Error).message); setPage('dash'); }
  };
  const act = async (id: string, action: string, text?: string) => {
    if (await decide(id, action, text)) { setStatus((s) => ({ ...s, [id]: action })); setAsking(''); setNote(''); setError(''); }
    else setError('The backend did not save your choice. Try again.');
  };
  const checked = agents[2]?.state === 'done';
  const fixes = [...new Set(items.flatMap((f) => f.fix ?? []))];
  const chosen = items.filter((f) => f.fix && selected.includes(f.fix)).length;
  const toggle = (fix: string) => setSelected((s) => (s.includes(fix) ? s.filter((x) => x !== fix) : [...s, fix]));
  const setFixStep = (state: string, text: string) => setAgents((p) => { const n = [...p]; n[3] = { state, note: text }; return n; });
  const fix = async () => {
    setFixing(true); setError('');
    setFixStep('running', 'Fixing and scanning a copy. This takes about half a minute.');
    try {
      const r = await fixSelected(selected);
      const done = r.findings.filter((f) => f.outcome?.status === 'fixed').length;
      setItems(r.findings); setResult(r);
      setFixStep(r.folder ? 'done' : '', r.folder ? `${done} fixed, ${r.findings.length - done} not fixed` : 'The check failed, so no folder was created');
    } catch (e) { setError((e as Error).message); setFixStep('', 'Not finished'); }
    finally { setFixing(false); }
  };
  const shown = items.filter((f) => `${f.id} ${f.severity} ${f.title} ${f.file}`.toLowerCase().includes(query.toLowerCase()));
  return (
    <div className="wrap">
      <nav>
        <button className="brand" onClick={() => setPage('home')}>SecureDev AI</button>
        {DEMO && <small>Sample data</small>}
        <span className="grow" />
        <button onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}>{theme === 'dark' ? '☀ Light' : '☾ Dark'}</button>
        <button disabled={fixing} onClick={choose}>{page === 'home' ? 'Scan repository' : 'Choose folder'}</button>
        {page === 'dash' && folder && <button disabled={fixing} onClick={scan}>Rescan</button>}
        {page === 'dash' && !DEMO && checked && <a href="/api/report">Export PDF</a>}
      </nav>
      {!DEMO && (
        <p>
          {picking && 'Opening the folder window. Check the taskbar if you do not see it.'}
          <input placeholder="Or paste the full folder path" value={typed} onChange={(e) => setTyped(e.target.value)} />
          <button disabled={!typed.trim() || fixing} onClick={scanTyped}>Scan this path</button>
        </p>
      )}
      {page === 'home' ? (
        <main>
          <h1>Find it.<br />Fix it.<br />Prove it.</h1>
          <p>Agentic AI secure software development assistant, with human approval.</p>
          <button className="primary" disabled={fixing} onClick={choose}>Scan repository</button>
          <section className="three">{AGENTS.map(([n, d], i) => <div key={n}><h3>{i + 1}. {n}</h3><p>{d}</p></div>)}</section>
        </main>
      ) : (
        <main>
          {error && <p className="error" role="alert">{error}</p>}
          {folder && <p>Folder: {folder.path}{folder.sample && '. Showing sample data, this folder is not scanned.'}</p>}
          <div className="stats">
            <div><b>{items.length}</b>Total</div>
            {SEVERITIES.map((s) => <div key={s} className={s}><b>{items.filter((f) => f.severity === s).length}</b>{s}</div>)}
          </div>
          {checked && items.length > 0 && (
            <section className="fix" aria-live="polite">
              <h3>Fix the project or export the PDF</h3>
              {fixes.length ? <p>Select the issues to fix. The fixed project is saved in a new folder next to the original, which is not changed.</p>
                : <p>None of these issues can be fixed automatically. Open an issue to see the steps.</p>}
              {fixes.length > 0 && <>
                <button disabled={fixing} onClick={() => setSelected(selected.length === fixes.length ? [] : fixes)}>{selected.length === fixes.length ? 'Clear selection' : 'Select all'}</button>{' '}
                <button className="primary" disabled={fixing || !chosen} onClick={fix}>{fixing ? 'Fixing…' : `Fix selected issues (${chosen})`}</button>{' '}
              </>}
              {!DEMO && !fixing && <a href="/api/report">Export PDF</a>}
              {result?.folder && <>
                <p className="add">Fixed project: {result.folder}</p>
                {result.others.map((x, i) => <p key={i} className="Medium">Also found in the fixed project: {x}</p>)}
                {result.leftOut.length > 0 && <p>Not copied: {result.leftOut.join(', ')}</p>}
                <b>Next steps</b><ul>{result.nextSteps.map((x) => <li key={x}>{x}</li>)}</ul>
              </>}
              {result && !result.folder && <><p className="error">The final check failed, so no fixed project was created.</p><ul>{result.problems.map((x) => <li key={x}>{x}</li>)}</ul></>}
            </section>
          )}
          <div className="cols">
            <section>
              <input placeholder="Filter by severity, file or CVE" value={query} onChange={(e) => setQuery(e.target.value)} />
              {review.notes.map((n, i) => <p key={i} className="Medium">{n}</p>)}
              {review.summary && <p>AI summary: {review.summary}</p>}
              {checked && !items.length && <p className="add">No problems found.</p>}
              {shown.map((f) => (
                <article key={f.id}>
                  {checked && <label className="pick" title={f.fix ? 'Select this issue to fix it' : 'This issue cannot be fixed automatically'}>
                    <input type="checkbox" aria-label={`Fix ${f.id}`} disabled={!f.fix || fixing} checked={!!f.fix && selected.includes(f.fix)} onChange={() => toggle(f.fix!)} />
                  </label>}
                  <button className="row" aria-expanded={open === f.id} onClick={() => setOpen(open === f.id ? '' : f.id)}>
                    <span className={f.severity}>{f.severity}</span> {f.id} {f.title}<small>{f.file} · {f.scanner}{f.check && ` · ${VERDICT[f.check.solution] ?? f.check.solution}`}{status[f.id] && ` · ${status[f.id]}`}</small>
                    {f.outcome && <small className={f.outcome.status === 'fixed' ? 'add' : 'Medium'}>{outcomeLabel(f.outcome)}</small>}
                  </button>
                  {open === f.id && (
                    <div className="body">
                      <p>{f.evidence}</p>
                      {!f.diff ? <p>No solution yet.</p> : <pre>{f.diff.split('\n').map((l, i) => <div key={i} className={l[0] === '+' ? 'add' : l[0] === '-' ? 'del' : ''}>{l}</div>)}</pre>}
                      {f.check && <>
                        <p className={f.check.detection === 'confirmed' ? 'add' : 'Medium'}>{DETECTED[f.check.detection] ?? f.check.detection}</p>
                        {f.check.rejected.map((r, i) => <p key={i}>Earlier solution rejected: {r}</p>)}
                        <p className={f.check.solution === 'correct' ? 'add' : 'Medium'}>{VERDICT[f.check.solution] ?? f.check.solution}: {f.check.reason}</p>
                      </>}
                      {f.fix && items.some((x) => x !== f && x.fix === f.fix) && <p>One change solves all issues with this solution, so they are selected together.</p>}
                      {f.outcome && <p className={f.outcome.status === 'fixed' ? 'add' : 'Medium'}>{outcomeLabel(f.outcome)}: {f.outcome.reason}</p>}
                      <button className="primary" disabled={!checked || f.check?.solution !== 'correct' || status[f.id] === 'approved'} onClick={() => act(f.id, 'approved')}>Mark as approved</button>{' '}
                      <button disabled={!checked} onClick={() => setAsking(f.id)}>Request change</button>
                      {asking === f.id && (
                        <p><input placeholder="What should change?" value={note} onChange={(e) => setNote(e.target.value)} />
                          <button disabled={!note.trim()} onClick={() => act(f.id, 'change requested', note)}>Send request</button></p>
                      )}
                    </div>
                  )}
                </article>
              ))}
            </section>
            <aside aria-live="polite">
              <h3>Agent timeline</h3>
              {AGENTS.map(([n], i) => <div key={n} className={`step ${agents[i]?.state ?? ''}`}><b>{n}</b><small>{agents[i]?.note ?? 'Waiting'}</small></div>)}
            </aside>
          </div>
        </main>
      )}
    </div>
  );
}
