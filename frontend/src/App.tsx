import { useEffect, useRef, useState } from 'react';
import { startScan, decide, pickFolder, useFolder as sendFolder, DEMO } from './api';
import type { Finding, ScanEvent } from '../shared/demo';
const AGENTS = [
  ['Detection', 'OSV-Scanner, Semgrep and Gitleaks find problems.'],
  ['Solution', 'Qwen3 on Ollama explains them and suggests fixes.'],
  ['Verification', 'Findings and fixes are checked on a copy before you approve them.'],
];
const VERDICT: Record<string, string> = {
  correct: 'Solution verified', manual_review: 'Needs manual review', missing: 'No solution', not_needed: 'No solution needed',
};
const DETECTED: Record<string, string> = {
  confirmed: 'Problem confirmed in the source code', not_confirmed: 'Problem not found in the source code', not_checked: 'Problem could not be checked again',
};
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
  const stop = useRef<() => void>();
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem('theme', theme); } catch { /* storage blocked */ }
  }, [theme]);
  useEffect(() => () => stop.current?.(), []);
  const scan = () => {
    stop.current?.();
    setPage('dash'); setItems([]); setReview({ notes: [] }); setAgents([]); setStatus({}); setError(''); setAsking('');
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
  const shown = items.filter((f) => `${f.id} ${f.severity} ${f.title} ${f.file}`.toLowerCase().includes(query.toLowerCase()));
  return (
    <div className="wrap">
      <nav>
        <button className="brand" onClick={() => setPage('home')}>SecureDev AI</button>
        {DEMO && <small>Sample data</small>}
        <span className="grow" />
        <button onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}>{theme === 'dark' ? '☀ Light' : '☾ Dark'}</button>
        <button onClick={choose}>{page === 'home' ? 'Scan repository' : 'Choose folder'}</button>
        {page === 'dash' && folder && <button onClick={scan}>Rescan</button>}
        {page === 'dash' && !DEMO && <a href="/api/report">Export</a>}
      </nav>
      {!DEMO && (
        <p>
          {picking && 'Opening the folder window. Check the taskbar if you do not see it.'}
          <input placeholder="Or paste the full folder path" value={typed} onChange={(e) => setTyped(e.target.value)} />
          <button disabled={!typed.trim()} onClick={scanTyped}>Scan this path</button>
        </p>
      )}
      {page === 'home' ? (
        <main>
          <h1>Find it.<br />Fix it.<br />Prove it.</h1>
          <p>Agentic AI secure software development assistant, with human approval.</p>
          <button className="primary" onClick={choose}>Scan repository</button>
          <section className="three">{AGENTS.map(([n, d], i) => <div key={n}><h3>{i + 1}. {n}</h3><p>{d}</p></div>)}</section>
        </main>
      ) : (
        <main>
          {error && <p className="error" role="alert">{error}</p>}
          {folder && <p>Folder: {folder.path}{folder.sample && '. Showing sample data, this folder is not scanned.'}</p>}
          <div className="stats">
            <div><b>{items.length}</b>Total</div>
            {['Critical', 'High', 'Medium', 'Low', 'Unrated'].map((s) => <div key={s} className={s}><b>{items.filter((f) => f.severity === s).length}</b>{s}</div>)}
          </div>
          <div className="cols">
            <section>
              <input placeholder="Filter by severity, file or CVE" value={query} onChange={(e) => setQuery(e.target.value)} />
              {review.notes.map((n, i) => <p key={i} className="Medium">{n}</p>)}
              {review.summary && <p>AI summary: {review.summary}</p>}
              {checked && !items.length && <p className="add">No problems found.</p>}
              {shown.map((f) => (
                <article key={f.id}>
                  <button className="row" aria-expanded={open === f.id} onClick={() => setOpen(open === f.id ? '' : f.id)}>
                    <span className={f.severity}>{f.severity}</span> {f.id} {f.title}<small>{f.file} · {f.scanner}{f.check && ` · ${VERDICT[f.check.solution] ?? f.check.solution}`}{status[f.id] && ` · ${status[f.id]}`}</small>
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
