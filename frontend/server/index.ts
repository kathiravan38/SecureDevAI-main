import express from 'express';
import { runDemo, type Finding, type ScanEvent } from '../shared/demo';
import { REPO, runAgents } from './agents';
import { pickFolder } from './pick';
import { writeReport, type Decision } from './report';
import { existsSync, statSync } from 'node:fs';
import path from 'node:path';
let findings: Finding[] = [];
let busy = false;
let target = '';
// What the PDF report needs to know about the last scan. It is set when Agent 3 is done.
let scan: { folder: string; notes: string[]; summary?: string; warning?: string; finished?: Date } = { folder: '', notes: [] };
const app = express();
app.use(express.json());
const decisions: Record<string, Decision> = {};
app.post('/api/pick', async (req, res) => {
  if (!req.is('application/json')) return void res.status(415).end();
  if (busy) return void res.status(409).json({ error: 'A scan is still running.' });
  try {
    const chosen = await pickFolder();
    if (chosen) target = chosen;
    res.json({ path: chosen, sample: !REPO });
  } catch (error) { console.error('Folder window failed:', error); res.status(500).json({ error: 'Could not open the folder window.' }); }
});

app.post('/api/folder', (req, res) => {
  const typed = String(req.body?.path ?? '').trim().replace(/^"|"$/g, '');
  if (busy) return void res.status(409).json({ error: 'A scan is still running.' });
  if (!typed || !path.isAbsolute(typed) || !existsSync(typed) || !statSync(typed).isDirectory()) return void res.status(400).json({ error: 'Folder not found. Paste the full path, then try again.' });
  target = typed;
  res.json({ path: target, sample: !REPO });
});

// Real agents when AGENT_REPO is set, sample data otherwise.
app.get('/api/scan/stream', (req, res) => {
  res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache' });
  const current: typeof scan = { folder: REPO ? target : 'Sample project', notes: [] };
  const send = (e: ScanEvent) => {
    if (e.type === 'findings') { findings = e.findings; current.notes = e.notes ?? []; current.summary = e.summary; }
    else if (e.type === 'error') current.warning = e.message;
    else if (e.agent === 2 && e.state === 'done') current.finished = new Date();
    res.write(`data: ${JSON.stringify(e)}\n\n`);
  };
  if (busy) { send({ type: 'error', message: 'A scan is still running. Wait a moment, then rescan.' }); return void res.end(); }
  if (REPO && !target) { send({ type: 'error', message: 'Choose a folder first.' }); return void res.end(); }
  findings = [];
  scan = current;
  for (const id in decisions) delete decisions[id];
  if (!REPO) return void req.on('close', runDemo(send));
  busy = true;
  req.on('close', runAgents(send, () => { busy = false; res.end(); }, target));
});
app.post('/api/findings/:id', (req, res) => {
  const f = findings.find((x) => x.id === req.params.id);
  const { action, note } = req.body ?? {};
  if (!f || !['approved', 'change requested'].includes(action)) return void res.status(400).json({ error: 'Invalid request' });
  if (action === 'approved' && f.check?.solution !== 'correct') return void res.status(409).json({ error: 'Agent 3 did not verify this solution' });
  decisions[f.id] = { action, note };
  res.json({ ok: true });
});
app.get('/api/report', (_req, res) => {
  if (!scan.finished) return void res.status(409).json({ error: 'Finish a scan first, then export the report.' });
  res.attachment('securedev-report.pdf');
  writeReport(res, { ...scan, finished: scan.finished, sample: !REPO, findings, decisions });
});
app.listen(4000, '127.0.0.1', () => console.log(`API on http://127.0.0.1:4000 (${REPO ? 'real agents' : 'sample data'})`));
