import { demoFix, runDemo, type FixResult, type ScanEvent } from '../shared/demo';
export const DEMO = import.meta.env.VITE_DEMO === '1';
export function startScan(onEvent: (e: ScanEvent) => void, onError: () => void) {
  if (DEMO) return runDemo(onEvent);
  const source = new EventSource('/api/scan/stream');
  source.onmessage = (m) => {
    const e: ScanEvent = JSON.parse(m.data);
    onEvent(e);
    if (e.type === 'error' && !e.message.startsWith('These scanners')) source.close();
    if (e.type === 'agent' && e.agent === 2 && e.state !== 'running') source.close();
  };
  source.onerror = () => { source.close(); onError(); };
  return () => source.close();
}
export async function decide(id: string, action: string, note?: string) {
  if (DEMO) return true;
  try {
    const r = await fetch(`/api/findings/${encodeURIComponent(id)}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ action, note }) });
    return r.ok;
  } catch { return false; }
}
export async function fixSelected(selected: string[]): Promise<FixResult> {
  if (DEMO) return demoFix(selected);
  const r = await fetch('/api/fix', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ selected }) });
  return answer(r, 'The backend is not running. Start it with npm run dev.');
}
// Shows the server's own message, for example when a scan is still running.
async function answer(r: Response, fallback: string) {
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(body.error ?? fallback);
  return body;
}
export async function pickFolder(): Promise<{ path: string; sample: boolean }> {
  if (DEMO) return { path: 'Sample project', sample: true };
  const r = await fetch('/api/pick', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
  return answer(r, 'The backend is not running. Start it with npm run dev.');
}
export async function useFolder(path: string): Promise<{ path: string; sample: boolean }> {
  const r = await fetch('/api/folder', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ path }) });
  return answer(r, 'The backend is not running. Start it with npm run dev.');
}
