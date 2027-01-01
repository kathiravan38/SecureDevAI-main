import PDFDocument from 'pdfkit';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { DETECTED, SEVERITIES, VERDICT, outcomeLabel, type Finding, type FixResult, type Severity } from '../shared/demo';

export interface Decision { action: string; note?: string }
export interface Report {
  folder: string; finished: Date; sample: boolean; notes: string[]; summary?: string; warning?: string;
  findings: Finding[]; decisions: Record<string, Decision>; fix?: FixResult;
}

const COLOR: Record<Severity, string> = { Critical: '#b91c1c', High: '#c2410c', Medium: '#8a6100', Low: '#374151', Unrated: '#4b5563' };
const TEXT = '#1a1a1a', MUTED = '#4b5563', GOOD = '#15803d', WARN = '#8a6100', LINE = '#d1d5db';
const LEFT = 50, WIDTH = 495, BOTTOM = 780;

// Windows fonts show more characters than the fonts built into PDF.
function font(file: string, fallback: string) {
  const full = path.join(process.env.WINDIR ?? 'C:\\Windows', 'Fonts', file);
  return existsSync(full) ? full : fallback;
}
const clean = (s: string) => s.replace(/\t/g, '    ').replace(/[\u0000-\u0009\u000b-\u001f\u007f]/g, '');

export function writeReport(out: NodeJS.WritableStream, r: Report) {
  const doc = new PDFDocument({ size: 'A4', margins: { top: 50, bottom: 60, left: LEFT, right: 50 }, bufferPages: true, info: { Title: 'SecureDev AI Security Report' } });
  doc.pipe(out);
  doc.registerFont('body', font('arial.ttf', 'Helvetica'));
  doc.registerFont('bold', font('arialbd.ttf', 'Helvetica-Bold'));
  doc.registerFont('code', font('consola.ttf', 'Courier'));

  const write = (text: string, o: { font?: string; size?: number; color?: string; gap?: number } = {}) =>
    doc.font(o.font ?? 'body').fontSize(o.size ?? 10).fillColor(o.color ?? TEXT).text(clean(text), LEFT, doc.y, { width: WIDTH }).moveDown(o.gap ?? 0.4);
  const room = (height: number) => { if (doc.y + height > BOTTOM) doc.addPage(); };
  const label = (text: string) => { room(45); write(text, { font: 'bold', gap: 0.2 }); };

  // A shaded block. Each line is measured, so long lines wrap and long changes continue on the next page.
  const block = (text: string, isDiff: boolean) => {
    doc.moveDown(0.1);
    for (const raw of clean(text).trimEnd().split('\n')) {
      const line = raw || ' ';
      doc.font(isDiff ? 'code' : 'body').fontSize(isDiff ? 8.5 : 10);
      const height = doc.heightOfString(line, { width: WIDTH - 16 }) + 3;
      room(height);
      const y = doc.y;
      const added = isDiff && line[0] === '+', removed = isDiff && line[0] === '-';
      doc.rect(LEFT, y, WIDTH, height).fill(added ? '#e8f7ec' : removed ? '#fdecec' : '#f3f4f6');
      doc.fillColor(added ? GOOD : removed ? '#b91c1c' : TEXT).text(line, LEFT + 8, y + 1.5, { width: WIDTH - 16 });
      doc.y = y + height;
    }
    doc.moveDown(0.6);
  };

  // Summary page
  write('SecureDev AI Security Report', { font: 'bold', size: 20, gap: 0.5 });
  write(`Scanned folder: ${r.folder}`, { color: MUTED, gap: 0.2 });
  write(`Scan finished: ${r.finished.toLocaleString('en-GB', { dateStyle: 'long', timeStyle: 'short' })}`, { color: MUTED, gap: 1 });
  if (r.sample) write('Sample data. No real project was scanned.', { font: 'bold', color: WARN, gap: 1 });
  if (r.warning) write(`Warning: ${r.warning}`, { font: 'bold', color: '#b91c1c', gap: 1 });

  const boxes: [string, number, string][] = [['Total', r.findings.length, TEXT],
    ...SEVERITIES.map((s): [string, number, string] => [s, r.findings.filter((f) => f.severity === s).length, COLOR[s]])];
  const top = doc.y, w = WIDTH / boxes.length;
  boxes.forEach(([name, count, color], i) => {
    doc.rect(LEFT + i * w, top, w - 6, 50).lineWidth(0.75).stroke(LINE);
    doc.font('bold').fontSize(18).fillColor(color).text(String(count), LEFT + i * w, top + 8, { width: w - 6, align: 'center' });
    doc.font('body').fontSize(9).text(name, LEFT + i * w, top + 32, { width: w - 6, align: 'center' });
  });
  doc.y = top + 66;

  const status = (f: Finding) => {
    const d = r.decisions[f.id];
    return d?.action === 'approved' ? 'Approved' : d ? 'Change requested' : 'Not decided';
  };
  const verdict = (f: Finding) => (f.check ? VERDICT[f.check.solution] ?? f.check.solution : 'Not checked');
  const count = (test: (f: Finding) => boolean) => r.findings.filter(test).length;
  write(`Solutions verified: ${count((f) => f.check?.solution === 'correct')}     Need manual review: ${count((f) => f.check?.solution === 'manual_review')}`, { gap: 0.2 });
  write(`Approved: ${count((f) => status(f) === 'Approved')}     Change requested: ${count((f) => status(f) === 'Change requested')}     Not decided: ${count((f) => status(f) === 'Not decided')}`, { gap: 0.8 });
  if (r.fix) {
    const fixed = count((f) => f.outcome?.status === 'fixed');
    label('Result of Agent 4');
    if (r.fix.folder) {
      write(`Fixed: ${fixed}     Not fixed: ${r.findings.length - fixed}`, { font: 'bold', gap: 0.2 });
      write(`Fixed project: ${r.fix.folder}`, { gap: 0.2 });
      r.fix.others.forEach((x) => write(`Also found in the fixed project: ${x}`, { color: WARN, gap: 0.2 }));
      if (r.fix.leftOut.length) write(`Not copied: ${r.fix.leftOut.join(', ')}`, { gap: 0.2 });
      doc.moveDown(0.6);
      label('Next steps');
      r.fix.nextSteps.forEach((x) => write(`- ${x}`, { gap: 0.2 }));
    } else {
      write('The final check failed, so no fixed project was created.', { color: '#b91c1c', gap: 0.2 });
      r.fix.problems.forEach((x) => write(`- ${x}`, { gap: 0.2 }));
    }
    doc.moveDown(0.6);
  }
  if (r.summary) { label('AI summary'); write(r.summary, { gap: 0.8 }); }
  if (r.notes.length) { label('Corrections made by Agent 3'); r.notes.forEach((n) => write(`- ${n}`, { gap: 0.2 })); doc.moveDown(0.6); }
  write(`This report records the results and your decisions. SecureDev AI did not change the scanned project${r.fix?.folder ? '; the fixes are in the new folder' : ''}. "Solution verified" means that the scanners no longer report the problem on a changed copy; test your application after you apply a change.`, { size: 9, color: MUTED, gap: 1 });

  const table = (rows: Finding[]) => rows.forEach((f) => {
    const i = r.findings.indexOf(f);
    const line = `${i + 1}. ${f.title} (${f.id})`;
    doc.font('body').fontSize(9.5);
    const height = Math.max(doc.heightOfString(clean(line), { width: 215 }), doc.heightOfString(verdict(f), { width: 105 })) + 8;
    room(height);
    const y = doc.y + 4;
    doc.moveTo(LEFT, doc.y).lineTo(LEFT + WIDTH, doc.y).lineWidth(0.5).stroke(LINE);
    doc.fillColor(TEXT).text(clean(line), LEFT, y, { width: 215 });
    doc.fillColor(COLOR[f.severity]).text(f.severity, LEFT + 225, y, { width: 50 });
    doc.fillColor(f.check?.solution === 'correct' ? GOOD : WARN).text(verdict(f), LEFT + 280, y, { width: 110 });
    doc.fillColor(TEXT).text(status(f), LEFT + 400, y, { width: 95 });
    doc.y = y - 4 + height;
  });
  if (r.fix) {
    const fixed = r.findings.filter((f) => f.outcome?.status === 'fixed'), open = r.findings.filter((f) => f.outcome?.status !== 'fixed');
    label(`Fixed (${fixed.length})`);
    if (fixed.length) table(fixed); else write('None.');
    doc.moveDown(1);
    label(`Not fixed (${open.length})`);
    if (open.length) table(open); else write('None.');
  } else {
    label('Findings');
    if (r.findings.length) table(r.findings); else write('No problems found.', { color: GOOD });
  }

  // Details
  if (r.findings.length) doc.addPage();
  r.findings.forEach((f, i) => {
    if (i) { room(150); doc.moveDown(0.8); doc.moveTo(LEFT, doc.y).lineTo(LEFT + WIDTH, doc.y).lineWidth(1).stroke(LINE); doc.moveDown(0.8); }
    write(`${i + 1}. ${f.title}`, { font: 'bold', size: 13, gap: 0.3 });
    write(`Severity: ${f.severity}`, { font: 'bold', color: COLOR[f.severity], gap: 0.15 });
    write(`File: ${f.file}`, { gap: 0.15 });
    write(`Found by: ${f.scanner}     ID: ${f.id}`, { gap: 0.6 });
    label('Explanation');
    write(f.evidence, { gap: 0.6 });
    const isDiff = /^[+-]/m.test(f.diff);
    label(isDiff ? 'Suggested change (red: before, green: after)' : 'Suggested steps');
    if (f.diff) block(f.diff, isDiff); else write('No solution available.', { gap: 0.6 });
    label('Check by Agent 3');
    if (f.check) {
      write(DETECTED[f.check.detection] ?? f.check.detection, { color: f.check.detection === 'confirmed' ? GOOD : WARN, gap: 0.15 });
      f.check.rejected.forEach((x) => write(`Earlier solution rejected: ${x}`, { gap: 0.15 }));
      write(`${verdict(f)}: ${f.check.reason}`, { color: f.check.solution === 'correct' ? GOOD : WARN, gap: 0.6 });
    } else write('Not checked.', { gap: 0.6 });
    if (f.outcome) { label('Result of Agent 4'); write(`${outcomeLabel(f.outcome)}: ${f.outcome.reason}`, { color: f.outcome.status === 'fixed' ? GOOD : WARN, gap: 0.6 }); }
    label('Your decision');
    const note = r.decisions[f.id]?.note;
    write(status(f) + (note ? `: ${note}` : ''));
  });

  // Page numbers. Without the bottom margin, text in the footer would start a new page.
  const { count: pages } = doc.bufferedPageRange();
  for (let i = 0; i < pages; i++) {
    doc.switchToPage(i);
    doc.page.margins.bottom = 0;
    doc.font('body').fontSize(8).fillColor(MUTED).text(`SecureDev AI     Page ${i + 1} of ${pages}`, LEFT, 805, { width: WIDTH, align: 'center', lineBreak: false });
  }
  doc.end();
}
