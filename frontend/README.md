# SecureDev AI frontend

Needs Node.js 20.11 or later. In this folder run `npm install` (once, online), then `npm run dev` and open http://localhost:5173.

- Inside the team repo, the agents in the parent folder are used automatically. Set them up with the main README first.
- No agent setup, or a slow laptop? Sample data only (PowerShell): `$env:SAMPLE="1"; npm run dev`
- "Scan repository" opens a Windows folder window. If it does not appear, paste the folder path into the box.
- Agents 1 to 3 run in order. Agent 3 checks every finding and solution; only solutions it marks as correct can be approved.
- "Mark as approved" records your decision for the exported PDF report. It does not change the scanned project.
- Tick issues and click "Fix selected issues" to run Agent 4. It saves the fixed project in a new folder next to the original. Export the PDF afterwards to see fixed and unfixed issues.
- A scan with AI can take more than 10 minutes on a CPU. To skip AI in Agents 2 and 3 (PowerShell): `$env:NO_AI="1"; npm run dev`
