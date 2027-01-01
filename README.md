# SecureDev AI

**SecureDev AI** is a local-first security analysis project designed to inspect a software repository using security scanning tools and a locally hosted language model.

> **Project status:** All four agents work together, from the command line (`src/run_pipeline.py`) or in the web page (`frontend/`). No agent modifies the scanned project: Agent 4 puts the fixes in a new folder.

**Already set up?** Go to [12. Run the project](#12-run-the-project).

## 1. Project goals

SecureDev AI aims to help developers:

- Identify vulnerable dependencies.
- Detect exposed secrets such as API keys and tokens.
- Find selected insecure coding patterns in Python and Java.
- Present findings with evidence.
- Suggest remediation steps; the developer decides which changes to make.
- Create a fixed copy of the project with the selected changes.
- Re-scan the repository to verify whether issues were fixed.

### Agent workflow

1. **Agent 1 – Detection** runs the security scanners and structures their findings.
2. **Agent 2 – Remediation** reads Agent 1's report and suggests a solution for each finding.
3. **Agent 3 – Verification** reads both reports and the source code. It checks that each problem really exists, and tests each solution on a temporary copy.
4. **Feedback loop** – if Agent 3 notices anything wrong, it sends its notes to Agent 1. Agent 1 corrects its report, Agent 2 writes new solutions, and Agent 3 checks again (at most 3 rounds).
5. **Verification report** – the user gets Agent 3's report. Problems without a correct automatic solution are marked `manual_review`.
6. **Agent 4 – Fix** applies the solutions that the user selects to a new copy of the project (`D:\hello-project` -> `D:\fixed-hello-project`), scans that copy and reports what is fixed and what is not.

```text
Project folder (read only)
      |
      v
   Agent 1  ----->  Agent 2  ----->  Agent 3  ----->  User selects issues
      ^                                 |                      |
      +------ notes, if anything -------+                      v
              is wrong (max. 3 rounds)                      Agent 4
                                                               |
                                                               v
                                                  New folder: fixed-<project>
```

The project uses one local Ollama model sequentially rather than loading a separate model for each agent.

## 2. Technology stack

| Component | Tool / technology | Purpose |
|---|---|---|
| Main orchestration | Python | Runs scanners and coordinates agent workflow |
| Vulnerability scanning | OSV-Scanner | Checks dependency versions against known vulnerability advisories |
| Secret detection | Gitleaks | Detects likely secrets in source files and Git repositories |
| Static analysis | Semgrep | Finds selected insecure code patterns |
| Local LLM runtime | Ollama | Runs the language model locally |
| LLM | `qwen3:4b-instruct-2507-q4_K_M` | Used for local AI analysis |
| Local rules | Semgrep JSON rules | Project-specific Python and Java checks |
| Web page | React, Vite, Express (Node.js) | Runs the agents and shows findings, solutions and verdicts |

## 3. Repository layout

The project uses the following important directories and files:

```text
SecureDevAI/
│
├── src/
│   ├── detection_agent.py
│   ├── remediation_agent.py
│   ├── verification_agent.py
│   ├── fix_agent.py
│   └── run_pipeline.py          # Runs all four agents
│
├── frontend/
│   ├── server/                  # Starts the Python agents
│   ├── shared/                  # Shared types and sample data
│   ├── src/                     # Web page
│   └── README.md
│
├── rules/
│   ├── python-security.json
│   ├── java-security.json
│   ├── securedev-security.json
│   ├── gitleaks.toml
│   └── examples/                # Unsafe and safe code for testing the rules
│
├── Tools/
│   ├── osv-scanner_windows_amd64.exe
│   └── gitleaks.exe
│
├── osv-databases/
│   └── osv-scalibr/
│       ├── PyPI/
│       │   └── all.zip
│       └── Maven/
│           └── all.zip
│
├── test-project/
│   ├── requirements.txt
│   ├── app.py
│   ├── demo.py
│   └── java-demo/
│
├── requirements.txt         # Python packages
├── setup.ps1                # Sets up everything on a new PC
├── reports/                 # Generated reports; do not commit real secrets
├── .ve_SecureDev/           # Local Python virtual environment; do not commit
└── README.md
```

Some folders, generated reports, and files may only exist on a developer's local machine.

## 4. Requirements

For the Windows setup described in this guide:

- Windows 10 or Windows 11, 64-bit.
- Git.
- Python 3.10 or later (tested with Python 3.13).
- Node.js 20.11 or later (only for the web page).
- Internet connection for initial installation and downloading the model / vulnerability databases.
- Enough free disk space for Python packages, scanner binaries, the Ollama runtime, the model, and local vulnerability databases.
- Ollama model performance depends on the computer's RAM and CPU/GPU. A 4B quantized model is used in this project to keep local resource use relatively modest.

## 5. Clone the repository

Open PowerShell and run:

```powershell
git clone https://github.com/<YOUR-GITHUB-USERNAME>/SecureDevAI.git
cd SecureDevAI
```

Replace `<YOUR-GITHUB-USERNAME>` with the GitHub account that owns the repository.

If the repository has a different name or URL, use that URL instead.

### 5.1 Automatic setup (recommended)

On a new PC, open PowerShell in the project folder and run:

```powershell
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

If Python, Node.js or Ollama is missing, the script prints the `winget` commands to install them. Run those, open a **new** PowerShell window, start the Ollama app, and run the script again. It then installs everything else:

| What | Where it goes |
|---|---|
| Python packages from `requirements.txt` (including Semgrep) | `.ve_SecureDev\` |
| OSV-Scanner 2.8.0 and Gitleaks 8.30.1, checked against the official release | `Tools\` |
| OSV databases for PyPI and Maven | `osv-databases\` |
| Web page packages | `frontend\node_modules\` |
| AI model (about 2.5 GB) | Managed by Ollama |

You can run the script again at any time; it skips what is already there. Options:

- `-NoAI` – do not require Ollama or download the model.
- `-UpdateDatabases` – download the newest vulnerability databases.

When it finishes, go to [12. Run the project](#12-run-the-project). Sections 6 to 9 explain the same setup by hand.

If you copy the project folder from another PC instead of cloning it, leave out `.ve_SecureDev` and `frontend\node_modules`; the script creates them again.

## 6. Install Python and create the virtual environment

Check Python and Git:

```powershell
python --version
git --version
```

Create a project-local virtual environment:

```powershell
python -m venv .ve_SecureDev
```

Install the Python packages, including Semgrep:

```powershell
.\.ve_SecureDev\Scripts\python.exe -m pip install -r requirements.txt
```

> Keep the virtual environment local. Do not upload `.ve_SecureDev/` to GitHub.

## 7. Install the security scanning tools

### 7.1 OSV-Scanner

OSV-Scanner checks project dependencies against known vulnerability information from the OSV database.

Download the Windows x64 executable from the official [OSV-Scanner releases](https://github.com/google/osv-scanner/releases) page and save it with exactly this name, because the agents look for it there:

```text
SecureDevAI\Tools\osv-scanner_windows_amd64.exe
```

Check installation:

```powershell
.\Tools\osv-scanner_windows_amd64.exe --version
```

For the manual commands in section 11 you can also install it with `winget install Google.OSVScanner`. The agents do not use that copy.

### 7.2 Gitleaks

Gitleaks detects likely secrets such as API keys, passwords, and tokens in files and Git history.

Download the Windows x64 ZIP from the official [Gitleaks releases](https://github.com/gitleaks/gitleaks/releases) page. Extract `gitleaks.exe` into:

```text
SecureDevAI\Tools\gitleaks.exe
```

Check installation:

```powershell
.\Tools\gitleaks.exe version
```

### 7.3 Semgrep

Semgrep performs static analysis and checks source code against rules.

Semgrep is included in `requirements.txt`. The pipeline and the web page find it in the virtual environment automatically. To run `semgrep` or a single agent by hand, activate the environment first, so that `semgrep` is found:

```powershell
.\.ve_SecureDev\Scripts\Activate.ps1
```

If PowerShell blocks the script, allow it for this window only and try again:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
```

Check installation:

```powershell
semgrep --version
```

**Important:** This project uses local JSON rules. Do not replace them with `--config auto` when running in an offline or network-restricted environment, because remote rule configuration may require internet access.

## 8. Install Ollama and download the model

Ollama runs the language model locally and exposes an API at:

```text
http://localhost:11434
```

1. Download and install Ollama for Windows from the official [Ollama download page](https://ollama.com/download).
2. Open a new PowerShell window.
3. Check the installation:

```powershell
ollama --version
```

4. Download the project model:

```powershell
ollama pull qwen3:4b-instruct-2507-q4_K_M
```

5. Confirm that the model is available:

```powershell
ollama list
```

6. Test the model:

```powershell
ollama run qwen3:4b-instruct-2507-q4_K_M
```

Type a short prompt and confirm that it responds. Use `/bye` to exit the interactive session.

Ollama normally runs in the background on Windows. The application communicates with its local API at `http://localhost:11434/api/generate`.

> The model is not stored in the Git repository. Each developer must download it separately with `ollama pull`.

## 9. Set up the OSV offline vulnerability databases

OSV-Scanner can use a local vulnerability database in offline mode. This is useful when the scanning machine has limited or no internet access after setup.

Create the required folders from the project root:

```powershell
New-Item -ItemType Directory -Force .\osv-databases\osv-scalibr\PyPI
New-Item -ItemType Directory -Force .\osv-databases\osv-scalibr\Maven
```

Download the Python package vulnerability database:

```powershell
Invoke-WebRequest `
  -Uri "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip" `
  -OutFile ".\osv-databases\osv-scalibr\PyPI\all.zip"
```

Download the Maven vulnerability database:

```powershell
Invoke-WebRequest `
  -Uri "https://osv-vulnerabilities.storage.googleapis.com/Maven/all.zip" `
  -OutFile ".\osv-databases\osv-scalibr\Maven\all.zip"
```

Set the database location for the current PowerShell session:

```powershell
$env:OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY = (Resolve-Path .\osv-databases).Path
```

Check that the files exist:

```powershell
Get-ChildItem .\osv-databases\osv-scalibr -Recurse
```

The expected structure is:

```text
osv-databases/
└── osv-scalibr/
    ├── PyPI/
    │   └── all.zip
    └── Maven/
        └── all.zip
```

The database files are external data and are not part of the Git source code. Download them separately on each new machine. Refresh them periodically to obtain newer advisories.

Agent 1 and Agent 3 use these local database files automatically (`--offline`). The environment variable above is needed only when you run OSV-Scanner manually.

See the official [OSV-Scanner offline mode documentation](https://google.github.io/osv-scanner/usage/offline-mode/).

## 10. Local detection rules

The project maintains local rule files:

| File | Purpose |
|---|---|
| `rules/python-security.json` | Selected Python security checks |
| `rules/java-security.json` | Selected Java security checks |
| `rules/securedev-security.json` | Combined Python and Java rules; the agents use this file |
| `rules/gitleaks.toml` | Gitleaks' own rules, plus one for simple passwords and keys |

The Semgrep rules find:

- Python: `hashlib.md5(...)` usage.
- Python: SQL injection, when Flask request data, `input()` or `sys.argv` is joined into a query.
- Python: command injection (`os.system`, `os.popen`, `subprocess` with `shell=True`) and code injection (`eval`, `exec`).
- Python: template injection (`render_template_string`, Jinja2) and path traversal (`open`, `send_file` and similar).
- Python: unsafe data loading with `pickle` or an unsafe `yaml.load`.
- Python: cross-site scripting (XSS), when request or database data is put into HTML without escaping.
- Python: Flask debug mode, and routes that return a secret.
- Python: a fixed password that is hashed in the source code.
- Java: SQL injection, command injection, code injection, path traversal and XSS, when servlet or Spring request data reaches the risky call. SQL, command and code injection are also found for `Scanner` input and program arguments.
- Java: unsafe data loading with `ObjectInputStream` or `XMLDecoder`.
- Java: `MessageDigest.getInstance("MD5")` and `MessageDigest.getInstance("SHA-1")`.

`rules/gitleaks.toml` works for every language. It reports fixed text of 6 or more characters that is stored in a name such as `password`, `secret_key`, `api_key` or `token`, even when the value is simple, like `password123`. It can also report harmless text in such a name, so review these findings.

Check the rules with the example files. Every line after a `ruleid:` comment in `python_unsafe.py` and `JavaUnsafe.java` must be reported, and nothing in `python_safe.py` and `JavaSafe.java`:

```powershell
semgrep scan --config .\rules\securedev-security.json .\rules\examples
```

Add a new Semgrep rule to both the language file and `securedev-security.json`. Add its steps for the developer to `MANUAL_ADVICE` in `src/remediation_agent.py`.

These are project-specific rules, not a complete security audit rule set. A clean Semgrep result does not prove that a repository is secure.

Run the combined local rules manually from the project root:

```powershell
semgrep scan --config .\rules\securedev-security.json --json .\test-project
```

The command should produce JSON output and a scan summary. Findings are expected in the demonstration project.

## 11. Run the scanners manually

Run these commands from the repository root to test the tools independently.

### OSV-Scanner

Online scan:

```powershell
osv-scanner scan source -r .\test-project
```

For offline scanning after the local databases are downloaded and the environment variable is set:

```powershell
$env:OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY = (Resolve-Path .\osv-databases).Path
osv-scanner scan source --offline -r .\test-project
```

If the installed OSV-Scanner version uses a different command syntax, check:

```powershell
osv-scanner --help
osv-scanner scan source --help
```

### Gitleaks

```powershell
.\Tools\gitleaks.exe dir .\test-project --redact --config .\rules\gitleaks.toml
```

A non-zero exit code can mean that Gitleaks found a secret-like value. Review the findings; it does not automatically mean the scanner failed.

### Semgrep

```powershell
semgrep scan --config .\rules\securedev-security.json --json .\test-project
```

## 12. Run the project

The commands below use the project's virtual environment. If the packages are installed in your normal Python instead, use `python` in place of `.\.ve_SecureDev\Scripts\python.exe`. Start the Ollama app first if you want AI explanations.

**Web page** – install the packages once (`setup.ps1` already does this):

```powershell
cd frontend
npm install
```

Then start it and open http://localhost:5173:

```powershell
npm run dev
```

See [12.6](#126-web-page) for how to use it.

**Command line** – run all four agents from the repository root:

```powershell
.\.ve_SecureDev\Scripts\python.exe .\src\run_pipeline.py .\test-project
```

Replace `.\test-project` with the folder you want to check. Add `--no-ai` to skip AI in Agents 2 and 3. The reports are saved in `reports\`; After Agent 3, the program asks which issues to fix; press Enter to fix nothing. Agent 4 then creates the fixed project next to the original one.

### How long it takes

| Run on `test-project` | Time |
|---|---|
| Without AI | About 30 seconds |
| With AI, on a CPU | About 13 minutes |

Nearly all of the time is the language model, not the scanners. More findings and more feedback rounds take longer; a supported graphics card is usually much faster. The verdicts are the same without AI, because they come from the scanners and fixed rules. Agent 1 has no `--no-ai` option, so also close Ollama for the fastest run.

The sections below describe each agent, which can also be run separately from the repository root. Activate the virtual environment first (section 7.3).

### 12.1 Agent 1 – Detection Agent

```powershell
.\.ve_SecureDev\Scripts\python.exe .\src\detection_agent.py .\test-project
```

Saves `reports\detection-report-<date>-<time>.json`. Agent 2 needs this report. The `--feedback` option is used automatically by Agent 3 to have a report corrected.

### 12.2 Agent 2 – Remediation Agent

```powershell
.\.ve_SecureDev\Scripts\python.exe .\src\remediation_agent.py
```

Optional arguments:

| Argument | Purpose |
|---|---|
| `--report <path>` | Use a specific detection report instead of the newest one in `reports\` |
| `--target <folder>` | Project folder to read code from (default: the target recorded in the report) |
| `--no-ai` | Skip the Ollama explanation step |
| `--feedback <path>` | Rework solutions rejected by Agent 3 (used automatically in the loop) |

**What Agent 2 does**

1. Loads the newest Detection Agent report (`reports\detection-report-*.json`).
2. Groups related findings (for example, several advisories for the same package become one solution).
3. Builds a solution for each finding using deterministic Python rules:

   | Finding | Suggested solution |
   |---|---|
   | Weak hash (MD5 / SHA-1) in Python or Java | Replace with SHA-256; for passwords use Argon2, bcrypt, scrypt or PBKDF2 |
   | Hard-coded secret in Python or Java | Read it from an environment variable; rotate the credential and remove it from Git history |
   | Vulnerable dependency in `requirements.txt` or `pom.xml` | Upgrade to the lowest version that fixes all reported advisories (taken from the OSV scanner data) |
   | Anything else | Manual review steps |

4. Sends a compact, secret-free summary of the solutions to the local Ollama model, which explains why each fix matters, its risks, and a recommendation (`recommended`, `review_first` or `manual_fix`).
5. Prints each solution in the terminal and saves a JSON report.

**Safety rules**

- Agent 2 is **suggest-only**: it never modifies project files.
- Suggested code changes come from fixed rules, not from the LLM. The LLM only explains them.
- Secret values are never printed, sent to the LLM or written to reports; they appear as `<REDACTED>`.

**Output**

Report file: `reports\remediation-report-<date>-<time>.json` (UTF-8 JSON). Main fields:

| Field | Content |
|---|---|
| `summary` | Number of solutions, how many include a suggested code change, `files_modified: 0` |
| `proposals` | One entry per solution (`FIX-1`, `FIX-2`, ...): finding IDs, file, strategy, suggested diff, manual steps, notes, AI guidance |
| `ai_summary` | Overall explanation from the model |
| `limitations` | Known limits of the analysis |

Terminal output (shortened):

```text
=== SecureDev AI | Agent 2: Remediation ===
Target          : ...\test-project
Detection report: ...\reports\detection-report-....json
This agent suggests solutions; it does not modify project files.

[REMEDIATION] 5 proposals (5 with an automatic change).
[AI] Guidance received for 5 proposals.

============================================================
FIX-1  [replace_weak_hash]
Findings : SEMGREP-1
File     : demo.py
Proposal : Replace the weak hash algorithm (MD5/SHA-1) with SHA-256.
AI why   : ...
AI risks : ...
AI says  : review_first

--- a/demo.py
+++ b/demo.py
-... hashlib.md5(...) ...
+... hashlib.sha256(...) ...
  - manual step ...

[REPORT] Saved to: ...\reports\remediation-report-....json
[DONE] Agent 2 finished. No project files were modified.
```

In the diff, `-` lines show the current code and `+` lines show the suggested code.

### 12.3 Agent 3 – Verification Agent

```powershell
.\.ve_SecureDev\Scripts\python.exe .\src\verification_agent.py
```

Uses the newest Agent 1 report and the Agent 2 report made from it. Options: `--report`, `--remediation`, `--target`, `--no-ai`.

1. Scans the project again and confirms each Agent 1 finding; lists findings missing from the report.
2. Applies Agent 2's changes to a **temporary copy**, never to the project, and scans the copy.
3. If anything is wrong, sends its notes back to Agent 1 with `--feedback`. Agent 1 removes wrong findings, adds missed ones and saves a new report; Agent 2 writes new solutions from it; Agent 3 checks again (up to 3 rounds). Problems without a correct automatic change end as `manual_review`.
4. Saves `reports\verification-report-<date>-<time>.json`.

| Check | Possible results |
|---|---|
| Agent 1 finding | `confirmed`, `not_confirmed`, `not_checked` (scanner failed) |
| Agent 2 solution | `correct`, `manual_review` (no correct automatic change), `missing`, `not_needed` |

Verdicts come from the scanners and fixed rules. The LLM only writes the summary. `correct` does not prove that the application still works, so run its tests.

The report's main fields:

| Field | Content |
|---|---|
| `summary` | Number of results per verdict, feedback rounds, `files_modified: 0` |
| `results` | One entry per finding: Agent 1 check, Agent 2 check, rejected solutions, verified diff, manual steps |
| `removed_findings` / `new_findings` | Findings that Agent 3 disproved, or that were missed or created by a solution |
| `feedback_rounds` | What was sent back in each round, and the new reports |
| `ai_summary` | Short explanation from the model; it cannot change a verdict |

### 12.4 Agent 4 – Fix Agent

```powershell
.\.ve_SecureDev\Scripts\python.exe .\src\fix_agent.py
```

Uses the newest Agent 3 report, shows the issues that can be fixed and asks which ones to fix.

| Option | Purpose |
|---|---|
| `--list` | Only show the issues that can be fixed |
| `--select FIX-2 FIX-5` | Fix these issues without asking (`all` selects every one) |
| `--report <path>` | Use another Agent 3 report |

1. Only solutions that Agent 3 marked `correct` can be selected. One solution can solve several findings.
2. Copies the project to a temporary folder, scans it, applies the selected solutions and scans it again.
3. If the selected problems are gone and nothing new appeared, saves the copy as `fixed-<project>` next to the original. If that folder exists, it uses `fixed-<project>-2` and so on. If the check fails, no folder is created.
4. Saves `reports\fix-report-<date>-<time>.json` with the `fixed` and `unfixed` findings, the reasons, and the next steps.

The original project is never changed. If it was edited after the scan and a selected solution no longer fits, Agent 4 asks for a new scan. `.git`, `node_modules`, virtual environments and `__pycache__` are not copied; install the packages again in the fixed project. No LLM is used.

### 12.5 Pipeline

`src/run_pipeline.py` runs Agent 1, Agent 2 and Agent 3 in order, asks which issues to fix and then runs Agent 4. It stops with a message if an agent saves no report. If Agent 1 finds nothing, Agent 2 is skipped and Agent 3 still checks the project. Use `--fix all`, `--fix none` or `--fix FIX-2 FIX-5` to skip the question.

### 12.6 Web page

1. Click **Scan repository** and choose a folder, or paste its path and click **Scan this path**.
2. Follow the agents in the timeline. Keep the page open; closing it stops the scan.
3. Click a finding to see the solution and Agent 3's verdict.
4. **Mark as approved** is available only for solutions that Agent 3 marked as correct. It records your decision; it does not change the scanned project. **Request change** records a note.
5. When the scan is finished, **Export PDF** downloads `securedev-report.pdf`. It contains a summary, every finding with its suggested change, Agent 3's verdict and your decisions.
6. To fix issues, tick their boxes (or click **Select all**) and click **Fix selected issues**. Agent 4 saves the fixed project in a new `fixed-<project>` folder next to the original. Issues that need manual review cannot be selected, and issues solved by the same change are selected together.
7. Click **Export PDF** again after the fix. The report then lists the fixed and the unfixed issues, the new folder and the next steps.

Options, set in the same PowerShell window before `npm run dev`:

| Option | Purpose |
|---|---|
| `$env:NO_AI="1"` | Skip AI in Agents 2 and 3 |
| `$env:SAMPLE="1"` | Show sample data without running the agents |

## 13. Important Git and security practices

Before pushing changes to GitHub:

- Never commit real API keys, passwords, access tokens, private keys, or `.env` files.
- Do not commit the Python virtual environment.
- Do not commit generated reports if they may contain secrets or sensitive repository content.
- Do not commit large OSV database ZIP files; download them separately.
- Do not commit Ollama model files.
- Keep scanner binaries out of Git if the team chooses to distribute them separately. If they are excluded, each developer must install them locally.
- The test project intentionally contains security-demo patterns and a fake credential-like value. Keep it clearly labelled as fake. Never replace it with a real credential.
- Run Gitleaks before pushing.
- Review every file included in the commit.

Useful commands:

```powershell
git status
git add README.md requirements.txt setup.ps1 src rules frontend
git diff --cached
git commit -m "Describe your change"
git push
```

Only stage the folders and files that you have reviewed. If `Tools/` is intentionally tracked in your repository, add it separately after checking the binaries and repository size.

## 14. Troubleshooting

### `python` or `py` is not recognized

Install Python and enable the option to add Python to PATH. Open a new PowerShell window and check `python --version`.

### `semgrep` is not recognized

Activate the virtual environment as described in section 7.3. If Semgrep is not installed there, install `requirements.txt` again (section 6).

### `ollama` is not recognized

Install Ollama for Windows and open a new terminal. Check whether Ollama is running in the system tray.

### Ollama API is unavailable

Check:

```powershell
ollama list
```

Then confirm that the local service responds at `http://localhost:11434`.

### OSV-Scanner did not complete

- If the project has no dependency file such as `requirements.txt` or `pom.xml`, OSV-Scanner has nothing to check and is reported as not completed. The other scanners still run.
- Otherwise, check the expected `osv-databases\osv-scalibr\<ecosystem>\all.zip` structure and confirm that the ZIP files were downloaded completely.
- For manual scans, also check `$env:OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY`.

### Web page problems

| Message or problem | What to do |
|---|---|
| "The backend is not running" | Run `npm run dev` again in the `frontend` folder |
| "A scan is still running" | Wait for it, or refresh the page to stop it |
| The folder window does not appear | Check the taskbar, or paste the folder path |

### Semgrep cannot load rules

Use the combined JSON rule file:

```powershell
semgrep scan --config .\rules\securedev-security.json --json .\test-project
```

Avoid the YAML rule files from earlier experiments. The JSON rule configuration is the tested configuration for this project snapshot.

## 15. Current development status

| Area | Current status |
|---|---|
| OSV-Scanner installation | Completed |
| Gitleaks installation | Completed |
| Semgrep installation | Completed |
| Local Semgrep JSON rules | Created and tested |
| Ollama installation | Completed |
| Qwen model download and test | Completed |
| OSV offline database download | Completed for PyPI and Maven |
| Detection Agent | Implemented; runs all three scanners with the offline OSV databases |
| Remediation Agent | Implemented (suggest-only) and tested on `test-project` |
| Verification Agent | Implemented and tested on `test-project` |
| Feedback loop (Agent 3 → 1 → 2 → 3) | Implemented, at most 3 rounds |
| Fix Agent | Implemented and tested on copies of `test-project`; command line and web page |
| Full pipeline | `src/run_pipeline.py`; Agents 1–3 tested with and without AI, with Agent 4 tested without AI |
| Web page | Runs all four agents; tested without AI |

### Known limits

- Semgrep finds only the problems listed in section 10. The Python rules are mostly for Flask and the Java rules for servlets and Spring; other frameworks are not covered. Template injection, debug mode and exposed secrets are checked in Python only.
- Injection, XSS and path traversal are found when the data stays in one function; data passed between functions or files is not followed.
- Passwords written in page text or documentation are not detected.
- Only vulnerable packages, most secrets and weak hashes that are not used for passwords can be fixed automatically. For other problems, Agent 2 gives the steps.
- `correct` means that the scanners no longer report the problem on a changed copy. It does not prove that the application still works.
- Syntax of a suggested change is checked for Python files only.
- Run one scan at a time; scans share the `reports\scanner-raw` folder.

## 16. Official references

- [OSV-Scanner documentation](https://google.github.io/osv-scanner/)
- [OSV-Scanner offline mode](https://google.github.io/osv-scanner/usage/offline-mode/)
- [OSV-Scanner releases](https://github.com/google/osv-scanner/releases)
- [Gitleaks repository and releases](https://github.com/gitleaks/gitleaks)
- [Semgrep documentation](https://semgrep.dev/docs/)
- [Semgrep installation](https://semgrep.dev/docs/getting-started/)
- [Ollama for Windows](https://ollama.com/download)
- [Ollama model library](https://ollama.com/library)
