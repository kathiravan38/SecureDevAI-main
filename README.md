# SecureDev AI

**SecureDev AI** is a local-first security analysis project designed to inspect a software repository using security scanning tools and a locally hosted language model.

> **Project status:** Baseline / development snapshot. OSV Scanner, Gitleaks, Semgrep, the local Semgrep rules, and Ollama have been installed and tested individually. Their complete integration into `src/detection_agent.py` is still in progress. Do not assume every setup step below is already automated by the agent. The Remediation Agent (`src/remediation_agent.py`) is implemented in suggest-only mode: it gives solutions for the Detection Agent's findings and never modifies project files.

## 1. Project goals

SecureDev AI aims to help developers:

- Identify vulnerable dependencies.
- Detect exposed secrets such as API keys and tokens.
- Find selected insecure coding patterns in Python and Java.
- Present findings with evidence.
- Suggest remediation steps; the developer decides which changes to make.
- Re-scan the repository to verify whether issues were fixed.

### Planned agent workflow

1. **Detection Agent** – runs security scanners and structures their findings.
2. **Remediation Agent** – reads the Detection Agent report and suggests a solution for each finding. It does not modify files; the developer reviews the suggestions and makes the changes.
3. **Verification Agent** – re-runs checks and reports fixed, unresolved, or inconclusive findings.
4. **Orchestrator** – coordinates the agents and passes results between them.

The project is intended to use one local Ollama model sequentially rather than loading a separate model for each agent.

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

## 3. Repository layout

The project uses the following important directories and files:

```text
SecureDevAI/
│
├── src/
│   ├── detection_agent.py
│   └── remediation_agent.py
│
├── rules/
│   ├── python-security.json
│   ├── java-security.json
│   └── securedev-security.json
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
├── reports/                 # Generated reports; do not commit real secrets
├── .ve_SecureDev/           # Local Python virtual environment; do not commit
└── README.md
```

Some folders, generated reports, and files may only exist on a developer's local machine. The repository may evolve as the agents are integrated.

## 4. Requirements

For the Windows setup described in this guide:

- Windows 10 or Windows 11, 64-bit.
- Git.
- Python 3.11 (Python 3.10+ may work with the selected tools, but this project has been developed with Python 3.11.4).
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

## 6. Install Python and create the virtual environment

Check Python and Git:

```powershell
py -3.11 --version
git --version
```

Create a project-local virtual environment:

```powershell
py -3.11 -m venv .ve_SecureDev
```

Install the Python packages currently used / tested during development:

```powershell
.\.ve_SecureDev\Scripts\python.exe -m pip install --upgrade pip
.\.ve_SecureDev\Scripts\python.exe -m pip install httpx pydantic pytest
```

If the project later includes a `requirements.txt`, prefer installing from that file:

```powershell
.\.ve_SecureDev\Scripts\python.exe -m pip install -r requirements.txt
```

> Keep the virtual environment local. Do not upload `.ve_SecureDev/` to GitHub.

## 7. Install the security scanning tools

### 7.1 OSV-Scanner

OSV-Scanner checks project dependencies against known vulnerability information from the OSV database.

Install using WinGet:

```powershell
winget install Google.OSVScanner
```

Check installation:

```powershell
osv-scanner --version
```

If WinGet is unavailable, download the Windows x64 executable from the official [OSV-Scanner releases](https://github.com/google/osv-scanner/releases) page. Place it in the project's `Tools` folder and use the executable path in commands.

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

Install it using the Python 3.11 installation:

```powershell
py -3.11 -m pip install semgrep
```

Check installation:

```powershell
semgrep --version
```

If the `semgrep` command is not found, locate the Python Scripts directory and add it to the user's PATH, or invoke the executable using its full path.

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

**Current integration note:** The local database has been downloaded and tested as a setup resource. Passing the database path and offline flags from `detection_agent.py` is still pending. Until that integration is completed, do not assume the Detection Agent automatically uses these local database files.

See the official [OSV-Scanner offline mode documentation](https://google.github.io/osv-scanner/usage/offline-mode/).

## 10. Semgrep local rules

The project maintains local JSON rule files:

| File | Purpose |
|---|---|
| `rules/python-security.json` | Selected Python security checks |
| `rules/java-security.json` | Selected Java security checks |
| `rules/securedev-security.json` | Combined Python and Java rules |

The current demonstration rules include:

- Python: detects `hashlib.md5(...)` usage.
- Java: detects `MessageDigest.getInstance("MD5")`.
- Java: includes a rule for `MessageDigest.getInstance("SHA-1")`.

These are demonstration / project-specific rules, not a complete security audit rule set. A clean Semgrep result does not prove that a repository is secure.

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
.\Tools\gitleaks.exe dir .\test-project
```

A non-zero exit code can mean that Gitleaks found a secret-like value. Review the findings; it does not automatically mean the scanner failed.

### Semgrep

```powershell
semgrep scan --config .\rules\securedev-security.json --json .\test-project
```

## 12. Run the Python code

Use the project's virtual environment Python executable:

```powershell
.\.ve_SecureDev\Scripts\python.exe -m py_compile .\src\detection_agent.py .\src\remediation_agent.py
```

This checks Python syntax without running the agents or calling the LLM.

The Detection Agent entry point and full run command may change during integration. Check the latest source code and project instructions before running the complete pipeline.

Run all commands from the repository root (not from inside `src`).

### 12.1 Agent 1 – Detection Agent

```powershell
.\.ve_SecureDev\Scripts\python.exe .\src\detection_agent.py .\test-project
```

Saves `reports\detection-report-<date>-<time>.json`. Agent 2 needs this report.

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
git add README.md src rules
git diff --cached
git commit -m "Add SecureDev AI baseline and setup documentation"
git push
```

Only stage the folders and files that you have reviewed. If `Tools/` is intentionally tracked in your repository, add it separately after checking the binaries and repository size.

## 14. Troubleshooting

### `python` or `py` is not recognized

Install Python 3.11 and enable the option to add Python to PATH. Open a new PowerShell window and check `py -3.11 --version`.

### `semgrep` is not recognized

Try:

```powershell
py -3.11 -m pip show semgrep
```

If installed, add the Python 3.11 `Scripts` directory to PATH or call `semgrep.exe` using its full path.

### `ollama` is not recognized

Install Ollama for Windows and open a new terminal. Check whether Ollama is running in the system tray.

### Ollama API is unavailable

Check:

```powershell
ollama list
```

Then confirm that the local service responds at `http://localhost:11434`.

### OSV offline scan cannot find a database

Check the environment variable:

```powershell
$env:OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY
```

Check the expected `osv-scalibr\<ecosystem>\all.zip` structure and confirm that the ZIP files were downloaded completely.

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
| Scanner integration into Detection Agent | In progress |
| Remediation Agent | Implemented (suggest-only) and tested on `test-project` |
| Verification Agent | Planned / in progress |
| Full multi-agent workflow | Not yet complete |

## 16. Official references

- [OSV-Scanner documentation](https://google.github.io/osv-scanner/)
- [OSV-Scanner offline mode](https://google.github.io/osv-scanner/usage/offline-mode/)
- [OSV-Scanner releases](https://github.com/google/osv-scanner/releases)
- [Gitleaks repository and releases](https://github.com/gitleaks/gitleaks)
- [Semgrep documentation](https://semgrep.dev/docs/)
- [Semgrep installation](https://semgrep.dev/docs/getting-started/)
- [Ollama for Windows](https://ollama.com/download)
- [Ollama model library](https://ollama.com/library)
