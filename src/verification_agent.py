"""
SecureDev AI | Agent 3: Verification

Checks the reports of Agent 1 and Agent 2 against the real source code:

1. Agent 1: rescans the project and confirms that each finding is really there.
   Also lists findings that Agent 1's report does not contain.
2. Agent 2: applies each suggested change to a TEMPORARY COPY, checks that it
   can be implemented, then rescans the copy to see whether the problem is gone
   and nothing new appeared.
3. If anything is wrong, sends its notes back to Agent 1 (--feedback). Agent 1
   writes a new report, Agent 2 writes new solutions, and both are checked again
   (at most 3 rounds).
4. Saves reports/verification-report-<date>-<time>.json.

Safety model:
- The project folder is only read. Changes are tested on a temporary copy.
- Verdicts come from scanners and fixed Python rules, NOT from the LLM.
  The LLM only explains them.
- Secret values are never printed, sent to the LLM or written to reports.

Usage:
    python src/verification_agent.py
    python src/verification_agent.py --report reports/detection-report-XXXX.json
    python src/verification_agent.py --no-ai              # skip Ollama
"""

import argparse
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent))

import detection_agent  # noqa: E402
from detection_agent import (  # noqa: E402
    MODEL,
    OLLAMA_URL,
    REPORT_DIR,
    ROOT,
    collect_evidence,
    load_json,
    process_evidence,
)
from remediation_agent import (  # noqa: E402
    STRATEGY_WEAK_HASH,
    apply_edits,
    choose_fixed_version,
    load_osv_fix_versions,
    make_diff,
    read_source,
    redact_diff,
    redact_line,
    resolve_target_file,
)

MAX_REWORKS = 3
RESCAN_DIR = detection_agent.RAW_DIR / "verification"
DEPENDENCY = "dependency_vulnerability"
SECRET = "potential_hardcoded_secret"
PASSWORD_WORD = re.compile(r"passw(or)?d|passphrase|pwd", re.I)
NOT_COPIED = shutil.ignore_patterns(
    ".git", "node_modules", ".venv", "venv", ".ve_SecureDev",
    "__pycache__", "osv-databases", "reports",
)


# ============================================================
# 1. COMPARING FINDINGS
# ============================================================

def file_of(finding: dict, base: Path) -> str:
    """Path of a finding relative to the scanned folder."""
    path = Path(str(finding.get("file") or finding.get("source_file")))
    if not path.is_absolute():
        path = base / path
    try:
        return path.resolve().relative_to(base).as_posix()
    except ValueError:
        return path.as_posix()


def simplify(findings: list[dict], base: Path) -> list[dict]:
    """Keep only what is needed to recognise the same finding in two scans."""
    return [
        {
            "finding": f,
            "type": f.get("type"),
            "file": file_of(f, base),
            "line": f.get("start_line"),
            "rule": None if f.get("type") == SECRET else f.get("rule_id"),
            "package": str(f.get("package")).lower(),
            "advisories": set(f.get("advisory_ids") or []) | set(f.get("aliases") or []),
        }
        for f in findings
    ]


def same(a: dict, b: dict, lines: dict | None = None) -> bool:
    """Is `b` the same problem as `a`? `lines` maps old to new line numbers."""
    if (a["type"], a["file"]) != (b["type"], b["file"]):
        return False
    if a["type"] == DEPENDENCY:
        return a["package"] == b["package"] and bool(a["advisories"] & b["advisories"])
    line = (lines or {}).get(a["file"], {}).get(a["line"], a["line"])
    return a["rule"] == b["rule"] and line == b["line"]


def scan(folder: Path, raw_dir: Path) -> tuple[list[dict], list[dict], set[str]]:
    """Run Agent 1's scanners. Returns (evidence, findings, failed scanners)."""
    # Separate raw folder: Agent 2 still needs Agent 1's raw OSV report.
    detection_agent.RAW_DIR = raw_dir
    evidence = collect_evidence(folder)
    findings = simplify(process_evidence(evidence, folder)["findings"], folder)
    return evidence, findings, {
        s["scanner"] for s in evidence if s["status"] != "completed"
    }


def public_finding(item: dict, origin: str) -> dict:
    f = item["finding"]
    return {
        "origin": origin,
        "type": item["type"],
        "title": f.get("title"),
        "file": item["file"],
        "line": item["line"],
        "package": f.get("package"),
        "installed_version": f.get("installed_version"),
        "advisory_ids": f.get("advisory_ids") or [],
        "scanners": [s["scanner"] for s in f["evidence_sources"]],
    }


# ============================================================
# 2. AGENT 1 CHECK
# ============================================================

def check_detection(item: dict, target: Path, rescan: list[dict], failed: set[str]) -> dict:
    """Confirm one Agent 1 finding against the source code and a new scan."""
    f = item["finding"]
    path = resolve_target_file(f.get("file") or f.get("source_file"), target)
    code = None

    if path is None:
        return {"status": "not_confirmed", "code": None,
                "reason": "The reported file does not exist in the project."}

    if item["line"]:
        try:
            lines, _ = read_source(path)
        except UnicodeDecodeError:
            lines = None
        if lines is not None and not 1 <= item["line"] <= len(lines):
            return {"status": "not_confirmed", "code": None,
                    "reason": f"Line {item['line']} does not exist in the file."}
        if lines is not None:
            code = (
                "<REDACTED>" if item["type"] == SECRET
                else redact_line(lines[item["line"] - 1].strip())
            )

    if any(same(item, other) for other in rescan):
        return {"status": "confirmed", "code": code,
                "reason": "The new scan of the source code finds the same problem."}

    missing = sorted({s["scanner"] for s in f["evidence_sources"]} & failed)
    if missing:
        return {"status": "not_checked", "code": code,
                "reason": f"Scanner did not complete: {', '.join(missing)}."}

    return {"status": "not_confirmed", "code": code,
            "reason": "The new scan does not find this problem in the source code."}


# ============================================================
# 3. AGENT 2 CHECK
# ============================================================

def restore_edits(proposal: dict, lines: list[str]) -> list[dict]:
    """Agent 2 hides secrets in its report; take the real line from the source."""
    edits = []
    for edit in proposal["edits"]:
        edit = dict(edit)
        index = edit["line"] - 1
        if proposal["contains_secret"] and "old" in edit and 0 <= index < len(lines):
            current = lines[index].rstrip("\r\n")
            if redact_line(current) == edit["old"]:
                edit["old"] = current
        edits.append(edit)
    return edits


def python_error(text: str, name: str) -> str | None:
    try:
        compile(text.lstrip("\ufeff"), name, "exec")
    except (SyntaxError, ValueError) as exc:
        return str(exc)
    return None


def try_solution(proposal: dict, target: Path) -> tuple[list[dict], str | None, bool]:
    """Returns (edits, problem, can the change be implemented)."""
    path = resolve_target_file(proposal["file"], target)
    if path is None:
        return [], "The file to change does not exist in the project.", False

    try:
        lines, _ = read_source(path)
        edits = restore_edits(proposal, lines)
        after = apply_edits(lines, edits)
    except ValueError as exc:
        return [], f"The change cannot be applied: {exc}", False

    diff = make_diff(proposal["file"], lines, after)
    if proposal["contains_secret"]:
        diff = redact_diff(diff)
    if diff != proposal["diff"]:
        return [], "The diff in the report does not match the suggested change.", False

    if path.suffix.lower() == ".py" and not python_error("".join(lines), path.name):
        error = python_error("".join(after), path.name)
        if error:
            return [], f"The changed file is not valid Python: {error}", False

    if proposal["strategy"] == STRATEGY_WEAK_HASH and any(
        PASSWORD_WORD.search(e.get("old", "")) for e in edits
    ):
        return [], (
            "The code hashes a password. A plain SHA-256 digest is not safe for "
            "passwords; use Argon2, bcrypt, scrypt or PBKDF2 with a salt."
        ), True

    return edits, None, True


def apply_to_copy(copy: Path, edits_by_file: dict) -> dict:
    """Write all changes to the temporary copy. Returns the line number maps."""
    maps = {}
    for name, edits in edits_by_file.items():
        path = copy / name
        lines, bom = read_source(path)
        replaced = apply_edits(lines, [e for e in edits if e["kind"] == "replace"])
        after = apply_edits(replaced, [e for e in edits if e["kind"] == "insert"])
        path.chmod(path.stat().st_mode | stat.S_IWRITE)  # the original may be read-only
        path.write_bytes(
            (b"\xef\xbb\xbf" if bom else b"") + "".join(after).encode("utf-8")
        )

        # `after` is `replaced` plus inserted lines, so walk both together.
        maps[name], old = {}, 0
        for new, line in enumerate(after, start=1):
            if old < len(replaced) and line == replaced[old]:
                old += 1
                maps[name][old] = new
    return maps


def check_remediation(
    proposals: list[dict],
    findings: list[dict],
    rescan: list[dict],
    failed_before: set[str],
    target: Path,
) -> tuple[dict, list[dict]]:
    """
    Test all solutions together on a temporary copy.
    Returns ({proposal_id: verdict}, findings introduced by the solutions).
    """
    verdicts = {}
    usable = {}
    edits_by_file = defaultdict(list)

    for p in proposals:
        if not p["automated"]:
            verdicts[p["proposal_id"]] = {
                "verdict": "manual_review",
                "can_be_implemented": None,
                "reason": " ".join(p["notes"])
                or "Agent 2 gives manual steps only, so there is no change to test.",
            }
            continue
        edits, problem, possible = try_solution(p, target)
        if problem:
            verdicts[p["proposal_id"]] = {
                "verdict": "incorrect",
                "can_be_implemented": possible,
                "reason": problem,
            }
            continue
        usable[p["proposal_id"]] = p
        edits_by_file[p["file"]].extend(edits)

    if not usable:
        return verdicts, []

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp:
        temp = Path(temp).resolve()
        copy = temp / "project"
        shutil.copytree(target, copy, ignore=NOT_COPIED, ignore_dangling_symlinks=True)

        print(f"\n[VERIFY] Testing {len(usable)} solution(s) on a temporary copy...")
        maps = apply_to_copy(copy, edits_by_file)
        evidence, after, failed = scan(copy, temp / "raw")
        fixes = load_osv_fix_versions(evidence)

    failed |= failed_before
    known = rescan + findings
    new = [
        a for a in after
        if a["file"] in edits_by_file and not any(same(k, a, maps) for k in known)
    ]

    for pid, p in usable.items():
        own = [
            f for f in findings
            if f["finding"]["finding_id"] in p["finding_ids"] and f["file"] == p["file"]
        ]
        result = {
            "verdict": "correct",
            "can_be_implemented": True,
            "reason": "The change was applied to a copy; the new scan no longer "
                      "finds the problem and nothing new appeared.",
        }
        verdicts[pid] = result

        needed = {s["scanner"] for f in own for s in f["finding"]["evidence_sources"]}
        missing = sorted((needed | {"Gitleaks", "Semgrep"}) & failed)
        remaining = [a for a in after if any(same(f, a, maps) for f in own)]
        added = [a for a in new if a["file"] == p["file"]]

        if own and own[0]["type"] == DEPENDENCY:
            added = [a for a in added if a["package"] == own[0]["package"]]

        if missing:
            result["verdict"] = "manual_review"
            result["reason"] = f"Scanner did not complete: {', '.join(missing)}."
        elif own and own[0]["type"] == DEPENDENCY and (remaining or added):
            left = remaining + added
            ids = sorted({i for a in left for i in a["finding"]["advisory_ids"]})
            version, _ = choose_fixed_version([a["finding"] for a in left], fixes)
            reason = (
                f"{p['package']} {p['proposed_version']} is still affected by: "
                f"{', '.join(ids)}."
            )
            if version:
                result.update(verdict="incorrect", minimum_version=version,
                              reason=f"{reason} Use {version} or later.")
            elif remaining:
                result.update(verdict="incorrect", reason=reason)
            else:
                result.update(
                    verdict="manual_review",
                    reason=f"The reported advisories are fixed, but {reason} "
                           "No fixed version is known.",
                )
        elif remaining:
            result.update(verdict="incorrect",
                          reason="The problem is still found after the change.")
        elif added:
            titles = sorted({str(a["finding"].get("title")) for a in added})
            result.update(verdict="incorrect",
                          reason=f"The change creates a new finding: {'; '.join(titles)}")

    return verdicts, new


# ============================================================
# 4. FEEDBACK LOOP: AGENT 3 -> AGENT 1 -> AGENT 2
# ============================================================

def feedback_for(proposals: list[dict], verdicts: dict, rejected_ids: set[str]) -> list[dict]:
    """Notes about wrong solutions, for findings that really exist."""
    return [
        {
            "finding_id": finding_id,
            "proposal_id": p["proposal_id"],
            "reason": verdicts[p["proposal_id"]]["reason"],
            "minimum_version": verdicts[p["proposal_id"]].get("minimum_version"),
        }
        for p in proposals
        if verdicts[p["proposal_id"]]["verdict"] == "incorrect"
        for finding_id in p["finding_ids"]
        if finding_id not in rejected_ids
    ]


def run_agent(number: int, script: str, *args: str) -> Path | None:
    """Run Agent 1 or 2 again. Returns the report it saved."""
    run = subprocess.run(
        [sys.executable, str(ROOT / "src" / script), *args],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
    )
    saved = re.search(r"^\[REPORT\] Saved to: (.+)$", run.stdout, re.M)
    if run.returncode or not saved:
        print(f"[WARNING] Agent {number} could not rework: {(run.stderr or run.stdout)[-300:]}")
        return None
    print(f"[FEEDBACK] Agent {number} saved a new report: {saved.group(1).strip()}")
    return Path(saved.group(1).strip())


def send_back(feedback: dict, target: Path, no_ai: bool) -> tuple[Path, Path | None] | None:
    """
    Agent 1 revises its report, then Agent 2 solves the revised report.
    Returns (detection report, remediation report), or None if an agent failed.
    """
    print(
        f"\n[FEEDBACK] Sending notes to Agent 1: "
        f"{len(feedback['rejected_findings'])} wrong finding(s), "
        f"{len(feedback['missed_findings'])} missed finding(s), "
        f"{len(feedback['solution_feedback'])} solution note(s)..."
    )
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp:
        path = Path(temp) / "feedback.json"
        path.write_text(json.dumps(feedback), encoding="utf-8")
        detection = run_agent(1, "detection_agent.py", str(target), "--feedback", str(path))

    if not detection:
        return None
    if not load_json(detection)["normalized_evidence"]["findings"]:
        return detection, None

    # Agent 1's new report also carries the solution notes for Agent 2.
    remediation = run_agent(
        2, "remediation_agent.py", "--report", str(detection),
        "--target", str(target), "--feedback", str(detection),
        *(["--no-ai"] if no_ai else []),
    )
    return (detection, remediation) if remediation else None


# ============================================================
# 5. AI EXPLANATION
# ============================================================

def explain(results: list[dict], new_findings: list[dict]) -> str:
    """Ask Ollama for a summary. It cannot change any verdict."""
    print("\n[AI] Ollama is summarising the verification results...")
    facts = [
        {k: r[k] for k in ("finding_id", "title", "file", "detection_check", "solution_check")}
        for r in results
    ]
    prompt = f"""
You are Agent 3: the Verification Agent in SecureDev AI.
The verdicts below were already decided by scanners and fixed rules.
Summarise them for a developer in at most 6 short sentences: which solutions
are correct, which need manual work and why, and any new findings.
Do not change a verdict. Do not invent CVEs, versions, files or impacts.

Return valid JSON only: {{"summary": "..."}}

Results:
{json.dumps(facts, ensure_ascii=False)}

New findings:
{json.dumps(new_findings, ensure_ascii=False)}
"""
    response = httpx.post(
        OLLAMA_URL,
        json={
            "model": MODEL, "prompt": prompt, "stream": False, "format": "json",
            "options": {"temperature": 0, "num_ctx": 8192, "num_predict": 800},
        },
        timeout=httpx.Timeout(600.0, connect=10.0),
    )
    response.raise_for_status()
    return str(json.loads(response.json()["response"])["summary"])


# ============================================================
# 6. MAIN EXECUTION
# ============================================================

def newest(pattern: str) -> list[Path]:
    return sorted(REPORT_DIR.glob(pattern), key=lambda p: p.stat().st_mtime, reverse=True)


def find_reports(args: argparse.Namespace) -> tuple[Path | None, Path | None]:
    """Find an Agent 1 report and the Agent 2 report that was made from it."""
    if args.remediation:
        remediation = Path(args.remediation).resolve()
        if args.report or not remediation.is_file():
            return Path(args.report).resolve() if args.report else None, remediation
        return Path(load_json(remediation)["source_detection_report"]), remediation

    detection = (
        Path(args.report).resolve() if args.report
        else next(iter(newest("detection-report-*.json")), None)
    )
    for path in newest("remediation-report-*.json"):
        source = load_json(path).get("source_detection_report")
        if detection and source and Path(source).resolve() == detection:
            return detection, path
    return detection, None


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="SecureDev AI Agent 3: verify the reports of Agent 1 and "
                    "Agent 2. Never modifies project files."
    )
    parser.add_argument("--report", help="Agent 1 report (default: newest).")
    parser.add_argument("--remediation",
                        help="Agent 2 report (default: newest one made from the Agent 1 report).")
    parser.add_argument("--target", help="Project folder (default: from the report).")
    parser.add_argument("--no-ai", action="store_true", help="Skip the Ollama summary.")
    return parser.parse_args()


def main() -> int:
    sys.stdout.reconfigure(errors="replace")
    args = parse_args()

    detection_path, remediation_path = find_reports(args)
    if not detection_path or not detection_path.is_file():
        print("[ERROR] No Agent 1 report found. Run Agent 1 first.")
        return 2

    detection = load_json(detection_path)
    raw_findings = detection["normalized_evidence"]["findings"]
    if raw_findings and not (remediation_path and remediation_path.is_file()):
        print("[ERROR] No Agent 2 report found for this Agent 1 report. Run Agent 2 first.")
        return 2

    target = Path(args.target or detection["target"]).resolve()
    if not target.is_dir():
        print(f"[ERROR] Target directory does not exist: {target}")
        return 2

    print("=== SecureDev AI | Agent 3: Verification ===")
    print(f"Target            : {target}")
    print(f"Detection report  : {detection_path}")
    print(f"Remediation report: {remediation_path}")
    print("This agent only verifies; it does not modify project files.")

    print("\n[VERIFY] Scanning the project again to check Agent 1...")
    # Kept on disk because the revised reports refer to these scanner files.
    evidence, rescan, failed = scan(target, RESCAN_DIR)

    first_reports = (detection_path, remediation_path)
    rounds, notes, removed, added = [], [], [], []

    while True:
        # Stage 1: check Agent 1 against the source code
        findings = simplify(
            load_json(detection_path)["normalized_evidence"]["findings"], target
        )
        checks = [check_detection(f, target, rescan, failed) for f in findings]
        rejected = [
            {"finding": f["finding"], "reason": c["reason"]}
            for f, c in zip(findings, checks) if c["status"] == "not_confirmed"
        ]
        missed = [r for r in rescan if not any(same(f, r) for f in findings)]

        # Stage 2: check Agent 2 on a temporary copy
        proposals = load_json(remediation_path)["proposals"] if remediation_path else []
        verdicts, introduced = check_remediation(
            proposals, findings, rescan, failed, target
        )
        wrong = feedback_for(
            proposals, verdicts, {r["finding"]["finding_id"] for r in rejected}
        )

        if not (rejected or missed or wrong) or len(rounds) == MAX_REWORKS:
            break

        # Agent 2 builds its solutions from scratch, so earlier notes are repeated.
        notes += wrong
        rounds.append({
            "wrong_findings": [
                {"finding_id": r["finding"]["finding_id"], "reason": r["reason"]}
                for r in rejected
            ],
            "missed_findings": [public_finding(m, "not_in_agent1_report") for m in missed],
            "wrong_solutions": wrong,
            "new_detection_report": None,
            "new_remediation_report": None,
        })
        revised = send_back({
            "detection_report": str(detection_path),
            "remediation_report": str(remediation_path) if remediation_path else None,
            "rejected_findings": rejected,
            "missed_findings": [m["finding"] for m in missed],
            "solution_feedback": notes,
            "scanner_evidence": evidence,
        }, target, args.no_ai)
        if not revised:
            break

        removed += [
            {**public_finding(f, "removed_from_agent1_report"),
             "finding_id": f["finding"]["finding_id"], "reason": c["reason"]}
            for f, c in zip(findings, checks) if c["status"] == "not_confirmed"
        ]
        added += missed
        detection_path, remediation_path = revised
        rounds[-1]["new_detection_report"] = str(detection_path)
        rounds[-1]["new_remediation_report"] = str(remediation_path) if remediation_path else None

    # Stage 3: one result per Agent 1 finding
    # The same advisory can occur in several files, so the file is part of the key.
    by_finding = {(i, p["file"]): p for p in proposals for i in p["finding_ids"]}
    results = []
    for f, check in zip(findings, checks):
        finding_id = f["finding"]["finding_id"]
        p = by_finding.get((finding_id, f["file"])) or by_finding.get((finding_id, None))
        if p is None:
            solution = {"verdict": "missing", "can_be_implemented": None,
                        "reason": "Agent 2 gave no solution for this finding."}
        elif check["status"] == "not_confirmed":
            solution = {"verdict": "not_needed", "can_be_implemented": None,
                        "reason": "Agent 1's finding was not confirmed. Run Agent 1 again."}
        else:
            solution = dict(verdicts[p["proposal_id"]])
            if solution["verdict"] == "incorrect":
                solution["verdict"] = "manual_review"
                solution["reason"] = (
                    "No correct solution was found; the last one is wrong: "
                    + solution["reason"]
                )
        rejected_before = list(dict.fromkeys(
            n["reason"] for n in notes if n["finding_id"] == finding_id
        ))
        results.append({
            "finding_id": finding_id,
            "proposal_id": p["proposal_id"] if p else None,
            "title": f["finding"].get("title"),
            "file": f["file"],
            "line": f["line"],
            "detection_check": check,
            "solution_check": solution,
            "rejected_before": rejected_before,
            "verified_diff": p["diff"] if p and solution["verdict"] == "correct" else None,
            "manual_steps": p["manual_steps"] if p else [],
        })

    new_findings = (
        [public_finding(m, "not_in_agent1_report") for m in added + missed]
        + [public_finding(i, "created_by_solution") for i in introduced]
    )

    limitations = [
        "Verified means that the scanners no longer report the problem; it does "
        "not prove that the application still works. Run the project's tests.",
        "Syntax is checked for Python files only.",
    ]
    if failed:
        limitations.append(f"Scanners that did not complete: {', '.join(sorted(failed))}.")

    ai_summary = None
    if args.no_ai:
        limitations.append("AI summary was skipped (--no-ai).")
    elif results or new_findings:
        try:
            ai_summary = explain(results, new_findings)
        except Exception as exc:
            print(f"[WARNING] AI summary failed: {exc}")
            limitations.append(f"AI summary unavailable: {exc}")

    # Stage 4: display and report
    for r in results:
        print("\n" + "=" * 60)
        print(f"{r['finding_id']}  ({r['proposal_id'] or 'no solution'})")
        print(f"Issue    : {r['title']}")
        print(f"File     : {r['file']}" + (f":{r['line']}" if r["line"] else ""))
        print(f"Agent 1  : {r['detection_check']['status']} - {r['detection_check']['reason']}")
        for reason in r["rejected_before"]:
            print(f"Rejected : {reason}")
        print(f"Agent 2  : {r['solution_check']['verdict']} - {r['solution_check']['reason']}")

    for r in removed:
        print(f"\n[REMOVED] {r['finding_id']}: {r['title']} ({r['file']}) - {r['reason']}")
    for n in new_findings:
        print(f"\n[NEW] {n['origin']}: {n['title']} ({n['file']})")

    now = datetime.now()
    out = REPORT_DIR / f"verification-report-{now:%Y%m%d-%H%M%S}.json"
    summary = {
        "findings_checked": len(results),
        "agent1": dict(Counter(r["detection_check"]["status"] for r in results)),
        "agent2": dict(Counter(r["solution_check"]["verdict"] for r in results)),
        "wrong_findings_removed": len(removed),
        "new_findings": len(new_findings),
        "feedback_rounds": len(rounds),
        "files_modified": 0,
    }
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({
        "agent": "Verification Agent",
        "target": str(target),
        "generated_at": now.astimezone().isoformat(),
        "model": MODEL,
        "mode": "verify_only",
        "source_detection_report": str(first_reports[0]),
        "source_remediation_report": str(first_reports[1]) if first_reports[1] else None,
        "final_detection_report": str(detection_path),
        "final_remediation_report": str(remediation_path) if remediation_path else None,
        "summary": summary,
        "ai_summary": ai_summary,
        "results": results,
        "removed_findings": removed,
        "new_findings": new_findings,
        "feedback_rounds": rounds,
        "scanner_status": [
            {k: s[k] for k in ("scanner", "status", "exit_code")} for s in evidence
        ],
        "limitations": limitations,
    }, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"\n[SUMMARY] {json.dumps(summary)}")
    print(f"[REPORT] Saved to: {out}")
    print("[DONE] Agent 3 finished. No project files were modified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
