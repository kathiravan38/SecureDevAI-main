
import argparse
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path

import httpx


# ============================================================
# 1. CONFIGURATION
# ============================================================

ROOT = Path(__file__).resolve().parents[1]

MODEL = "qwen3:4b-instruct-2507-q4_K_M"
OLLAMA_URL = "http://localhost:11434/api/generate"

OSV = ROOT / "Tools" / "osv-scanner_windows_amd64.exe"
GITLEAKS = ROOT / "Tools" / "gitleaks.exe"

# Gitleaks' own rules plus the project's rule for simple passwords and keys
GITLEAKS_CONFIG = ROOT / "rules" / "gitleaks.toml"

# Local OSV vulnerability database
OSV_DB_DIR = ROOT / "osv-databases"

REPORT_DIR = ROOT / "reports"
RAW_DIR = REPORT_DIR / "scanner-raw"


# ============================================================
# 2. COMMON UTILITIES
# ============================================================

def save_raw_json(path: Path, content: str) -> bool:
    """Save scanner JSON output as UTF-8 without PowerShell encoding issues."""
    if not content.strip():
        return False

    try:
        json.loads(content)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return True
    except json.JSONDecodeError:
        return False


def load_json(path: Path):
    """Load JSON safely, including UTF-16 and UTF-8 BOM files."""
    raw = path.read_bytes()

    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        content = raw.decode("utf-16")
    elif raw.startswith(b"\xef\xbb\xbf"):
        content = raw.decode("utf-8-sig")
    else:
        content = raw.decode("utf-8")

    return json.loads(content)


def normalize_path(value: str, target: Path) -> str:
    """Normalize paths so scanner paths can be compared."""
    path = str(value).replace("\\", "/").lower()
    target_path = str(target.resolve()).replace("\\", "/").lower()

    if path.startswith(target_path + "/"):
        path = path[len(target_path) + 1:]

    return path.lstrip("./")


# ============================================================
# 3. SCANNER EXECUTION
# ============================================================

def run_json_scanner(
    name: str,
    command: list[str],
    raw_path: Path,
    output_mode: str = "stdout",
    env: dict[str, str] | None = None,
) -> dict:
    """
    Execute a scanner and save its JSON report.

    output_mode:
        stdout = JSON is captured from standard output.
        file   = Scanner writes JSON to the specified report path.
    """
    print(f"\n[DETECTION] Running {name}...")

    try:
        raw_path.parent.mkdir(parents=True, exist_ok=True)

        # Avoid accidentally loading a report from an earlier run.
        if raw_path.exists():
            raw_path.unlink()

        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=180,
            check=False,
            env=env,
        )

        if output_mode == "stdout":
            json_saved = save_raw_json(raw_path, result.stdout or "")
        else:
            json_saved = raw_path.is_file()

            if json_saved:
                try:
                    load_json(raw_path)
                except Exception:
                    json_saved = False

        # Exit code 1 can indicate findings, depending on the scanner.
        completed = result.returncode in (0, 1) and json_saved

        console_output = (
            (result.stderr or "") + "\n" +
            (result.stdout or "")
        ).strip()

        if len(console_output) > 1500:
            console_output = (
                console_output[:1000] +
                "\n[Console output truncated]\n" +
                console_output[-500:]
            )

        status = "completed" if completed else "check_required"

        print(
            f"[{'DONE' if completed else 'WARNING'}] "
            f"{name}: exit code {result.returncode}"
        )

        if not json_saved:
            print("[WARNING] Valid JSON report was not generated.")

        return {
            "scanner": name,
            "status": status,
            "exit_code": result.returncode,
            "json_report": str(raw_path) if json_saved else None,
            "output": console_output or "No console output returned.",
        }

    except subprocess.TimeoutExpired:
        message = "Scanner timed out after 180 seconds."

    except Exception as exc:
        message = f"Scanner execution failed: {exc}"

    print(f"[WARNING] {name}: {message}")

    return {
        "scanner": name,
        "status": "failed",
        "exit_code": None,
        "json_report": None,
        "output": message,
    }


def collect_evidence(target: Path) -> list[dict]:
    """Run all available scanners and save their JSON reports."""

    results = []

    # --------------------------------------------------------
    # OSV Scanner - Offline vulnerability scanning
    # --------------------------------------------------------

    if OSV.is_file():

        osv_env = os.environ.copy()

        # Local database root containing osv-scalibr/
        osv_env["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"] = str(
            OSV_DB_DIR
        )

        results.append(
            run_json_scanner(
                "OSV-Scanner",
                [
                    str(OSV),
                    "scan",
                    "source",
                    "-r",
                    str(target),
                    "--format",
                    "json",
                    "--offline",
                ],
                RAW_DIR / "osv.json",
                env=osv_env,
            )
        )

    else:
        results.append({
            "scanner": "OSV-Scanner",
            "status": "failed",
            "exit_code": None,
            "json_report": None,
            "output": f"Executable not found: {OSV}",
        })

    # --------------------------------------------------------
    # Gitleaks - Secret detection
    # --------------------------------------------------------

    if GITLEAKS.is_file():

        results.append(
            run_json_scanner(
                "Gitleaks",
                [
                    str(GITLEAKS),
                    "dir",
                    str(target),
                    "--no-banner",
                    "--redact",
                    "--config",
                    str(GITLEAKS_CONFIG),
                    "--report-format",
                    "json",
                    "--report-path",
                    str(RAW_DIR / "gitleaks.json"),
                ],
                RAW_DIR / "gitleaks.json",
                output_mode="file",
            )
        )

    else:
        results.append({
            "scanner": "Gitleaks",
            "status": "failed",
            "exit_code": None,
            "json_report": None,
            "output": f"Executable not found: {GITLEAKS}",
        })

    # --------------------------------------------------------
    # Semgrep - Local security rules
    # --------------------------------------------------------

    semgrep = shutil.which("semgrep")
    semgrep_rules = ROOT / "rules" / "securedev-security.json"

    if semgrep and semgrep_rules.is_file():

        results.append(
            run_json_scanner(
                "Semgrep",
                [
                    semgrep,
                    "scan",
                    "--config",
                    str(semgrep_rules),
                    "--json",
                    str(target),
                ],
                RAW_DIR / "semgrep.json",
            )
        )

    else:
        results.append({
            "scanner": "Semgrep",
            "status": "failed",
            "exit_code": None,
            "json_report": None,
            "output": (
                "Semgrep executable or local security rules "
                "were not found."
            ),
        })

    return results


# ============================================================
# 4. EVIDENCE NORMALIZATION
# ============================================================

def make_osv_findings(osv_data: dict) -> list[dict]:
    findings = []

    for result in osv_data.get("results", []):
        source = result.get("source", {})

        for package_entry in result.get("packages", []):
            package = package_entry.get("package", {})

            for group in package_entry.get("groups", []):
                ids = group.get("ids", [])
                aliases = group.get("aliases", [])

                finding_id = (
                    "OSV-" + (ids[0] if ids else "UNKNOWN")
                )

                findings.append({
                    "finding_id": finding_id,
                    "type": "dependency_vulnerability",
                    "title": (
                        "Vulnerability in "
                        f"{package.get('name', 'unknown package')}"
                    ),
                    "package": package.get("name"),
                    "installed_version": package.get("version"),
                    "ecosystem": package.get("ecosystem"),
                    "source_file": source.get("path"),
                    "source_type": source.get("type"),
                    "advisory_ids": ids,
                    "aliases": aliases,
                    "severity_score": group.get("max_severity"),
                    "severity_label": None,
                    "evidence_sources": [{
                        "scanner": "OSV-Scanner",
                        "record_type": "advisory_group",
                    }],
                })

    return findings


def make_gitleaks_findings(gitleaks_data: list) -> list[dict]:
    findings = []

    for index, item in enumerate(gitleaks_data, start=1):
        findings.append({
            "finding_id": f"GITLEAKS-{index}",
            "type": "potential_hardcoded_secret",
            "title": item.get(
                "Description",
                "Potential secret detected",
            ),
            "file": item.get("File"),
            "start_line": item.get("StartLine"),
            "end_line": item.get("EndLine"),
            "start_column": item.get("StartColumn"),
            "end_column": item.get("EndColumn"),
            "rule_id": item.get("RuleID"),
            "fingerprint": item.get("Fingerprint"),
            "evidence_sources": [{
                "scanner": "Gitleaks",
                "rule_id": item.get("RuleID"),
                "fingerprint": item.get("Fingerprint"),
            }],
        })

    return findings


def make_semgrep_findings(semgrep_data: dict) -> list[dict]:
    findings = []

    for index, item in enumerate(
        semgrep_data.get("results", []),
        start=1,
    ):
        extra = item.get("extra", {})
        metadata = extra.get("metadata", {})
        start = item.get("start", {})
        end = item.get("end", {})

        rule_id = item.get("check_id", "")
        lower_rule = rule_id.lower()

        if "aws" in lower_rule and (
            "secret" in lower_rule or "access-key" in lower_rule
        ):
            finding_type = "potential_hardcoded_secret"
        elif "md5" in lower_rule:
            finding_type = "weak_password_hashing"
        else:
            finding_type = "code_security_issue"

        findings.append({
            "finding_id": f"SEMGREP-{index}",
            "type": finding_type,
            "title": extra.get("message", "Semgrep finding"),
            "file": item.get("path"),
            "start_line": start.get("line"),
            "end_line": end.get("line"),
            "start_column": start.get("col"),
            "end_column": end.get("col"),
            "rule_id": rule_id,
            "severity": extra.get("severity"),
            "confidence": metadata.get("confidence"),
            "cwe": metadata.get("cwe", []),
            "evidence_sources": [{
                "scanner": "Semgrep",
                "rule_id": rule_id,
                "engine": extra.get("engine_kind"),
            }],
        })

    return findings


# ============================================================
# 5. FINDING CORRELATION
# ============================================================

def is_aws_secret_observation(finding: dict) -> bool:
    """Check whether the scanner rule specifically indicates an AWS secret."""
    for source in finding.get("evidence_sources", []):
        rule = str(source.get("rule_id", "")).lower()

        if source.get("scanner") == "Gitleaks":
            if "aws" in rule and (
                "access" in rule or "token" in rule
            ):
                return True

        if source.get("scanner") == "Semgrep":
            if "aws" in rule and (
                "secret" in rule or "access-key" in rule
            ):
                return True

    return False


def correlate_secret_findings(
    findings: list[dict],
    target: Path,
) -> list[dict]:
    """
    Merge matching AWS-secret observations only.

    Requirements:
    - Same normalized file path.
    - Same starting line.
    - One Gitleaks AWS observation.
    - One Semgrep AWS observation.
    """
    correlated = []
    candidates = {}

    for finding in findings:
        if (
            finding.get("type") != "potential_hardcoded_secret"
            or not is_aws_secret_observation(finding)
        ):
            correlated.append(finding)
            continue

        file_path = normalize_path(
            finding.get("file", ""),
            target,
        )
        line = finding.get("start_line")

        key = (file_path, line)
        candidates.setdefault(key, []).append(finding)

    for (file_path, line), group in candidates.items():
        gitleaks_items = [
            item for item in group
            if any(
                source.get("scanner") == "Gitleaks"
                for source in item.get("evidence_sources", [])
            )
        ]

        semgrep_items = [
            item for item in group
            if any(
                source.get("scanner") == "Semgrep"
                for source in item.get("evidence_sources", [])
            )
        ]

        if gitleaks_items and semgrep_items:
            matched = [gitleaks_items[0], semgrep_items[0]]

            correlated.append({
                "finding_id": f"CORRELATED-SECRET-{len(correlated) + 1}",
                "type": "potential_hardcoded_secret",
                "title": "Potential hardcoded AWS credential",
                "file": matched[0].get("file"),
                "normalized_file": file_path,
                "start_line": line,
                "correlated": True,
                "correlated_scanners": ["Gitleaks", "Semgrep"],
                "evidence_sources": [
                    source
                    for item in matched
                    for source in item.get("evidence_sources", [])
                ],
                "original_finding_ids": [
                    item["finding_id"] for item in matched
                ],
                "validation_status": "not_verified",
            })

            # Preserve any additional observations instead of discarding them.
            used_ids = {
                item["finding_id"] for item in matched
            }

            correlated.extend(
                item for item in group
                if item["finding_id"] not in used_ids
            )

        else:
            correlated.extend(group)

    return correlated


def drop_repeats(findings: list[dict], *fields: str) -> list[dict]:
    """Keep one finding per place; one line can match a rule more than once."""
    kept = {}
    for finding in findings:
        kept.setdefault(tuple(finding.get(f) for f in fields), finding)
    return list(kept.values())


def process_evidence(
    scanner_results: list[dict],
    target: Path,
) -> dict:
    """Load, normalize and correlate reports from this scanner run."""
    print("\n[PROCESSOR] Loading scanner JSON reports...")

    scanner_files = {
        item["scanner"]: item.get("json_report")
        for item in scanner_results
    }

    osv_findings = []
    gitleaks_findings = []
    semgrep_findings = []

    if scanner_files.get("OSV-Scanner"):
        osv_data = load_json(Path(scanner_files["OSV-Scanner"]))
        osv_findings = make_osv_findings(osv_data)

    if scanner_files.get("Gitleaks"):
        gitleaks_data = load_json(Path(scanner_files["Gitleaks"]))
        # Gitleaks' own rules come first because they name the kind of secret.
        gitleaks_findings = drop_repeats(
            sorted(
                make_gitleaks_findings(gitleaks_data),
                key=lambda f: str(f["rule_id"]).startswith("securedev-"),
            ),
            "file", "start_line",
        )

    if scanner_files.get("Semgrep"):
        semgrep_data = load_json(Path(scanner_files["Semgrep"]))
        semgrep_findings = drop_repeats(
            make_semgrep_findings(semgrep_data),
            "file", "start_line", "rule_id",
        )

    all_findings = (
        osv_findings + gitleaks_findings + semgrep_findings
    )

    print("[PROCESSOR] Correlating matching secret observations...")

    final_findings = correlate_secret_findings(
        all_findings,
        target,
    )

    return {
        "summary": {
            "osv_advisory_groups": len(osv_findings),
            "gitleaks_findings": len(gitleaks_findings),
            "semgrep_findings": len(semgrep_findings),
            "raw_observations": len(all_findings),
            "normalized_findings": len(final_findings),
        },
        "findings": final_findings,
    }


# ============================================================
# 6. AI ANALYSIS
# ============================================================



def analyze_evidence(
    target: Path,
    scanner_results: list[dict],
    normalized_evidence: dict,
) -> dict:
    """Analyze all normalized findings in one Ollama request."""

    all_findings = normalized_evidence.get("findings", [])

    if not all_findings:
        return {
            "agent": "Detection Agent",
            "target": str(target),
            "summary": "No normalized findings were available for AI analysis.",
            "findings": [],
            "scanner_status": [],
            "limitations": ["No findings were supplied for AI analysis."],
        }

    print(
        f"\n[AI] Sending all {len(all_findings)} findings "
        "to Ollama in one request..."
    )

    # Send compact scanner execution information, not large raw outputs.
    compact_scanner_status = []

    for result in scanner_results:
        compact_scanner_status.append({
            "scanner": result.get(
                "scanner",
                result.get("tool", "Unknown scanner")
            ),
            "status": result.get("status", "unknown"),
            "exit_code": result.get("exit_code"),
        })

    prompt = f"""
You are Agent 1: the Detection Agent in SecureDev AI.

Target project: {target}

Analyze all supplied security findings in ONE analysis.

The Python processing layer has already normalized and correlated
the scanner observations. Treat the supplied evidence as authoritative.

STRICT RULES:
1. Analyze only the supplied finding IDs.
2. Return every supplied finding ID exactly once.
3. Preserve every finding_id exactly.
4. Never invent CVEs, vulnerabilities, paths, line numbers or impacts.
5. Do not claim remote code execution, SSRF or another specific attack
   unless the supplied evidence supports that claim.
6. Do not expose actual secret values.
7. A detected secret does not prove that a credential is active.
8. Do not invent severity labels or CVSS scores.
9. If the evidence is insufficient, explicitly say that the impact
   cannot be established from the available evidence.
10. Keep each explanation short and factual.
11. Do not suggest or generate patches.
12. Distinguish scanner evidence from your interpretation.

Return valid JSON only in this structure:

{{
  "summary": "Short overall security analysis",
  "findings": [
    {{
      "finding_id": "Exact supplied finding ID",
      "explanation": "Brief evidence-based explanation",
      "potential_impact": "Supported potential impact, or state that it is unknown",
      "confidence": "high, medium, or low",
      "needs_manual_review": true
    }}
  ],
  "limitations": [
    "Important uncertainties or missing evidence"
  ]
}}

Scanner execution information:
{json.dumps(compact_scanner_status, ensure_ascii=False)}

All normalized findings:
{json.dumps(all_findings, ensure_ascii=False)}
"""

    print("[AI] Ollama is analyzing the complete evidence...")

    response = httpx.post(
        OLLAMA_URL,
        json={
            "model": MODEL,
            "prompt": prompt,
            "stream": False,
            "format": "json",
            "options": {
                "temperature": 0,
                "num_ctx": 4096,
                "num_predict": 1800,
            },
        },
        timeout=httpx.Timeout(600.0, connect=10.0),
    )

    response.raise_for_status()
    raw = response.json()["response"]

    try:
        parsed = json.loads(raw)

    except json.JSONDecodeError:
        REPORT_DIR.mkdir(parents=True, exist_ok=True)

        raw_path = REPORT_DIR / "detection-llm-invalid-response.txt"
        raw_path.write_text(raw, encoding="utf-8")

        raise ValueError(
            "Ollama returned invalid or incomplete JSON. "
            f"Raw response saved to: {raw_path}"
        )

    ai_findings = parsed.get("findings", [])

    if not isinstance(ai_findings, list):
        raise ValueError("AI response has an invalid findings structure.")

    expected_ids = {
        item["finding_id"]
        for item in all_findings
    }

    returned_ids = [
        item.get("finding_id")
        for item in ai_findings
    ]

    # Reject IDs that do not exist in the scanner evidence.
    invalid_ids = [
        finding_id
        for finding_id in returned_ids
        if finding_id not in expected_ids
    ]

    if invalid_ids:
        raise ValueError(
            f"AI returned unsupported finding IDs: {invalid_ids}"
        )

    # Reject duplicate IDs.
    if len(returned_ids) != len(set(returned_ids)):
        raise ValueError("AI returned duplicate finding IDs.")

    # Preserve findings that the AI accidentally omitted.
    returned_id_set = set(returned_ids)
    limitations = parsed.get("limitations", [])
    if not isinstance(limitations, list):
         limitations = [
		"AI returned limitations in an invalid format."
	]
    for original in all_findings:
        finding_id = original["finding_id"]

        if finding_id not in returned_id_set:
            ai_findings.append({
                "finding_id": finding_id,
                "explanation": (
                    "AI did not provide an explanation for this finding."
                ),
                "potential_impact": (
                    "Impact requires manual review of the scanner evidence."
                ),
                "confidence": "low",
                "needs_manual_review": True,
            })

            limitations.append(
                f"AI omitted finding {finding_id}."
            )

    print(
        f"[AI] Analysis completed. "
        f"{len(ai_findings)} findings preserved."
    )

    return {
        "agent": "Detection Agent",
        "target": str(target),
        "summary": parsed.get(
            "summary",
            "Security findings were analyzed."
        ),
        "findings": ai_findings,
        "scanner_status": compact_scanner_status,
        "limitations": list(dict.fromkeys(limitations)),
    }


# ============================================================
# 7. REPORT GENERATION
# ============================================================

def save_report(
    target: Path,
    scanner_results: list[dict],
    normalized_evidence: dict,
    analysis: dict,
    extra: dict | None = None,
) -> Path:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")

    report_path = REPORT_DIR / f"detection-report-{timestamp}.json"

    report = {
        "agent": "Detection Agent",
        "target": str(target),
        "generated_at": datetime.now().astimezone().isoformat(),
        "model": MODEL,
        "scanner_evidence": scanner_results,
        "normalized_evidence": normalized_evidence,
        "analysis": analysis,
        **(extra or {}),
    }

    report_path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    return report_path


# ============================================================
# 8. FEEDBACK FROM AGENT 3
# ============================================================

def revise_report(target: Path, feedback_path: Path) -> int:
    """
    Correct an earlier report using Agent 3's verification.

    Findings that Agent 3 did not find in the source code are removed and
    findings missing from the report are added. Finding IDs do not change.
    Notes about solutions are passed on to Agent 2 in "feedback".
    """
    try:
        data = load_json(feedback_path)
        previous = load_json(Path(data["detection_report"]))
        rejected = [item["finding"] for item in data["rejected_findings"]]
        missed = data["missed_findings"]
        solution_feedback = data["solution_feedback"]
        new_evidence = data["scanner_evidence"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"[ERROR] Cannot read the feedback file: {exc}")
        return 2

    evidence = previous["normalized_evidence"]
    findings = [f for f in evidence["findings"] if f not in rejected]
    used_ids = {f["finding_id"] for f in evidence["findings"]}

    for finding in missed:
        finding = dict(finding)
        base_id, number = finding["finding_id"], 2
        while finding["finding_id"] in used_ids:
            finding["finding_id"] = f"{base_id}-{number}"
            number += 1
        used_ids.add(finding["finding_id"])
        findings.append(finding)

    print(
        f"[AGENT 1] Feedback from Agent 3: {len(rejected)} finding(s) removed, "
        f"{len(missed)} added, {len(solution_feedback)} solution note(s) for Agent 2."
    )

    # Use Agent 3's newer scan where that scanner completed.
    newer = {
        item["scanner"]: item for item in new_evidence
        if item["status"] == "completed"
    }
    scanner_results = [
        newer.get(item["scanner"], item)
        for item in previous["scanner_evidence"]
    ]
    normalized_evidence = {
        "summary": {
            **evidence["summary"],
            "normalized_findings": len(findings),
        },
        "findings": findings,
    }

    analysis = previous["analysis"]
    if rejected or missed:
        try:
            analysis = analyze_evidence(
                target, scanner_results, normalized_evidence
            )
        except Exception as exc:
            print(f"[WARNING] AI analysis failed: {exc}")
            analysis = {"status": "failed", "error": str(exc)}

    report_path = save_report(
        target, scanner_results, normalized_evidence, analysis,
        {
            "revised_from": data["detection_report"],
            "removed_findings": data["rejected_findings"],
            "added_findings": len(missed),
            "feedback": solution_feedback,
        },
    )
    print(f"\n[REPORT] Saved to: {report_path}")
    print("[DONE] Agent 1 revised its report. No project files were modified.")
    return 0


# ============================================================
# 9. MAIN EXECUTION
# ============================================================

def main() -> int:
    parser = argparse.ArgumentParser(
        description="SecureDev AI Agent 1: detect issues. Never modifies project files."
    )
    parser.add_argument(
        "target", nargs="?", default=str(ROOT / "test-project"),
        help="Project folder to scan.",
    )
    parser.add_argument(
        "--feedback",
        help="JSON file from Agent 3; corrects the earlier report it names.",
    )
    args = parser.parse_args()
    target = Path(args.target).resolve()

    if not target.is_dir():
        print(f"[ERROR] Target directory does not exist: {target}")
        return 2

    print("=== SecureDev AI | Agent 1: Detection ===")
    print(f"Target: {target}")
    print("This agent detects and reports issues; it does not fix files.")

    if args.feedback:
        return revise_report(target, Path(args.feedback))

    # Stage 1: Scanner execution
    scanner_results = collect_evidence(target)

    # Stage 2: Evidence processing
    try:
        normalized_evidence = process_evidence(
            scanner_results,
            target,
        )
    except Exception as exc:
        print(f"\n[ERROR] Evidence processing failed: {exc}")
        return 1

    print("\n========== PROCESSING SUMMARY ==========")

    for key, value in normalized_evidence["summary"].items():
        print(f"{key}: {value}")

    # Stage 3: AI analysis
    try:
        print("\n[AGENT 1] Analyzing normalized evidence with Ollama...")

        analysis = analyze_evidence(
            target,
            scanner_results,
            normalized_evidence,
        )

    except Exception as exc:
        print(f"[ERROR] AI analysis failed: {exc}")

        analysis = {
            "status": "failed",
            "error": str(exc),
            "message": (
                "Scanner evidence was collected and normalized, "
                "but AI analysis did not complete."
            ),
        }

    # Stage 4: Save final report, even if AI analysis fails
    report_path = save_report(
        target,
        scanner_results,
        normalized_evidence,
        analysis,
    )

    print(f"\n[REPORT] Saved to: {report_path}")

    if analysis.get("status") == "failed":
        print("[WARNING] Report saved without AI analysis.")
        return 1

    print("\n=== DETECTION RESULTS ===")
    print(json.dumps(analysis, indent=2, ensure_ascii=False))

    print("\n[DONE] Agent 1 finished.")
    print("No project files were modified.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
