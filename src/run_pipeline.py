"""
SecureDev AI: runs Agent 1, Agent 2 and Agent 3 in order on one project folder.
No agent modifies the project folder.

Usage:
    python src/run_pipeline.py <project-folder> [--no-ai]
"""

import argparse
import json
import os
import re
import subprocess
import sys
import sysconfig
from pathlib import Path

SRC = Path(__file__).resolve().parent

# Agent 1 looks for semgrep on PATH; also find one installed next to this Python.
os.environ["PATH"] = os.pathsep.join([sysconfig.get_path("scripts"), os.environ.get("PATH", "")])


def run_agent(script: str, *args: str) -> tuple[int, str | None]:
    """Run one agent, show its output, return (exit code, saved report)."""
    report = None
    process = subprocess.Popen(
        [sys.executable, "-u", str(SRC / script), *args],
        stdout=subprocess.PIPE, text=True, encoding="utf-8", errors="replace",
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
    )
    for line in process.stdout:
        print(line, end="", flush=True)
        saved = re.match(r"\[REPORT\] Saved to: (.+)", line)
        if saved:
            report = saved.group(1).strip()
    return process.wait(), report


def main() -> int:
    sys.stdout.reconfigure(errors="replace")
    parser = argparse.ArgumentParser(description="Run all SecureDev AI agents.")
    parser.add_argument("target", help="Project folder to check.")
    parser.add_argument("--no-ai", action="store_true",
                        help="Skip Ollama in Agent 2 and Agent 3.")
    args = parser.parse_args()
    target = str(Path(args.target).resolve())
    no_ai = ["--no-ai"] if args.no_ai else []

    # Agent 1 exits with 1 when only its AI step failed; its report is still usable.
    code, detection = run_agent("detection_agent.py", target)
    if not detection:
        print("[ERROR] Agent 1 saved no report. Pipeline stopped.")
        return code or 1

    print()
    findings = json.loads(Path(detection).read_text(encoding="utf-8"))[
        "normalized_evidence"]["findings"]
    remediation = None
    if findings:
        code, remediation = run_agent(
            "remediation_agent.py", "--report", detection, "--target", target, *no_ai)
        if not remediation:
            print("[ERROR] Agent 2 saved no report. Pipeline stopped.")
            return code or 1
        print()

    extra = ["--remediation", remediation] if remediation else []
    code, verification = run_agent(
        "verification_agent.py", "--report", detection, "--target", target, *extra, *no_ai)
    if not verification:
        print("[ERROR] Agent 3 saved no report.")
        return code or 1

    print("\n=== PIPELINE FINISHED ===")
    print(f"Agent 1: {detection}")
    print(f"Agent 2: {remediation or 'nothing to solve'}")
    print(f"Agent 3: {verification}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
