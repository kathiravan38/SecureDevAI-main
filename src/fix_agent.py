"""
SecureDev AI | Agent 4: Fix

Creates a fixed copy of the project that contains only the solutions the user
selected:

    D:\\hello-project  ->  D:\\fixed-hello-project

1. Reads Agent 3's report. Only solutions that Agent 3 marked as correct can
   be selected; one solution can solve several findings.
2. Copies the project to a temporary folder, scans it, applies the selected
   solutions and scans it again.
3. If the selected problems are gone and nothing new appeared, saves the copy
   next to the original project. Otherwise no folder is created.
4. Saves reports/fix-report-<date>-<time>.json with the fixed and unfixed
   findings.

Safety model:
- The original project is only read. An existing folder is never overwritten.
- Changes come from Agent 2's fixed rules. No LLM is used.
- A finding counts as fixed only when the final scan no longer finds it.
- Secret values are never printed or written to reports.

Usage:
    python src/fix_agent.py                            # asks what to fix
    python src/fix_agent.py --list                     # only show the choices
    python src/fix_agent.py --select FIX-2 FIX-5
    python src/fix_agent.py --select all
    python src/fix_agent.py --report reports/verification-report-XXXX.json
"""

import argparse
import json
import os
import shutil
import stat
import sys
import tempfile
import time
import uuid
from collections import defaultdict
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from detection_agent import REPORT_DIR, ROOT, load_json  # noqa: E402
from remediation_agent import STRATEGY_DEPENDENCY, STRATEGY_SECRET  # noqa: E402
from verification_agent import (  # noqa: E402
    DEPENDENCY,
    apply_to_copy,
    newest,
    public_finding,
    same,
    scan,
    simplify,
    try_solution,
)

# Can be installed or created again. Git history can still contain an exposed secret.
LEFT_OUT = {".git", "node_modules", ".venv", "venv", ".ve_SecureDev", "__pycache__"}


class FixError(Exception):
    """A problem that the user can understand and solve."""


# ============================================================
# 1. WHAT CAN BE FIXED
# ============================================================

def load_choices(report: dict) -> list[dict]:
    """Agent 2's solutions that Agent 3 verified, with the findings they solve."""
    if not report.get("final_remediation_report"):
        return []
    path = Path(report["final_remediation_report"])
    if not path.is_file():
        raise FixError(f"Agent 2's report no longer exists: {path}")

    results = defaultdict(list)
    for r in report["results"]:
        results[r["proposal_id"]].append(r)
    return [
        {"proposal": p, "results": results[p["proposal_id"]]}
        for p in load_json(path)["proposals"]
        if results[p["proposal_id"]] and all(
            r["solution_check"]["verdict"] == "correct" for r in results[p["proposal_id"]]
        )
    ]


def print_choices(report: dict, choices: list[dict]) -> None:
    print("\nIssues that can be fixed:")
    for number, c in enumerate(choices, start=1):
        p, count = c["proposal"], len(c["results"])
        solves = f"  (solves {count} findings)" if count > 1 else ""
        print(f"  {number}. [{p['proposal_id']}] {p['title']} - {p['file']}{solves}")
        print(f"     {p['description']}")
    if not choices:
        print("  None.")

    fixable = {c["proposal"]["proposal_id"] for c in choices}
    others = [r for r in report["results"] if r["proposal_id"] not in fixable]
    if others:
        print("\nCannot be fixed automatically:")
        for r in others:
            print(f"  -  {r['title']} - {r['file']}")


def parse_selection(values: list[str], choices: list[dict]) -> list[dict]:
    """Accepts numbers from the list, FIX-ids or 'all', separated by spaces or commas."""
    words = [w for value in values for w in value.replace(",", " ").split()]
    if any(w.lower() == "all" for w in words):
        return choices
    wanted = set()
    for word in words:
        for number, c in enumerate(choices, start=1):
            if word.upper() in (str(number), c["proposal"]["proposal_id"]):
                wanted.add(number - 1)
                break
        else:
            raise FixError(
                f"'{word}' cannot be fixed automatically or is not in the list."
            )
    return [c for i, c in enumerate(choices) if i in wanted]


def ask(report: dict) -> list[str]:
    """Ask the user what to fix. Returns the selected FIX-ids."""
    choices = load_choices(report)
    print_choices(report, choices)
    if not choices:
        return []
    target = Path(report["target"])
    try:
        while True:
            answer = input(
                "\nWhich issues do you want to fix? "
                "(for example 1,3 or all; press Enter to fix nothing): "
            ).strip()
            if not answer:
                return []
            try:
                selected = parse_selection([answer], choices)
            except FixError as exc:
                print(exc)
                continue
            if selected:
                break
        print(f"\nThe fixed project will be saved in {free_folder(target)}")
        print("The original project will not be changed.")
        if input(f"Create it with {len(selected)} fix(es)? [y/N]: ").strip().lower() not in ("y", "yes"):
            return []
    except EOFError:
        return []
    return [c["proposal"]["proposal_id"] for c in selected]


# ============================================================
# 2. FOLDERS
# ============================================================

def free_folder(target: Path) -> Path:
    """D:/hello-project -> D:/fixed-hello-project, or ...-2 when that exists."""
    if not target.name:
        raise FixError("A whole drive cannot be fixed. Scan a project folder instead.")
    first = folder = target.parent / f"fixed-{target.name}"
    number = 2
    while os.path.lexists(folder):
        folder = first.with_name(f"{first.name}-{number}")
        number += 1
    return folder


def copy_project(target: Path, copy: Path) -> list[str]:
    """Copy the project. Returns the folders that were left out."""
    left_out = []

    def ignore(folder: str, names: list[str]) -> set[str]:
        skip = {n for n in names if n in LEFT_OUT}
        skip |= {n for n in names if (Path(folder) / n / "pyvenv.cfg").is_file()}
        if Path(folder) == ROOT:
            skip |= {"reports", "osv-databases"} & set(names)
        left_out.extend((Path(folder) / n).relative_to(target).as_posix() for n in skip)
        return skip

    try:
        # Links are copied as real files, so no change can reach the original.
        shutil.copytree(target, copy, ignore=ignore, ignore_dangling_symlinks=True)
    except (OSError, shutil.Error) as exc:
        raise FixError(f"The project could not be copied: {exc}") from exc
    return sorted(left_out)


def save_project(copy: Path, target: Path) -> Path:
    """Put the checked copy next to the original. Never leaves a half-copied folder."""
    partial = target.parent / f".fixed-{target.name}-{uuid.uuid4().hex[:8]}"
    try:
        shutil.copytree(copy, partial)
        for attempt in range(5):
            output = free_folder(target)
            try:
                os.rename(partial, output)
                return output
            except OSError:
                # A virus scanner can hold new files open for a moment.
                if attempt == 4:
                    raise
                time.sleep(1)
    except (OSError, shutil.Error) as exc:
        raise FixError(f"The fixed project could not be saved in {target.parent}: {exc}") from exc
    finally:
        if partial.exists():
            for path in partial.rglob("*"):  # Windows cannot delete read-only files
                path.chmod(path.stat().st_mode | stat.S_IWRITE)
            shutil.rmtree(partial, ignore_errors=True)


# ============================================================
# 3. APPLY AND CHECK
# ============================================================

def apply_selected(selected: list[dict], copy: Path) -> dict:
    """Apply the selected solutions to the copy. Returns the line number maps."""
    edits_by_file = defaultdict(list)
    for c in selected:
        p = c["proposal"]
        edits, problem, _ = try_solution(p, copy)
        if problem:
            raise FixError(
                f"{p['proposal_id']} ({p['file']}) cannot be applied: {problem} "
                "If you changed the project after the scan, scan it again."
            )
        edits_by_file[p["file"]].extend(edits)

    try:
        return apply_to_copy(copy, edits_by_file)
    except ValueError as exc:
        raise FixError(f"The selected solutions cannot be applied together: {exc}") from exc


def scanners_of(item: dict) -> set[str]:
    return {s["scanner"] for s in item["finding"]["evidence_sources"]}


def check_copy(wanted: list[dict], before: list[dict], after: list[dict],
               failed: set[str], maps: dict) -> list[str]:
    """Reasons why the copy must not be saved (empty when everything is fine)."""
    needed = {"Gitleaks", "Semgrep"}.union(*(scanners_of(w) for w in wanted))
    missing = sorted(needed & failed)
    if missing:
        return [f"Scanner did not complete: {', '.join(missing)}."]

    problems = [
        f"Still found after the change: {w['finding'].get('title')} ({w['file']})"
        for w in wanted if any(same(w, a, maps) for a in after)
    ]
    problems += [
        f"New problem after the change: {a['finding'].get('title')} ({a['file']})"
        for a in after
        if not scanners_of(a) <= failed and not any(same(b, a, maps) for b in before)
    ]
    return list(dict.fromkeys(problems))


def fix(target: Path, findings: list[dict], selected: list[dict]) -> dict:
    """Returns the outcome; `output` is None when the final check failed."""
    chosen = {(r["finding_id"], r["file"]) for c in selected for r in c["results"]}
    wanted = [f for f in findings if (f["finding"]["finding_id"], f["file"]) in chosen]
    if {(w["finding"]["finding_id"], w["file"]) for w in wanted} != chosen:
        raise FixError("The reports do not match each other. Scan the project again.")

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp:
        temp = Path(temp).resolve()
        copy = temp / "project"
        print("\n[FIX] Copying the project...", flush=True)
        left_out = copy_project(target, copy)

        print("[FIX] Scanning the copy before the change...", flush=True)
        _, before, failed_before = scan(copy, temp / "raw-before")
        gone = [
            w for w in wanted
            if not scanners_of(w) & failed_before and not any(same(w, b) for b in before)
        ]
        if gone:
            raise FixError(
                f"The project changed after the scan: {gone[0]['finding'].get('title')} "
                f"({gone[0]['file']}) is no longer found there. Scan the project again."
            )

        print(f"[FIX] Applying {len(selected)} solution(s) to the copy...", flush=True)
        maps = apply_selected(selected, copy)

        print("[FIX] Scanning the fixed copy...", flush=True)
        evidence, after, failed_after = scan(copy, temp / "raw-after")
        failed = failed_before | failed_after
        problems = check_copy(wanted, before, after, failed, maps)

        output = None
        if not problems:
            print("[FIX] The check passed. Saving the fixed project...", flush=True)
            output = save_project(copy, target)

    return {"output": output, "problems": problems, "after": after, "maps": maps,
            "left_out": left_out, "failed": failed, "evidence": evidence}


# ============================================================
# 4. REPORT
# ============================================================

def next_steps(selected: list[dict]) -> list[str]:
    steps = []
    for c in selected:
        p = c["proposal"]
        if p["strategy"] == STRATEGY_DEPENDENCY:
            steps.append(f"Install the packages again; {p['file']} now uses "
                         f"{p['package']} {p['proposed_version']}.")
        elif p["strategy"] == STRATEGY_SECRET:
            steps += p["notes"] + p["manual_steps"]
        else:
            steps += p["notes"]
    return list(dict.fromkeys(steps + ["Test the fixed project before you use it."]))


def build_report(report: dict, report_path: Path, findings: list[dict],
                 selected: list[dict], done: dict) -> dict:
    chosen = {c["proposal"]["proposal_id"] for c in selected}
    by_key = {(f["finding"]["finding_id"], f["file"]): f for f in findings}
    fixed, unfixed = [], []

    for r in report["results"]:
        check = r["solution_check"]
        row = {k: r[k] for k in ("finding_id", "proposal_id", "title", "file", "line")}
        if r["proposal_id"] in chosen and done["output"]:
            fixed.append({**row, "diff": r["verified_diff"],
                          "reason": "The final scan no longer finds the problem."})
            continue
        if r["proposal_id"] in chosen:
            row.update(status="fix_failed", reason=" ".join(done["problems"]))
        elif check["verdict"] == "correct":
            row.update(status="not_selected", reason="You did not select this issue.")
        else:
            row.update(status=check["verdict"], reason=check["reason"])
        item = by_key.get((r["finding_id"], r["file"]))
        row["still_found"] = bool(
            item and any(same(item, a, done["maps"]) for a in done["after"])
        )
        unfixed.append({**row, "manual_steps": r["manual_steps"]})

    others = [
        public_finding(a, "not_in_agent3_report") for a in done["after"]
        if not any(same(f, a, done["maps"]) for f in findings)
    ] if done["output"] else []
    limitations = [
        "Fixed means that the scanners no longer report the problem; it does not "
        "prove that the application still works.",
    ]
    if done["failed"]:
        limitations.append(f"Scanners that did not complete: {', '.join(sorted(done['failed']))}.")

    return {
        "agent": "Fix Agent",
        "target": report["target"],
        "fixed_project": str(done["output"]) if done["output"] else None,
        "generated_at": datetime.now().astimezone().isoformat(),
        "mode": "fixed_copy",
        "source_verification_report": str(report_path),
        "selected_solutions": sorted(chosen),
        "summary": {
            "findings": len(report["results"]),
            "fixed": len(fixed),
            "unfixed": len(unfixed),
            "other_findings": len(others),
            "original_files_modified": 0,
        },
        "problems": done["problems"],
        "fixed": fixed,
        "unfixed": unfixed,
        "other_findings": others,
        "changed_files": sorted({c["proposal"]["file"] for c in selected}) if done["output"] else [],
        "left_out": done["left_out"],
        "next_steps": next_steps(selected) if done["output"] else [],
        "scanner_status": [
            {k: s[k] for k in ("scanner", "status", "exit_code")} for s in done["evidence"]
        ],
        "limitations": limitations,
    }


def print_result(result: dict) -> None:
    print("\n" + "=" * 60)
    for title, rows in (("FIXED", result["fixed"]), ("NOT FIXED", result["unfixed"])):
        print(f"{title} ({len(rows)})")
        for r in rows:
            print(f"  - {r['finding_id']}: {r['title']} ({r['file']})")
            if title == "NOT FIXED":
                print(f"    {r['reason']}")
    for f in result["other_findings"]:
        print(f"Also found in the fixed project: {f['title']} ({f['file']})")
    if result["left_out"]:
        print(f"\nNot copied: {', '.join(result['left_out'])}")
    if result["next_steps"]:
        print("\nNext steps:")
        for step in result["next_steps"]:
            print(f"  - {step}")


# ============================================================
# 5. MAIN EXECUTION
# ============================================================

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="SecureDev AI Agent 4: create a fixed copy of the project with "
                    "the selected solutions. Never modifies the original project."
    )
    parser.add_argument("--report", help="Agent 3 report (default: newest).")
    parser.add_argument("--select", nargs="+", metavar="ISSUE",
                        help="Solutions to apply: FIX-ids, numbers from the list, or all.")
    parser.add_argument("--list", action="store_true", help="Show the choices and stop.")
    return parser.parse_args()


def run(args: argparse.Namespace) -> int:
    path = (
        Path(args.report).resolve() if args.report
        else next(iter(newest("verification-report-*.json")), None)
    )
    if not path or not path.is_file():
        raise FixError("No Agent 3 report found. Run the other agents first.")
    report = load_json(path)
    target = Path(report["target"])

    print("=== SecureDev AI | Agent 4: Fix ===")
    print(f"Target             : {target}")
    print(f"Verification report: {path}")
    print("The original project is never changed; the fixes go into a new folder.")

    if not target.is_dir():
        raise FixError(f"The project folder does not exist: {target}")
    free_folder(target)  # stops early when the target is a whole drive

    choices = load_choices(report)
    if args.list:
        print_choices(report, choices)
        return 0
    if args.select:
        ids = [c["proposal"]["proposal_id"] for c in parse_selection(args.select, choices)]
    elif sys.stdin.isatty():
        ids = ask(report)
    else:
        raise FixError("Nothing was selected. Use --list and --select.")
    selected = [c for c in choices if c["proposal"]["proposal_id"] in ids]
    if not selected:
        print("\n[DONE] Nothing was selected, so no fixed project was created.")
        return 0

    findings = simplify(
        load_json(Path(report["final_detection_report"]))["normalized_evidence"]["findings"],
        target,
    )
    done = fix(target, findings, selected)
    result = build_report(report, path, findings, selected, done)
    print_result(result)

    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    out = REPORT_DIR / f"fix-report-{datetime.now():%Y%m%d-%H%M%S}.json"
    out.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\n[SUMMARY] {json.dumps(result['summary'])}")
    print(f"[REPORT] Saved to: {out}")

    if not done["output"]:
        print("[ERROR] The final check failed, so no fixed project was created:")
        for problem in done["problems"]:
            print(f"  - {problem}")
        return 1
    print(f"[FIXED] Saved to: {done['output']}")
    print("[DONE] Agent 4 finished. The original project was not changed.")
    return 0


def main() -> int:
    sys.stdout.reconfigure(errors="replace")
    try:
        return run(parse_args())
    except FixError as exc:
        print(f"[ERROR] {exc}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
