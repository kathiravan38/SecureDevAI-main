"""
SecureDev AI | Agent 2: Remediation

Reads the latest Detection Agent report and gives a solution for each
finding: a suggested code change (shown as a diff) and/or manual steps,
explained by the local Ollama model. The result is saved as a remediation
report.

Safety model:
- This agent ONLY suggests solutions. It never modifies project files;
  the developer decides what to change.
- Suggested code changes come from deterministic Python rules, NOT from the
  LLM. The LLM only explains the solutions and lists risks / extra steps.
- Secret values are never printed, sent to the LLM or written to reports.

Usage:
    python src/remediation_agent.py
    python src/remediation_agent.py --report reports/detection-report-XXXX.json
    python src/remediation_agent.py --no-ai              # skip Ollama
    python src/remediation_agent.py --feedback FILE      # rework (used by Agent 3)
"""

import argparse
import difflib
import json
import re
import sys
from datetime import datetime
from pathlib import Path

import httpx

# Reuse Agent 1 configuration and helpers (Agent 1 itself is not modified).
sys.path.insert(0, str(Path(__file__).resolve().parent))

from detection_agent import (  # noqa: E402
    MODEL,
    OLLAMA_URL,
    REPORT_DIR,
    ROOT,
    load_json,
)


# ============================================================
# 1. CONFIGURATION
# ============================================================

STRATEGY_WEAK_HASH = "replace_weak_hash"
STRATEGY_SECRET = "move_secret_to_environment"
STRATEGY_DEPENDENCY = "upgrade_dependency"
STRATEGY_MANUAL = "manual_review"

# A quoted string literal; used to hide secret values.
STRING_LITERAL = re.compile(r'(["\'])(?:\\.|(?!\1).)*\1')


# ============================================================
# 2. COMMON UTILITIES
# ============================================================

def find_latest_detection_report() -> Path | None:
    """Return the newest detection-report-*.json file, if any."""
    reports = sorted(REPORT_DIR.glob("detection-report-*.json"))
    return reports[-1] if reports else None


def redact_line(line: str) -> str:
    """Replace the content of every string literal with <REDACTED>."""
    return STRING_LITERAL.sub(
        lambda m: m.group(1) + "<REDACTED>" + m.group(1),
        line,
    )


def resolve_target_file(value: str | None, target: Path) -> Path | None:
    """
    Resolve a scanner-reported path to a file inside the target project.
    Files outside the target are never edited.
    """
    if not value:
        return None

    path = Path(value)

    if not path.is_absolute():
        path = target / path

    try:
        path = path.resolve()
        path.relative_to(target)
    except (OSError, ValueError):
        return None

    return path if path.is_file() else None


def relative_name(path: Path, target: Path) -> str:
    try:
        return path.relative_to(target).as_posix()
    except ValueError:
        return path.as_posix()


def read_source(path: Path) -> tuple[list[str], bool]:
    """
    Read a text file exactly, preserving line endings.
    Returns (lines with endings, has_utf8_bom).
    """
    raw = path.read_bytes()
    bom = raw.startswith(b"\xef\xbb\xbf")
    text = raw.decode("utf-8-sig" if bom else "utf-8")
    return text.splitlines(keepends=True), bom


def line_ending(line: str) -> str:
    if line.endswith("\r\n"):
        return "\r\n"
    if line.endswith("\n"):
        return "\n"
    return ""


def detect_newline(lines: list[str]) -> str:
    for line in lines:
        ending = line_ending(line)
        if ending:
            return ending
    return "\n"


def to_env_name(name: str) -> str:
    """awsAccessKeyId / aws_access_key_id -> AWS_ACCESS_KEY_ID"""
    snake = re.sub(r"(?<=[a-z0-9])([A-Z])", r"_\1", name)
    return re.sub(r"[^A-Za-z0-9]+", "_", snake).strip("_").upper()


def version_key(version: str) -> tuple:
    """Comparable key for typical dotted versions (1.10.0 > 1.9.2)."""
    parts = re.findall(r"\d+|[A-Za-z]+", str(version))
    return tuple(
        (1, int(part)) if part.isdigit() else (0, part.lower())
        for part in parts
    )


# ============================================================
# 3. EDIT MODEL
# ============================================================
#
# An edit is one of:
#   {"kind": "replace", "line": n, "old": "<exact text>", "new": "<text>"}
#   {"kind": "insert",  "line": n, "new": "<text>", "skip_if": "<regex>"}
#
# Line numbers are 1-based. Text is stored without line endings.
# Edits are applied only in memory, to build the suggested diff.
# "old" is checked first, so a stale report is detected.

def apply_edits(
    lines: list[str],
    edits: list[dict],
) -> list[str]:
    """Return a new list of lines with the edits applied."""
    result = list(lines)
    newline = detect_newline(lines)

    # Bottom-up so earlier line numbers stay valid.
    # On the same line a replacement runs before an insertion.
    ordered = sorted(
        edits,
        key=lambda e: (e["line"], 1 if e["kind"] == "replace" else 0),
        reverse=True,
    )

    for edit in ordered:
        index = edit["line"] - 1

        if edit["kind"] == "replace":
            if not 0 <= index < len(result):
                raise ValueError(f"Line {edit['line']} no longer exists.")

            current = result[index]
            ending = line_ending(current)

            if current[: len(current) - len(ending)] != edit["old"]:
                raise ValueError(
                    f"Line {edit['line']} changed since the scan; "
                    "re-run Agent 1."
                )

            result[index] = edit["new"] + ending

        elif edit["kind"] == "insert":
            skip = edit.get("skip_if")
            if skip and any(re.search(skip, line) for line in result):
                continue

            index = max(0, min(index, len(result)))
            result.insert(index, edit["new"] + newline)

    return result


def make_diff(path_label: str, before: list[str], after: list[str]) -> str:
    return "".join(
        difflib.unified_diff(
            [line.rstrip("\r\n") + "\n" for line in before],
            [line.rstrip("\r\n") + "\n" for line in after],
            fromfile=f"a/{path_label}",
            tofile=f"b/{path_label}",
        )
    )


def redact_diff(diff: str) -> str:
    """
    Hide string literals on removed and context lines of a diff.
    Added lines are generated by this agent and never contain the secret.
    """
    output = []
    for line in diff.splitlines(keepends=True):
        if line[:1] in "- " and not line.startswith("---"):
            output.append(line[0] + redact_line(line[1:]))
        else:
            output.append(line)
    return "".join(output)


# ============================================================
# 4. PROPOSAL BUILDERS (deterministic, no AI)
# ============================================================

def new_proposal(
    findings: list[dict],
    strategy: str,
    file_path: Path | None,
    target: Path,
    description: str,
) -> dict:
    return {
        "proposal_id": None,  # assigned later
        "finding_ids": [f["finding_id"] for f in findings],
        "finding_type": findings[0].get("type"),
        "title": findings[0].get("title"),
        "strategy": strategy,
        "file": relative_name(file_path, target) if file_path else None,
        "description": description,
        "automated": False,
        "edits": [],
        "diff": None,
        "manual_steps": [],
        "notes": [],
        "contains_secret": False,
    }


def finalize_proposal(proposal: dict, file_path: Path, target: Path) -> dict:
    """Compute the diff for an automated proposal and validate the edits."""
    lines, _ = read_source(file_path)

    try:
        after = apply_edits(lines, proposal["edits"])
    except ValueError as exc:
        proposal["automated"] = False
        proposal["edits"] = []
        proposal["notes"].append(f"Automatic change not possible: {exc}")
        return proposal

    diff = make_diff(relative_name(file_path, target), lines, after)

    if not diff:
        proposal["automated"] = False
        proposal["edits"] = []
        proposal["notes"].append("The proposed change would not modify the file.")
        return proposal

    proposal["automated"] = True
    proposal["diff"] = redact_diff(diff) if proposal["contains_secret"] else diff
    return proposal


# Steps for problems that need a developer, by Semgrep rule name.
MANUAL_ADVICE = {
    "python-sql-injection": (
        "Pass user input to the query as a parameter instead of joining it into the SQL text.",
        ["Write the query with placeholders, for example: "
         "db.execute('SELECT name FROM users WHERE name = ?', (name,)).",
         "For a LIKE search, put the % signs in the value: ('%' + term + '%',).",
         "The placeholder sign depends on the database: ? for SQLite, %s for MySQL and PostgreSQL."],
    ),
    "python-flask-xss": (
        "Let a template build the HTML, so that special characters are escaped.",
        ["Pass the data to render_template() or render_template_string() and show it "
         "with {{ value }}, which escapes it.",
         "If you must build HTML in Python, call markupsafe.escape() on every value.",
         "Do not use the |safe filter on data that a user can change."],
    ),
    "python-command-injection": (
        "Do not put user input into a command text.",
        ["Pass the command as a list and leave out shell=True, for example: "
         "subprocess.run(['ping', host]).",
         "Accept only expected values, such as names from a fixed list.",
         "If a Python function can do the same work, use it instead of a command."],
    ),
    "python-code-injection": (
        "Do not run user input as code.",
        ["Remove eval() or exec().",
         "To read a simple value such as a number or list, use ast.literal_eval() or json.loads().",
         "To let users choose an action, map the allowed names to functions in a dictionary."],
    ),
    "python-template-injection": (
        "Keep user input out of the template text.",
        ["Use a fixed template and pass the input as a value, for example: "
         "render_template_string('Hello {{ name }}', name=name).",
         "Put templates in files and use render_template() where possible."],
    ),
    "python-path-traversal": (
        "Do not let user input choose any file on the computer.",
        ["In Flask, send files with send_from_directory(folder, name), which stays in the folder.",
         "For other file access, clean the name with werkzeug.utils.secure_filename().",
         "If possible, accept only names from a fixed list."],
    ),
    "python-unsafe-loading": (
        "Use a data format that cannot run code.",
        ["For YAML, use yaml.safe_load().",
         "Replace pickle with JSON when the data can come from users, downloads or the network.",
         "If you must use pickle, load only files that your own program wrote and nobody else can change."],
    ),
    "python-flask-debug": (
        "Switch debug mode off. It can let a visitor run code on the server.",
        ["Remove debug=True, or set debug=False.",
         "For local work, start the app with: flask run --debug.",
         "Use a production WSGI server, such as Waitress or Gunicorn, when you deploy."],
    ),
    "python-hardcoded-password": (
        "Remove the fixed password from the source code.",
        ["Read the first password from an environment variable, or ask for it during setup.",
         "Change the password everywhere it is used, because the source code exposed it.",
         "Store passwords with Argon2, bcrypt, scrypt or PBKDF2 with a salt."],
    ),
    "python-secret-exposed": (
        "Do not send the secret to the browser.",
        ["Remove the secret from the returned page or data.",
         "Delete debug and configuration routes, or allow only administrators to open them.",
         "Treat the secret as exposed and replace it."],
    ),
    "java-sql-injection": (
        "Pass user input to the query as a parameter instead of joining it into the SQL text.",
        ["Use a PreparedStatement: prepareStatement(\"SELECT * FROM users WHERE name = ?\"), "
         "then setString(1, name).",
         "With JdbcTemplate, keep the ? in the query and pass the value as an extra argument.",
         "For a LIKE search, put the % signs in the value, not in the query."],
    ),
    "java-command-injection": (
        "Do not put user input into a command text.",
        ["Pass each part separately and do not start a shell, for example: "
         "new ProcessBuilder(\"ping\", host).",
         "Accept only expected values, such as names from a fixed list.",
         "If a Java class can do the same work, use it instead of a command."],
    ),
    "java-code-injection": (
        "Do not run user input as code.",
        ["Remove the script or expression call on user input.",
         "To let users choose an action, map the allowed names to methods.",
         "In Spring, keep the expression fixed and pass the input as a variable."],
    ),
    "java-path-traversal": (
        "Do not let user input choose any file on the computer.",
        ["Build the path with folder.resolve(name).normalize(), then stop if "
         "!file.startsWith(folder).",
         "Make the folder path absolute and normalized before you compare.",
         "If possible, accept only names from a fixed list."],
    ),
    "java-xss": (
        "Escape data before you put it into HTML.",
        ["Call HtmlUtils.htmlEscape() (Spring) or Encode.forHtml() (OWASP Java Encoder) on every value.",
         "Better, use a template engine that escapes values, such as Thymeleaf with th:text.",
         "Send plain data as JSON with the right content type, not as HTML."],
    ),
    "java-unsafe-loading": (
        "Use a data format that cannot run code.",
        ["Replace Java serialization or XMLDecoder with JSON, for example with Jackson.",
         "If you must use ObjectInputStream, call setObjectInputFilter() first and allow "
         "only the classes you expect."],
    ),
}


# ---------- 4.1 Weak hash algorithms (MD5 / SHA-1) ----------

PY_WEAK_HASH = re.compile(r"hashlib\.(md5|sha1)\s*\(")
PY_WEAK_HASH_NEW = re.compile(r"""hashlib\.new\(\s*(["'])(md5|sha1)\1""", re.I)
JAVA_WEAK_HASH = re.compile(
    r"""MessageDigest\.getInstance\(\s*"(MD5|SHA-?1)"\s*\)""",
    re.I,
)


def is_weak_hash_finding(finding: dict) -> bool:
    if finding.get("type") == "weak_password_hashing":
        return True
    rule = str(finding.get("rule_id", "")).lower()
    return any(word in rule for word in ("md5", "sha1", "sha-1"))


def build_weak_hash_proposal(
    finding: dict,
    file_path: Path | None,
    target: Path,
) -> dict:
    proposal = new_proposal(
        [finding],
        STRATEGY_WEAK_HASH,
        file_path,
        target,
        "Replace the weak hash algorithm (MD5/SHA-1) with SHA-256.",
    )
    proposal["notes"].append(
        "Changing the algorithm changes every hash value. Existing stored "
        "hashes, signatures or cache keys created with the old algorithm "
        "will no longer match."
    )
    proposal["manual_steps"].append(
        "If the value being hashed is a password, use a dedicated password "
        "hashing function (Argon2, bcrypt, scrypt or PBKDF2 with a salt) "
        "instead of a plain SHA-256 digest."
    )

    line_no = finding.get("start_line")
    if not file_path or not line_no:
        proposal["manual_steps"].insert(
            0, "Locate the weak hash call and replace it manually."
        )
        return proposal

    lines, _ = read_source(file_path)
    if not 1 <= line_no <= len(lines):
        return proposal

    old = lines[line_no - 1].rstrip("\r\n")
    suffix = file_path.suffix.lower()

    if suffix == ".py":
        new = PY_WEAK_HASH.sub("hashlib.sha256(", old)
        new = PY_WEAK_HASH_NEW.sub(
            lambda m: f"hashlib.new({m.group(1)}sha256{m.group(1)}", new
        )
    elif suffix == ".java":
        new = JAVA_WEAK_HASH.sub('MessageDigest.getInstance("SHA-256")', old)
    else:
        new = old

    if new != old:
        proposal["edits"].append(
            {"kind": "replace", "line": line_no, "old": old, "new": new}
        )
        return finalize_proposal(proposal, file_path, target)

    proposal["manual_steps"].insert(
        0, "The weak hash call could not be rewritten automatically."
    )
    return proposal


# ---------- 4.2 Hard-coded secrets ----------

PY_SECRET_ASSIGN = re.compile(
    r"""^(?P<indent>\s*)(?P<name>[A-Za-z_]\w*)\s*(?P<ann>:\s*[^=]+?)?\s*=\s*"""
    r"""(?P<q>["'])(?:\\.|(?!(?P=q)).)*(?P=q)\s*(?P<comment>#.*)?$"""
)
JAVA_SECRET_ASSIGN = re.compile(
    r"""(?P<head>\bString\s+(?P<name>[A-Za-z_]\w*)\s*=\s*)"(?:\\.|[^"\\])*"\s*;"""
)


def python_import_os_line(lines: list[str]) -> int:
    """Line number before which `import os` should be inserted."""
    insert_at = 1
    for number, line in enumerate(lines, start=1):
        text = line.strip()
        if number == insert_at and (
            text.startswith("#!") or re.match(r"#.*coding[:=]", text)
        ):
            insert_at = number + 1
            continue
        if text.startswith(("import ", "from ")) and not text.startswith(
            "from __future__"
        ):
            return number
    return insert_at


def build_secret_proposal(
    findings: list[dict],
    file_path: Path | None,
    target: Path,
) -> dict:
    proposal = new_proposal(
        findings,
        STRATEGY_SECRET,
        file_path,
        target,
        "Remove the hard-coded credential and read it from an environment "
        "variable instead.",
    )
    proposal["contains_secret"] = True
    proposal["manual_steps"] = [
        "Treat the credential as exposed: revoke or rotate it with the "
        "provider, even if it might be a test value.",
        "Remove the value from Git history (for example with git filter-repo) "
        "if it was ever committed.",
        "Provide the value at runtime through an environment variable or a "
        "secrets manager; never commit .env files.",
    ]

    line_no = findings[0].get("start_line")
    if not file_path or not line_no:
        return proposal

    lines, _ = read_source(file_path)
    if not 1 <= line_no <= len(lines):
        return proposal

    old = lines[line_no - 1].rstrip("\r\n")
    suffix = file_path.suffix.lower()

    if suffix == ".py":
        match = PY_SECRET_ASSIGN.match(old)
        if match:
            env_name = to_env_name(match.group("name"))
            new = (
                f"{match.group('indent')}{match.group('name')}"
                f"{match.group('ann') or ''} = os.environ.get(\"{env_name}\")"
            )
            if match.group("comment"):
                new += "  " + match.group("comment")

            proposal["edits"] = [
                {"kind": "replace", "line": line_no, "old": old, "new": new},
                {
                    "kind": "insert",
                    "line": python_import_os_line(lines),
                    "new": "import os",
                    "skip_if": r"^\s*import\s+os\s*$|^\s*import\s+os\s*,",
                },
            ]
            proposal["notes"].append(
                f"The application must now provide the {env_name} "
                "environment variable."
            )
            return finalize_proposal(proposal, file_path, target)

    elif suffix == ".java":
        match = JAVA_SECRET_ASSIGN.search(old)
        if match:
            env_name = to_env_name(match.group("name"))
            new = (
                old[: match.start()]
                + f"{match.group('head')}System.getenv(\"{env_name}\");"
                + old[match.end():]
            )
            proposal["edits"] = [
                {"kind": "replace", "line": line_no, "old": old, "new": new}
            ]
            proposal["notes"].append(
                f"The application must now provide the {env_name} "
                "environment variable."
            )
            return finalize_proposal(proposal, file_path, target)

    proposal["manual_steps"].insert(
        0, "The secret could not be moved automatically; edit the file manually."
    )
    return proposal


# ---------- 4.3 Vulnerable dependencies ----------

def load_osv_fix_versions(scanner_evidence: list[dict]) -> dict:
    """
    Build {(ecosystem, package, vuln_id): [fixed versions]} from the raw
    OSV-Scanner JSON report referenced by the detection report.
    """
    fixes: dict = {}

    report_path = next(
        (
            item.get("json_report")
            for item in scanner_evidence
            if item.get("scanner") == "OSV-Scanner"
        ),
        None,
    )

    if not report_path or not Path(report_path).is_file():
        return fixes

    try:
        data = load_json(Path(report_path))
    except Exception:
        return fixes

    for result in data.get("results", []):
        for package_entry in result.get("packages", []):
            package = package_entry.get("package", {})
            name = str(package.get("name", "")).lower()
            ecosystem = str(package.get("ecosystem", "")).lower()

            for vuln in package_entry.get("vulnerabilities", []):
                fixed_versions = []
                for affected in vuln.get("affected", []):
                    affected_pkg = affected.get("package", {})
                    if str(affected_pkg.get("name", "")).lower() != name:
                        continue
                    for range_ in affected.get("ranges", []):
                        for event in range_.get("events", []):
                            if "fixed" in event:
                                fixed_versions.append(event["fixed"])

                fixes[(ecosystem, name, vuln.get("id"))] = fixed_versions

    return fixes


def choose_fixed_version(
    findings: list[dict],
    fixes: dict,
) -> tuple[str | None, list[str]]:
    """
    For each advisory pick the smallest fixed version above the installed
    version, then take the highest of those so every advisory is covered.
    Returns (target_version, advisories_without_known_fix).
    """
    installed = findings[0].get("installed_version") or "0"
    ecosystem = str(findings[0].get("ecosystem", "")).lower()
    name = str(findings[0].get("package", "")).lower()

    chosen = []
    unknown = []

    for finding in findings:
        candidates = []
        for advisory in finding.get("advisory_ids") or []:
            candidates.extend(fixes.get((ecosystem, name, advisory), []))

        newer = [
            v for v in candidates
            if version_key(v) > version_key(installed)
        ]

        if newer:
            chosen.append(min(newer, key=version_key))
        else:
            unknown.extend(finding.get("advisory_ids") or [finding["finding_id"]])

    if not chosen:
        return None, unknown

    return max(chosen, key=version_key), unknown


def requirement_edit(
    lines: list[str],
    package: str,
    installed: str,
    new_version: str,
) -> dict | None:
    name_pattern = re.sub(r"[-_.]+", "[-_.]+", re.escape(package.lower()))
    pattern = re.compile(
        rf"^(\s*{name_pattern}(\[[^\]]*\])?\s*==\s*){re.escape(installed)}"
        r"(?=\s|;|#|$)",
        re.I,
    )

    for number, line in enumerate(lines, start=1):
        old = line.rstrip("\r\n")
        match = pattern.match(old)
        if match:
            new = match.group(1) + new_version + old[match.end():]
            return {"kind": "replace", "line": number, "old": old, "new": new}

    return None


def pom_edit(
    lines: list[str],
    package: str,
    installed: str,
    new_version: str,
) -> dict | None:
    if ":" not in package:
        return None

    group_id, artifact_id = package.split(":", 1)
    start = None

    for number, line in enumerate(lines, start=1):
        if "<dependency>" in line:
            start = number
        elif "</dependency>" in line and start is not None:
            block = range(start, number + 1)
            text = "".join(lines[i - 1] for i in block)

            if (
                f"<groupId>{group_id}</groupId>" in text
                and f"<artifactId>{artifact_id}</artifactId>" in text
            ):
                for i in block:
                    old = lines[i - 1].rstrip("\r\n")
                    version_tag = f"<version>{installed}</version>"
                    if version_tag in old:
                        new = old.replace(
                            version_tag, f"<version>{new_version}</version>"
                        )
                        return {
                            "kind": "replace", "line": i,
                            "old": old, "new": new,
                        }
            start = None

    return None


def build_dependency_proposal(
    findings: list[dict],
    file_path: Path | None,
    target: Path,
    fixes: dict,
    minimum_version: str | None = None,
) -> dict:
    package = findings[0].get("package") or "unknown package"
    installed = findings[0].get("installed_version") or "unknown"
    advisories = sorted({
        advisory
        for finding in findings
        for advisory in (finding.get("advisory_ids") or [])
    })

    proposal = new_proposal(
        findings,
        STRATEGY_DEPENDENCY,
        file_path,
        target,
        f"Upgrade {package} from {installed} to a version that fixes the "
        "reported advisories.",
    )
    proposal["title"] = f"Vulnerable dependency: {package} {installed}"
    proposal["package"] = package
    proposal["installed_version"] = installed
    proposal["advisory_ids"] = advisories
    proposal["manual_steps"] = [
        "Review the release notes between the installed and proposed "
        "versions for breaking changes.",
        "Reinstall dependencies and run the project's tests after upgrading.",
    ]

    new_version, unknown = choose_fixed_version(findings, fixes)
    if minimum_version and (
        not new_version or version_key(minimum_version) > version_key(new_version)
    ):
        new_version = minimum_version
    proposal["proposed_version"] = new_version

    if unknown:
        proposal["notes"].append(
            "No fixed version above the installed one was found in the local "
            f"OSV evidence for: {', '.join(sorted(set(unknown)))}."
        )

    if not new_version or not file_path:
        proposal["manual_steps"].insert(
            0,
            "Check the advisories and choose a fixed version manually.",
        )
        return proposal

    lines, _ = read_source(file_path)
    name = file_path.name.lower()

    if name.startswith("requirements") and name.endswith(".txt"):
        edit = requirement_edit(lines, package, installed, new_version)
    elif name == "pom.xml":
        edit = pom_edit(lines, package, installed, new_version)
    else:
        edit = None

    if edit:
        proposal["edits"] = [edit]
        return finalize_proposal(proposal, file_path, target)

    proposal["manual_steps"].insert(
        0,
        f"Update {package} to {new_version} in {proposal['file']} manually "
        "(the version declaration could not be located automatically).",
    )
    return proposal


# ---------- 4.4 Feedback from Agent 3 ----------

def withdraw_rejected_change(proposal: dict, items: list[dict]) -> None:
    """
    Record Agent 3's feedback on a proposal. The rejected automatic change is
    withdrawn, unless Agent 3 supplied a version that the proposal now uses.
    """
    reasons = list(dict.fromkeys(item["reason"] for item in items))
    proposal["feedback"] = reasons

    if items[-1].get("minimum_version"):  # the latest feedback decides
        proposal["notes"].append(
            "Reworked after verification: " + " ".join(reasons)
        )
        return

    proposal["automated"] = False
    proposal["edits"] = []
    proposal["diff"] = None
    proposal["notes"].append(
        "The automatic change was withdrawn after verification: "
        + " ".join(reasons)
    )


def hide_nearby_secrets(proposal: dict, secret_lines: set[int]) -> None:
    """Keep passwords and keys on or near a changed line out of the report."""
    changed = {edit["line"] for edit in proposal["edits"]}
    if changed & secret_lines:
        proposal["automated"] = False
        proposal["edits"] = []
        proposal["diff"] = None
        proposal["notes"].append(
            "No automatic change: this line also contains a fixed password or "
            "secret. Remove that first."
        )
    elif any(abs(a - b) <= 3 for a in changed for b in secret_lines):
        # A diff also shows the three lines before and after a change.
        proposal["contains_secret"] = True
        proposal["diff"] = redact_diff(proposal["diff"])


# ---------- 4.5 Build all proposals ----------

def build_proposals(
    findings: list[dict],
    scanner_evidence: list[dict],
    target: Path,
    feedback: list[dict] | None = None,
) -> list[dict]:
    fixes = load_osv_fix_versions(scanner_evidence)
    feedback = feedback or []

    dependency_groups: dict = {}
    secret_groups: dict = {}
    proposals = []

    for finding in findings:
        finding_type = finding.get("type")

        if finding_type == "dependency_vulnerability":
            key = (
                finding.get("source_file"),
                str(finding.get("package")).lower(),
                finding.get("installed_version"),
            )
            dependency_groups.setdefault(key, []).append(finding)

        elif finding_type == "potential_hardcoded_secret":
            file_path = resolve_target_file(finding.get("file"), target)
            key = (str(file_path or finding.get("file")), finding.get("start_line"))
            secret_groups.setdefault(key, []).append(finding)

        elif is_weak_hash_finding(finding):
            file_path = resolve_target_file(finding.get("file"), target)
            proposals.append(
                build_weak_hash_proposal(finding, file_path, target)
            )

        else:
            file_path = resolve_target_file(finding.get("file"), target)
            # Semgrep puts the rule file's folder in front of the rule name.
            rule = str(finding.get("rule_id", "")).rsplit(".", 1)[-1]
            description, steps = MANUAL_ADVICE.get(rule, (
                "No automatic fix is available for this finding type.",
                ["Review the scanner evidence and fix the code manually."],
            ))
            proposal = new_proposal(
                [finding], STRATEGY_MANUAL, file_path, target, description,
            )
            proposal["manual_steps"] += steps
            proposals.append(proposal)

    secret_lines: dict = {}
    for finding in findings:
        if (
            finding.get("type") == "potential_hardcoded_secret"
            or str(finding.get("rule_id")).endswith("python-hardcoded-password")
        ):
            path = resolve_target_file(finding.get("file"), target)
            secret_lines.setdefault(path, set()).add(finding.get("start_line"))

    for proposal in proposals:
        if proposal["edits"]:
            path = resolve_target_file(proposal["file"], target)
            hide_nearby_secrets(proposal, secret_lines.get(path, set()) - {None})

    for group in secret_groups.values():
        file_path = resolve_target_file(group[0].get("file"), target)
        proposals.append(build_secret_proposal(group, file_path, target))

    for group in dependency_groups.values():
        file_path = resolve_target_file(group[0].get("source_file"), target)
        ids = {f["finding_id"] for f in group}
        versions = [
            item["minimum_version"] for item in feedback
            if item["finding_id"] in ids and item.get("minimum_version")
        ]
        proposals.append(
            build_dependency_proposal(
                group, file_path, target, fixes,
                max(versions, key=version_key, default=None),
            )
        )

    for proposal in proposals:
        items = [
            item for item in feedback
            if item["finding_id"] in proposal["finding_ids"]
        ]
        if items:
            withdraw_rejected_change(proposal, items)

    for index, proposal in enumerate(proposals, start=1):
        proposal["proposal_id"] = f"FIX-{index}"

    # Two proposals must not edit the same line of the same file.
    # The later one is downgraded to manual steps.
    claimed = {}
    for proposal in proposals:
        keys = [
            (proposal["file"], edit["line"])
            for edit in proposal["edits"]
            if edit["kind"] == "replace"
        ]
        owner = next((claimed[k] for k in keys if k in claimed), None)
        if owner:
            proposal["automated"] = False
            proposal["edits"] = []
            proposal["diff"] = None
            proposal["notes"].append(
                f"The same line is changed by {owner}; fix that first, "
                "then re-run Agent 1 and Agent 2."
            )
            continue
        for key in keys:
            claimed[key] = proposal["proposal_id"]

    return proposals


# ============================================================
# 5. AI GUIDANCE
# ============================================================

def ai_input_for(proposal: dict) -> dict:
    """Compact, secret-free view of a proposal for the LLM."""
    data = {
        "proposal_id": proposal["proposal_id"],
        "finding_ids": proposal["finding_ids"],
        "finding_type": proposal["finding_type"],
        "title": proposal["title"],
        "file": proposal["file"],
        "strategy": proposal["strategy"],
        "description": proposal["description"],
        "automated_change_available": proposal["automated"],
        "diff": proposal["diff"],
        "notes": proposal["notes"],
    }
    for key in ("package", "installed_version", "proposed_version", "advisory_ids"):
        if key in proposal:
            data[key] = proposal[key]
    return data


def explain_proposals(target: Path, proposals: list[dict]) -> dict:
    """Ask Ollama to explain all proposals in one request."""
    print(
        f"\n[AI] Sending {len(proposals)} remediation proposals "
        "to Ollama in one request..."
    )

    payload = [ai_input_for(p) for p in proposals]

    prompt = f"""
You are Agent 2: the Remediation Agent in SecureDev AI.

Target project: {target}

The Python layer has already created deterministic remediation proposals
from scanner evidence. Your job is to explain them to a developer who will
decide whether to make each change themselves.

STRICT RULES:
1. Address only the supplied proposal IDs.
2. Return every supplied proposal ID exactly once.
3. Preserve every proposal_id exactly.
4. Never invent CVEs, versions, file paths, line numbers or impacts.
5. Do not write new code or new patches; explain the supplied ones.
6. Do not reveal or guess secret values (they are shown as <REDACTED>).
7. Point out when a change may break behaviour or compatibility.
8. If a proposal has no automated change, explain what the developer
   should do manually, based only on the supplied information.
9. Keep each field short and factual.

Return valid JSON only in this structure:

{{
  "summary": "Short overall remediation summary",
  "proposals": [
    {{
      "proposal_id": "Exact supplied proposal ID",
      "why_fix": "Why this finding should be fixed",
      "what_the_change_does": "Plain explanation of the proposed change",
      "risks": "Possible side effects of making the change",
      "recommendation": "recommended, review_first, or manual_fix",
      "confidence": "high, medium, or low"
    }}
  ],
  "limitations": [
    "Important uncertainties"
  ]
}}

Remediation proposals:
{json.dumps(payload, ensure_ascii=False)}
"""

    print("[AI] Ollama is reviewing the proposals...")

    response = httpx.post(
        OLLAMA_URL,
        json={
            "model": MODEL,
            "prompt": prompt,
            "stream": False,
            "format": "json",
            "options": {
                "temperature": 0,
                "num_ctx": 8192,
                "num_predict": 2000,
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
        raw_path = REPORT_DIR / "remediation-llm-invalid-response.txt"
        raw_path.write_text(raw, encoding="utf-8")
        raise ValueError(
            "Ollama returned invalid or incomplete JSON. "
            f"Raw response saved to: {raw_path}"
        )

    items = parsed.get("proposals", [])
    if not isinstance(items, list):
        raise ValueError("AI response has an invalid proposals structure.")

    expected = {p["proposal_id"] for p in proposals}
    returned = [item.get("proposal_id") for item in items if isinstance(item, dict)]

    invalid = [pid for pid in returned if pid not in expected]
    if invalid:
        raise ValueError(f"AI returned unsupported proposal IDs: {invalid}")
    if len(returned) != len(set(returned)):
        raise ValueError("AI returned duplicate proposal IDs.")

    limitations = parsed.get("limitations", [])
    if not isinstance(limitations, list):
        limitations = ["AI returned limitations in an invalid format."]

    guidance = {item["proposal_id"]: item for item in items if isinstance(item, dict)}

    for pid in sorted(expected - set(returned)):
        limitations.append(f"AI omitted proposal {pid}.")

    print(f"[AI] Guidance received for {len(guidance)} proposals.")

    return {
        "summary": parsed.get("summary", "Remediation proposals were reviewed."),
        "guidance": guidance,
        "limitations": list(dict.fromkeys(str(x) for x in limitations)),
    }


# ============================================================
# 6. DISPLAY
# ============================================================

def print_proposal(proposal: dict) -> None:
    print("\n" + "=" * 60)
    print(f"{proposal['proposal_id']}  [{proposal['strategy']}]")
    print(f"Findings : {', '.join(proposal['finding_ids'])}")
    print(f"Issue    : {proposal['title']}")
    print(f"File     : {proposal['file'] or 'unknown'}")
    print(f"Proposal : {proposal['description']}")

    guidance = proposal.get("ai_guidance")
    if guidance:
        print(f"AI why   : {guidance.get('why_fix', '')}")
        print(f"AI risks : {guidance.get('risks', '')}")
        print(f"AI says  : {guidance.get('recommendation', '')}")

    for note in proposal["notes"]:
        print(f"Note     : {note}")

    if proposal["diff"]:
        print("\n" + proposal["diff"].rstrip())
    else:
        print("\n(no automatic change - manual steps only)")

    for step in proposal["manual_steps"]:
        print(f"  - {step}")


# ============================================================
# 7. REPORT GENERATION
# ============================================================

def public_proposal(proposal: dict) -> dict:
    """Proposal as written to the report: never contains secret values."""
    data = dict(proposal)
    data["edits"] = [
        {
            **edit,
            **(
                {"old": redact_line(edit["old"])}
                if proposal["contains_secret"] and "old" in edit
                else {}
            ),
        }
        for edit in proposal["edits"]
    ]
    return data


def save_report(
    target: Path,
    detection_report: Path,
    proposals: list[dict],
    ai_result: dict | None,
    limitations: list[str],
    timestamp: str,
) -> Path:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    report_path = REPORT_DIR / f"remediation-report-{timestamp}.json"

    report = {
        "agent": "Remediation Agent",
        "target": str(target),
        "generated_at": datetime.now().astimezone().isoformat(),
        "model": MODEL,
        "mode": "suggest_only",
        "source_detection_report": str(detection_report),
        "summary": {
            "solutions": len(proposals),
            "with_suggested_code_change": sum(
                1 for p in proposals if p["automated"]
            ),
            "manual_steps_only": sum(
                1 for p in proposals if not p["automated"]
            ),
            "files_modified": 0,
        },
        "ai_summary": ai_result.get("summary") if ai_result else None,
        "proposals": [public_proposal(p) for p in proposals],
        "limitations": limitations,
    }

    report_path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return report_path


# ============================================================
# 8. MAIN EXECUTION
# ============================================================

def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "SecureDev AI Agent 2: suggest solutions for Agent 1 findings. "
            "Never modifies project files."
        )
    )
    parser.add_argument(
        "--report",
        help="Detection report to use (default: newest in reports/).",
    )
    parser.add_argument(
        "--target",
        help="Project directory (default: target recorded in the report).",
    )
    parser.add_argument(
        "--no-ai",
        action="store_true",
        help="Skip the Ollama explanation step.",
    )
    parser.add_argument(
        "--feedback",
        help="JSON file from Agent 3 listing rejected solutions to rework.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)

    detection_path = (
        Path(args.report).resolve() if args.report
        else find_latest_detection_report()
    )

    if not detection_path or not detection_path.is_file():
        print(
            "[ERROR] No detection report found. Run Agent 1 first:\n"
            "        python src/detection_agent.py <project-folder>"
        )
        return 2

    detection = load_json(detection_path)

    target = Path(
        args.target or detection.get("target") or (ROOT / "test-project")
    ).resolve()

    if not target.is_dir():
        print(f"[ERROR] Target directory does not exist: {target}")
        return 2

    print("=== SecureDev AI | Agent 2: Remediation ===")
    print(f"Target          : {target}")
    print(f"Detection report: {detection_path}")
    print("This agent suggests solutions; it does not modify project files.")

    findings = detection.get("normalized_evidence", {}).get("findings", [])

    if not findings:
        print("\n[DONE] The detection report contains no findings to remediate.")
        return 0

    scanner_evidence = detection.get("scanner_evidence", [])
    feedback = []
    if args.feedback:
        try:
            data = load_json(Path(args.feedback))
            feedback = data["feedback"]
            # Agent 1's raw OSV file may belong to a newer scan by now.
            scanner_evidence = data.get("scanner_evidence") or scanner_evidence
        except (OSError, ValueError, KeyError, TypeError) as exc:
            print(f"[ERROR] Cannot read the feedback file: {exc}")
            return 2
        print(f"[REMEDIATION] Reworking {len(feedback)} item(s) rejected by Agent 3.")

    # Stage 1: Deterministic fix proposals
    print(f"\n[REMEDIATION] Building proposals for {len(findings)} findings...")
    proposals = build_proposals(
        findings,
        scanner_evidence,
        target,
        feedback,
    )
    print(
        f"[REMEDIATION] {len(proposals)} proposals "
        f"({sum(1 for p in proposals if p['automated'])} with an automatic change)."
    )

    limitations = [
        "Automatic changes cover only known patterns (weak hashes, simple "
        "secret assignments, pinned dependency versions).",
        "Suggested changes are not tested; a developer must review and apply "
        "them, then re-run Agent 1 to confirm.",
    ]

    # Stage 2: AI explanation
    ai_result = None
    if args.no_ai:
        limitations.append("AI guidance was skipped (--no-ai).")
    else:
        try:
            ai_result = explain_proposals(target, proposals)
            limitations.extend(ai_result["limitations"])
            for proposal in proposals:
                proposal["ai_guidance"] = ai_result["guidance"].get(
                    proposal["proposal_id"]
                )
        except Exception as exc:
            print(f"[WARNING] AI guidance failed: {exc}")
            limitations.append(f"AI guidance unavailable: {exc}")

    for proposal in proposals:
        proposal.setdefault("ai_guidance", None)

    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")

    # Stage 3: Display solutions
    for proposal in proposals:
        print_proposal(proposal)

    # Stage 4: Report
    report_path = save_report(
        target, detection_path, proposals, ai_result,
        list(dict.fromkeys(limitations)), timestamp,
    )

    print(f"\n[REPORT] Saved to: {report_path}")
    print("[DONE] Agent 2 finished. No project files were modified.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
