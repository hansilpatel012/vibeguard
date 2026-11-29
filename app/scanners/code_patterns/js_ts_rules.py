"""Comment-, string-, template-, and regex-aware heuristic rules for JavaScript and TypeScript."""

from dataclasses import dataclass, field
import re

from app.schemas.common import Severity
from app.schemas.finding import ScannerFinding
from app.schemas.common import FindingType
from app.scanners.context import ScannerContext

_REGEX_PREV_CHARS = frozenset("=(,[!:?;{&\n")
_REGEX_PREV_KEYWORDS = ("return", "typeof", "throw", "case", "else", "yield", "await", "in", "of")

_EVAL_RE = re.compile(r"\beval\s*\(")
_NEW_FUNCTION_RE = re.compile(r"\bnew\s+Function\s*\(")
_NODE_TLS_ENV_RE = re.compile(
    r"""\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]0['"]"""
)
_REJECT_UNAUTH_RE = re.compile(
    r"(?is)\brejectUnauthorized\s*:\s*false\b"
)
_CHILD_PROCESS_IMPORT_RE = re.compile(
    r"""(?:\bimport\s+\*\s+as\s+([A-Za-z_$][\w$]*)\s+from\s+['"](?:node:)?child_process['"]|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*['"](?:node:)?child_process['"]\s*\))"""
)
_CHILD_PROCESS_DESTRUCTURE_RE = re.compile(
    r"""(?:\bimport\s*\{([^}]+)\}\s*from\s+['"](?:node:)?child_process['"]|(?:const|let|var)\s*\{([^}]+)\}\s*=\s*require\s*\(\s*['"](?:node:)?child_process['"]\s*\))"""
)
_SQL_VERB_RE = re.compile(r"\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b", re.IGNORECASE)


@dataclass
class JsTsAnalysisResult:
    """Heuristic analysis outcome and ambiguity counters for one JS/TS file."""

    findings: list[ScannerFinding] = field(default_factory=list)
    ambiguous_syntax: bool = False


def _strip_comments_and_noncode(
    text: str, *, context: ScannerContext
) -> tuple[str, list[tuple[int, str]], bool]:
    """Build masked code preserving exact line numbers while isolating template strings.

    Returns:
        (masked_code, template_literals[(start_line, raw_template)], had_unclosed_syntax)
    """
    out: list[str] = []
    templates: list[tuple[int, str]] = []
    n = len(text)
    i = 0
    line = 1
    had_unclosed = False
    last_non_ws = ""
    last_word = ""

    while i < n:
        if i % 4096 == 0:
            context.check_cancelled()
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        # Line comment // ...
        if ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue

        # Block comment /* ... */
        if ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            closed = False
            while i < n:
                c = text[i]
                if c == "\n":
                    out.append("\n")
                    line += 1
                    i += 1
                elif c == "*" and i + 1 < n and text[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    closed = True
                    break
                else:
                    out.append(" ")
                    i += 1
            if not closed:
                had_unclosed = True
            continue

        # Single / Double quoted strings
        if ch in {"'", '"'}:
            quote = ch
            out.append(quote)
            i += 1
            closed = False
            while i < n:
                c = text[i]
                if c == "\\":
                    out.append(" ")
                    i += 1
                    if i < n:
                        if text[i] == "\n":
                            out.append("\n")
                            line += 1
                        else:
                            out.append(" ")
                        i += 1
                    continue
                if c == "\n":
                    # Unescaped newline inside normal JS string literal
                    had_unclosed = True
                    out.append("\n")
                    line += 1
                    i += 1
                    break
                if c == quote:
                    out.append(quote)
                    i += 1
                    closed = True
                    break
                out.append("x")
                i += 1
            if not closed:
                had_unclosed = True
            last_non_ws = quote
            last_word = ""
            continue

        # Template literal `...`
        if ch == "`":
            tmpl_start_line = line
            tmpl_buf: list[str] = ["`"]
            out.append("`")
            i += 1
            closed = False
            while i < n:
                c = text[i]
                tmpl_buf.append(c)
                if c == "\\":
                    out.append(" ")
                    i += 1
                    if i < n:
                        tmpl_buf.append(text[i])
                        if text[i] == "\n":
                            out.append("\n")
                            line += 1
                        else:
                            out.append(" ")
                        i += 1
                    continue
                if c == "\n":
                    out.append("\n")
                    line += 1
                    i += 1
                    continue
                if c == "`":
                    out.append("`")
                    i += 1
                    closed = True
                    break
                out.append(" ")
                i += 1
            if not closed:
                had_unclosed = True
            templates.append((tmpl_start_line, "".join(tmpl_buf)))
            last_non_ws = "`"
            last_word = ""
            continue

        # Regex literal heuristic /pattern/flags
        if ch == "/" and (last_non_ws in _REGEX_PREV_CHARS or last_word in _REGEX_PREV_KEYWORDS or last_non_ws == ""):
            out.append("/")
            i += 1
            in_class = False
            closed = False
            while i < n:
                c = text[i]
                if c == "\\":
                    out.append(" ")
                    i += 1
                    if i < n and text[i] != "\n":
                        out.append(" ")
                        i += 1
                    continue
                if c == "[":
                    in_class = True
                    out.append(" ")
                    i += 1
                    continue
                if c == "]" and in_class:
                    in_class = False
                    out.append(" ")
                    i += 1
                    continue
                if c == "\n":
                    break
                if c == "/" and not in_class:
                    out.append("/")
                    i += 1
                    while i < n and text[i].isalpha():
                        out.append(text[i])
                        i += 1
                    closed = True
                    break
                out.append(" ")
                i += 1
            if not closed:
                had_unclosed = True
            last_non_ws = "/"
            last_word = ""
            continue

        out.append(ch)
        if ch == "\n":
            line += 1
            last_word = ""
            if last_non_ws not in {",", "(", "["}:
                last_non_ws = "\n"
        elif not ch.isspace():
            last_non_ws = ch
            if ch.isalnum() or ch in {"_", "$"}:
                last_word += ch
            else:
                last_word = ""
        i += 1

    return "".join(out), templates, had_unclosed


def _line_of_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def analyze_js_ts_heuristic(
    text: str,
    *,
    file_path: str,
    context: ScannerContext,
) -> JsTsAnalysisResult:
    """Run bounded heuristic security checks on JavaScript/TypeScript source text.

    Note: This analyzer isolates comments/strings/regexes and handles common multiline
    constructs, but does not perform full TypeScript/JavaScript AST or taint analysis.
    """
    result = JsTsAnalysisResult()
    masked, templates, had_unclosed = _strip_comments_and_noncode(text, context=context)
    result.ambiguous_syntax = had_unclosed

    # Discover child_process aliases & destructured helpers only on active (non-commented) import/require lines
    cp_namespaces: set[str] = {"child_process"}
    cp_exec_funcs: set[str] = set()
    active_import_lines = "\n".join(
        orig_line
        for orig_line, masked_line in zip(text.splitlines(), masked.splitlines())
        if ("import" in masked_line or "require" in masked_line)
    )
    for match in _CHILD_PROCESS_IMPORT_RE.finditer(active_import_lines):
        alias = match.group(1) or match.group(2)
        if alias:
            cp_namespaces.add(alias)
    for match in _CHILD_PROCESS_DESTRUCTURE_RE.finditer(active_import_lines):
        spec = match.group(1) or match.group(2) or ""
        for part in spec.split(","):
            item = part.strip()
            if not item:
                continue
            if " as " in item:
                orig, alias = [p.strip() for p in item.split(" as ", 1)]
                if orig in {"exec", "execSync"} and alias:
                    cp_exec_funcs.add(alias)
            elif ":" in item:
                orig, alias = [p.strip() for p in item.split(":", 1)]
                if orig in {"exec", "execSync"} and alias:
                    cp_exec_funcs.add(alias)
            elif item in {"exec", "execSync"}:
                cp_exec_funcs.add(item)

    # 1. eval() and new Function()
    for match in _EVAL_RE.finditer(masked):
        ln = _line_of_offset(masked, match.start())
        result.findings.append(
            ScannerFinding(
                type=FindingType.INSECURE_PATTERN,
                severity=Severity.HIGH,
                file=file_path,
                line=ln,
                title="Use of dynamic execution 'eval()' in JS/TS",
                evidence=f"Heuristic JS/TS rule matched 'eval()' call at line {ln}.",
            )
        )

    for match in _NEW_FUNCTION_RE.finditer(masked):
        ln = _line_of_offset(masked, match.start())
        result.findings.append(
            ScannerFinding(
                type=FindingType.INSECURE_PATTERN,
                severity=Severity.HIGH,
                file=file_path,
                line=ln,
                title="Use of dynamic 'new Function()' constructor in JS/TS",
                evidence=f"Heuristic JS/TS rule matched 'new Function()' at line {ln}.",
            )
        )

    # 2. child_process exec / execSync (namespaced or imported alias)
    for ns in sorted(cp_namespaces):
        pat = re.compile(rf"\b{re.escape(ns)}\.(exec|execSync)\s*\(")
        for match in pat.finditer(masked):
            ln = _line_of_offset(masked, match.start())
            result.findings.append(
                ScannerFinding(
                    type=FindingType.INSECURE_PATTERN,
                    severity=Severity.HIGH,
                    file=file_path,
                    line=ln,
                    title=f"Potential shell command injection via '{ns}.{match.group(1)}()'",
                    evidence=f"Heuristic JS/TS rule detected shell command execution via '{ns}.{match.group(1)}()' at line {ln}.",
                )
            )
    for fn in sorted(cp_exec_funcs):
        # Avoid matching method attribute access (.exec on regex)
        pat = re.compile(rf"(?<![.\w$])\b{re.escape(fn)}\s*\(")
        for match in pat.finditer(masked):
            ln = _line_of_offset(masked, match.start())
            result.findings.append(
                ScannerFinding(
                    type=FindingType.INSECURE_PATTERN,
                    severity=Severity.HIGH,
                    file=file_path,
                    line=ln,
                    title=f"Potential shell command injection via child_process '{fn}()'",
                    evidence=f"Heuristic JS/TS rule detected imported '{fn}()' from child_process at line {ln}.",
                )
            )

    # 3. TLS certificate verification disabled (multiline rejectUnauthorized: false or NODE_TLS_REJECT_UNAUTHORIZED='0')
    for match in _REJECT_UNAUTH_RE.finditer(masked):
        ln = _line_of_offset(masked, match.start())
        result.findings.append(
            ScannerFinding(
                type=FindingType.INSECURE_PATTERN,
                severity=Severity.HIGH,
                file=file_path,
                line=ln,
                title="TLS certificate verification disabled (rejectUnauthorized: false)",
                evidence=f"Heuristic JS/TS rule detected 'rejectUnauthorized: false' at line {ln}.",
            )
        )

    for match in _NODE_TLS_ENV_RE.finditer(text):
        # Verify the occurrence wasn't solely inside a comment on masked text
        ln = _line_of_offset(text, match.start())
        if "NODE_TLS_REJECT_UNAUTHORIZED" in masked.splitlines()[ln - 1]:
            result.findings.append(
                ScannerFinding(
                    type=FindingType.INSECURE_PATTERN,
                    severity=Severity.HIGH,
                    file=file_path,
                    line=ln,
                    title="TLS certificate verification globally disabled via NODE_TLS_REJECT_UNAUTHORIZED='0'",
                    evidence=f"Heuristic JS/TS rule detected NODE_TLS_REJECT_UNAUTHORIZED='0' at line {ln}.",
                )
            )

    # 4. Template-literal or concatenated dynamic SQL passed to .query(...) / .execute(...)
    for tmpl_line, raw_tmpl in templates:
        if "${" in raw_tmpl and _SQL_VERB_RE.search(raw_tmpl):
            # Confirm a SQL execution call appears near the template literal line in masked code
            window = "\n".join(masked.splitlines()[max(0, tmpl_line - 3) : tmpl_line + 3])
            if re.search(r"\.(?:query|execute|raw)\s*\(", window):
                result.findings.append(
                    ScannerFinding(
                        type=FindingType.INSECURE_PATTERN,
                        severity=Severity.HIGH,
                        file=file_path,
                        line=tmpl_line,
                        title="Potential SQL injection via interpolated JS/TS template literal",
                        evidence=(
                            f"Heuristic JS/TS rule detected SQL verb with '${{...}}' interpolation "
                            f"near DB query call around line {tmpl_line}."
                        ),
                    )
                )

    concat_sql_re = re.compile(
        r"\.(?:query|execute|raw)\s*\(\s*[^;]{0,240}\+\s*[A-Za-z_$][\w$.]*",
        re.DOTALL,
    )
    for match in concat_sql_re.finditer(masked):
        ln = _line_of_offset(masked, match.start())
        raw_snippet = text[match.start() : min(len(text), match.end() + 40)]
        if _SQL_VERB_RE.search(raw_snippet):
            result.findings.append(
                ScannerFinding(
                    type=FindingType.INSECURE_PATTERN,
                    severity=Severity.HIGH,
                    file=file_path,
                    line=ln,
                    title="Potential SQL injection via concatenated JS/TS SQL string",
                    evidence=f"Heuristic JS/TS rule detected concatenated SQL argument to query call at line {ln}.",
                )
            )

    return result
