"""Bounded Python AST analyzer for insecure code patterns and scoped SQL construction."""

import ast
from dataclasses import dataclass, field
import re
from typing import Any

from app.schemas.common import FindingType, Severity
from app.schemas.finding import ScannerFinding
from app.scanners.context import ScannerContext

_SQL_KEYWORD_RE = re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|MERGE)\b", re.IGNORECASE)
_SECURITY_CONTEXT_RE = re.compile(
    r"(?:password|passwd|pwd|secret|token|auth|api[_-]?key|session|otp|pin|csrf|nonce|salt|hmac|sign|credential)",
    re.IGNORECASE,
)
_CHECKSUM_CONTEXT_RE = re.compile(
    r"(?:checksum|etag|cache|crc|file[_-]?hash|content[_-]?md5|fingerprint|digest|integrity)",
    re.IGNORECASE,
)
_RANDOM_FUNCS: frozenset[str] = frozenset(
    {"random", "randint", "choice", "choices", "randrange", "getrandbits", "sample"}
)
_WEAK_HASH_ALGOS: frozenset[str] = frozenset({"md5", "sha1"})


@dataclass
class PythonAnalysisResult:
    """Findings and bounded-coverage telemetry from inspecting one Python file."""

    findings: list[ScannerFinding] = field(default_factory=list)
    syntax_error: bool = False
    ast_limit_exceeded: bool = False
    checksum_hashes_skipped: int = 0
    ambiguous_dynamic_calls: int = 0


def _bounded_ast_metrics(
    tree: ast.AST,
    *,
    max_nodes: int,
    max_depth: int,
    context: ScannerContext,
) -> bool:
    """Iteratively verify node count and depth limits without recursion."""
    stack: list[tuple[ast.AST, int]] = [(tree, 1)]
    node_count = 0
    while stack:
        node, depth = stack.pop()
        node_count += 1
        if node_count % 1000 == 0:
            context.check_cancelled()
        if node_count > max_nodes or depth > max_depth:
            return False
        for child in ast.iter_child_nodes(node):
            stack.append((child, depth + 1))
    return True


def _resolve_attr_chain(node: ast.AST) -> str | None:
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        parts.reverse()
        return ".".join(parts)
    return None


@dataclass
class _ScopeState:
    aliases: dict[str, str] = field(default_factory=dict)
    shadowed_names: set[str] = field(default_factory=set)
    dynamic_sql_vars: set[str] = field(default_factory=set)
    loader_vars: dict[str, str] = field(default_factory=dict)

    def child_scope(self, param_names: set[str]) -> "_ScopeState":
        child_aliases = {k: v for k, v in self.aliases.items() if k not in param_names}
        child_loaders = {k: v for k, v in self.loader_vars.items() if k not in param_names}
        return _ScopeState(
            aliases=child_aliases,
            shadowed_names=set(param_names),
            dynamic_sql_vars=set(),
            loader_vars=child_loaders,
        )


def _node_contains_sql(node: ast.AST) -> bool:
    for item in ast.walk(node):
        if isinstance(item, ast.Constant) and isinstance(item.value, str):
            if _SQL_KEYWORD_RE.search(item.value):
                return True
    return False


def _expr_is_dynamic_sql(node: ast.AST, scope: _ScopeState) -> bool:
    """Return True when an AST expression dynamically interpolates/concatenates SQL text."""
    if isinstance(node, ast.Name):
        return node.id in scope.dynamic_sql_vars

    if isinstance(node, ast.JoinedStr):
        has_dynamic = any(isinstance(v, ast.FormattedValue) for v in node.values)
        return has_dynamic and _node_contains_sql(node)

    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        if isinstance(node.op, ast.Add):
            has_non_const = any(
                isinstance(item, (ast.Name, ast.Call, ast.Attribute, ast.Subscript, ast.JoinedStr))
                for item in ast.walk(node)
            )
            return has_non_const and _node_contains_sql(node)
        # String '%' interpolation operator ("SELECT ... %s" % user)
        if isinstance(node.left, ast.Constant) and isinstance(node.left.value, str):
            return bool(_SQL_KEYWORD_RE.search(node.left.value))

    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr == "format":
            if isinstance(node.func.value, ast.Constant) and isinstance(node.func.value.value, str):
                return bool(_SQL_KEYWORD_RE.search(node.func.value.value))
            if isinstance(node.func.value, ast.Name) and node.func.value.id in scope.dynamic_sql_vars:
                return True

    return False


def _expr_is_dynamic_string_fragment(node: ast.AST, scope: _ScopeState) -> bool:
    """Check intermediate non-SQL dynamic string expressions (e.g. clause = f'id={x}')."""
    if _expr_is_dynamic_sql(node, scope):
        return True
    if isinstance(node, ast.Name):
        return node.id in scope.dynamic_sql_vars
    if isinstance(node, ast.JoinedStr) and any(isinstance(v, ast.FormattedValue) for v in node.values):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return any(isinstance(i, (ast.Name, ast.Call, ast.Subscript)) for i in ast.walk(node))
    return False


def _resolve_symbol(node: ast.AST, scope: _ScopeState) -> str | None:
    chain = _resolve_attr_chain(node)
    if chain is None:
        return None
    head, *rest = chain.split(".")
    if head in scope.shadowed_names and head not in scope.aliases:
        return None
    mapped = scope.aliases.get(head, head)
    return ".".join([mapped, *rest]) if rest else mapped


def _collect_target_names(target: ast.AST) -> list[str]:
    names: list[str] = []
    if isinstance(target, ast.Name):
        names.append(target.id)
    elif isinstance(target, (ast.Tuple, ast.List)):
        for elt in target.elts:
            names.extend(_collect_target_names(elt))
    return names


def _analyze_call_node(
    call: ast.Call,
    *,
    scope: _ScopeState,
    file_path: str,
    target_names: list[str],
    result: PythonAnalysisResult,
) -> None:
    line = getattr(call, "lineno", 0) or 0
    if line < 1:
        line = 1

    sym = _resolve_symbol(call.func, scope)

    # Check intra-scope dynamic SQL execution even when receiver (e.g. `cursor`) is a parameter
    if isinstance(call.func, ast.Attribute) and call.func.attr in {"execute", "executemany"} and call.args:
        first_arg = call.args[0]
        if _expr_is_dynamic_sql(first_arg, scope):
            has_params = len(call.args) >= 2 or any(k.arg in {"parameters", "params"} for k in call.keywords)
            param_note = (
                " Passing query parameters does not sanitize a dynamically constructed SQL string."
                if has_params
                else ""
            )
            result.findings.append(
                ScannerFinding(
                    type=FindingType.INSECURE_PATTERN,
                    severity=Severity.HIGH,
                    file=file_path,
                    line=line,
                    title="Potential SQL injection pattern via dynamically constructed query",
                    evidence=(
                        f"AST detected dynamically built SQL passed to '.{call.func.attr}()' at line {line}; "
                        f"heuristic intra-scope check only.{param_note}"
                    ),
                )
            )
            return

    if sym is None:
        return

    # 1. eval() / exec() (builtins only when not locally shadowed)
    if sym in {"eval", "exec"}:
        result.findings.append(
            ScannerFinding(
                type=FindingType.INSECURE_PATTERN,
                severity=Severity.HIGH,
                file=file_path,
                line=line,
                title=f"Use of dynamic execution '{sym}()'",
                evidence=f"AST detected call to '{sym}()' at line {line}; avoid evaluating untrusted code.",
            )
        )
        return

    # 2. Unsafe pickle / marshal deserialization
    if sym in {"pickle.load", "pickle.loads", "_pickle.load", "_pickle.loads", "cPickle.load", "cPickle.loads", "marshal.load", "marshal.loads"}:
        result.findings.append(
            ScannerFinding(
                type=FindingType.INSECURE_PATTERN,
                severity=Severity.HIGH,
                file=file_path,
                line=line,
                title="Unsafe object deserialization",
                evidence=f"AST detected '{sym}()' at line {line}; untrusted serialized objects can execute code.",
            )
        )
        return

    # 3. os.system() / os.popen()
    if sym in {"os.system", "os.popen"}:
        result.findings.append(
            ScannerFinding(
                type=FindingType.INSECURE_PATTERN,
                severity=Severity.HIGH,
                file=file_path,
                line=line,
                title=f"Potential command execution via '{sym}()'",
                evidence=f"AST detected '{sym}()' at line {line}; invoke subprocess with argument lists instead.",
            )
        )
        return

    # 4. subprocess.*(..., shell=True) (handles multiline calls and aliases)
    if sym.startswith("subprocess.") and sym.split(".", 1)[1] in {
        "run",
        "Popen",
        "call",
        "check_call",
        "check_output",
        "getoutput",
        "getstatusoutput",
    }:
        func_short = sym.split(".", 1)[1]
        if func_short in {"getoutput", "getstatusoutput"}:
            result.findings.append(
                ScannerFinding(
                    type=FindingType.INSECURE_PATTERN,
                    severity=Severity.HIGH,
                    file=file_path,
                    line=line,
                    title=f"Potential shell command injection via '{sym}()'",
                    evidence=f"AST detected implicit shell execution via '{sym}()' at line {line}.",
                )
            )
            return
        for kw in call.keywords:
            if kw.arg == "shell":
                if isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    result.findings.append(
                        ScannerFinding(
                            type=FindingType.INSECURE_PATTERN,
                            severity=Severity.HIGH,
                            file=file_path,
                            line=line,
                            title="Potential command injection through subprocess shell=True",
                            evidence=f"AST detected '{sym}(..., shell=True)' starting at line {line}.",
                        )
                    )
                elif not isinstance(kw.value, ast.Constant):
                    result.ambiguous_dynamic_calls += 1
        return

    # 5. TLS verification disabled (verify=False or ssl._create_unverified_context)
    if sym == "ssl._create_unverified_context":
        result.findings.append(
            ScannerFinding(
                type=FindingType.INSECURE_PATTERN,
                severity=Severity.HIGH,
                file=file_path,
                line=line,
                title="TLS certificate verification disabled via unverified SSL context",
                evidence=f"AST detected '{sym}()' at line {line}.",
            )
        )
        return

    for kw in call.keywords:
        if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
            result.findings.append(
                ScannerFinding(
                    type=FindingType.INSECURE_PATTERN,
                    severity=Severity.HIGH,
                    file=file_path,
                    line=line,
                    title="TLS certificate verification disabled",
                    evidence=f"AST detected '{sym}(..., verify=False)' at line {line}.",
                )
            )
            return

    # 6. YAML deserialization distinguishing SafeLoader vs FullLoader vs unsafe_load
    if sym in {"yaml.unsafe_load", "yaml.unsafe_load_all"}:
        result.findings.append(
            ScannerFinding(
                type=FindingType.INSECURE_PATTERN,
                severity=Severity.HIGH,
                file=file_path,
                line=line,
                title="Unsafe YAML deserialization",
                evidence=f"AST detected '{sym}()' at line {line}; arbitrary object construction is permitted.",
            )
        )
        return

    if sym in {"yaml.full_load", "yaml.full_load_all"}:
        result.findings.append(
            ScannerFinding(
                type=FindingType.INSECURE_PATTERN,
                severity=Severity.MEDIUM,
                file=file_path,
                line=line,
                title="YAML deserialization using FullLoader",
                evidence=(
                    f"AST detected '{sym}()' at line {line}; FullLoader mitigates arbitrary code tags "
                    "compared to unsafe_load, but yaml.safe_load() is recommended for untrusted input."
                ),
            )
        )
        return

    if sym in {"yaml.load", "yaml.load_all"}:
        loader_node: ast.AST | None = None
        for kw in call.keywords:
            if kw.arg == "Loader":
                loader_node = kw.value
                break
        if loader_node is None and len(call.args) >= 2:
            loader_node = call.args[1]

        loader_sym: str | None = None
        if isinstance(loader_node, ast.Name) and loader_node.id in scope.loader_vars:
            loader_sym = scope.loader_vars[loader_node.id]
        elif loader_node is not None:
            loader_sym = _resolve_symbol(loader_node, scope)

        if loader_sym in {"yaml.SafeLoader", "yaml.CSafeLoader", "SafeLoader", "CSafeLoader"}:
            return
        if loader_sym in {"yaml.FullLoader", "FullLoader"}:
            result.findings.append(
                ScannerFinding(
                    type=FindingType.INSECURE_PATTERN,
                    severity=Severity.MEDIUM,
                    file=file_path,
                    line=line,
                    title="YAML deserialization using FullLoader",
                    evidence=(
                        f"AST detected '{sym}(..., Loader={loader_sym})' at line {line}; "
                        "yaml.safe_load() is recommended for untrusted YAML."
                    ),
                )
            )
            return

        loader_desc = loader_sym or "default/unspecified"
        result.findings.append(
            ScannerFinding(
                type=FindingType.INSECURE_PATTERN,
                severity=Severity.HIGH,
                file=file_path,
                line=line,
                title="Unsafe YAML deserialization",
                evidence=(
                    f"AST detected '{sym}()' without SafeLoader (Loader={loader_desc}) at line {line}; "
                    "use yaml.safe_load() or Loader=yaml.SafeLoader."
                ),
            )
        )
        return

    # 7. Weak cryptographic hashing (MD5/SHA1) with security-vs-checksum context awareness
    weak_algo: str | None = None
    if sym in {"hashlib.md5", "hashlib.sha1"}:
        weak_algo = sym.split(".", 1)[1]
    elif sym == "hashlib.new" and call.args and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str):
        algo = call.args[0].value.strip().lower()
        if algo in _WEAK_HASH_ALGOS:
            weak_algo = algo

    if weak_algo is not None:
        arg_tokens: list[str] = []
        for arg in call.args:
            for item in ast.walk(arg):
                if isinstance(item, ast.Name):
                    arg_tokens.append(item.id)
                elif isinstance(item, ast.Attribute):
                    arg_tokens.append(item.attr)
        target_text = " ".join(target_names)
        combined_ctx = f"{target_text} {' '.join(arg_tokens)}"
        has_security_ctx = bool(_SECURITY_CONTEXT_RE.search(combined_ctx))
        has_checksum_ctx = bool(_CHECKSUM_CONTEXT_RE.search(target_text)) and not has_security_ctx

        if has_checksum_ctx:
            result.checksum_hashes_skipped += 1
            return

        if has_security_ctx:
            result.findings.append(
                ScannerFinding(
                    type=FindingType.INSECURE_PATTERN,
                    severity=Severity.HIGH,
                    file=file_path,
                    line=line,
                    title=f"Weak {weak_algo.upper()} hash used in security-sensitive context",
                    evidence=(
                        f"AST detected 'hashlib.{weak_algo}()' in security/authentication context at line {line}; "
                        "use SHA-256+ for digests or Argon2/bcrypt/scrypt for passwords."
                    ),
                )
            )
        else:
            result.findings.append(
                ScannerFinding(
                    type=FindingType.INSECURE_PATTERN,
                    severity=Severity.LOW,
                    file=file_path,
                    line=line,
                    title=f"Weak hash algorithm ({weak_algo.upper()}) usage requires context review",
                    evidence=(
                        f"AST detected 'hashlib.{weak_algo}()' at line {line}; acceptable only for non-security "
                        "checksums, not cryptographic integrity or credentials."
                    ),
                )
            )
        return

    # 8. Insecure random generation for security-sensitive assignments
    if sym.startswith("random.") and sym.split(".", 1)[1] in _RANDOM_FUNCS:
        if any(_SECURITY_CONTEXT_RE.search(t) for t in target_names):
            result.findings.append(
                ScannerFinding(
                    type=FindingType.INSECURE_PATTERN,
                    severity=Severity.HIGH,
                    file=file_path,
                    line=line,
                    title="Use of insecure random generator for security-sensitive value",
                    evidence=(
                        f"AST detected '{sym}()' assigned to sensitive identifier at line {line}; "
                        "use Python's secrets module."
                    ),
                )
            )
        return


def _walk_statement_sequence(
    statements: list[ast.stmt],
    *,
    scope: _ScopeState,
    file_path: str,
    result: PythonAnalysisResult,
    context: ScannerContext,
) -> None:
    """Walk statements in lexical order tracking imports, shadowing, and dynamic SQL vars per scope."""
    for stmt in statements:
        context.check_cancelled()

        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                bound = alias.asname or alias.name.split(".", 1)[0]
                scope.aliases[bound] = alias.name
                scope.shadowed_names.discard(bound)
            continue

        if isinstance(stmt, ast.ImportFrom):
            module = stmt.module or ""
            for alias in stmt.names:
                if alias.name == "*":
                    continue
                bound = alias.asname or alias.name
                scope.aliases[bound] = f"{module}.{alias.name}" if module else alias.name
                scope.shadowed_names.discard(bound)
            continue

        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            scope.shadowed_names.add(stmt.name)
            scope.aliases.pop(stmt.name, None)
            param_names = {
                a.arg
                for a in (
                    *stmt.args.posonlyargs,
                    *stmt.args.args,
                    *stmt.args.kwonlyargs,
                )
            }
            if stmt.args.vararg:
                param_names.add(stmt.args.vararg.arg)
            if stmt.args.kwarg:
                param_names.add(stmt.args.kwarg.arg)
            fn_scope = scope.child_scope(param_names)
            _walk_statement_sequence(
                stmt.body,
                scope=fn_scope,
                file_path=file_path,
                result=result,
                context=context,
            )
            continue

        if isinstance(stmt, ast.ClassDef):
            scope.shadowed_names.add(stmt.name)
            cls_scope = scope.child_scope(set())
            _walk_statement_sequence(
                stmt.body,
                scope=cls_scope,
                file_path=file_path,
                result=result,
                context=context,
            )
            continue

        # Track assignments before analyzing nested expressions on the statement
        target_names: list[str] = []
        if isinstance(stmt, ast.Assign):
            for t in stmt.targets:
                target_names.extend(_collect_target_names(t))
            for name in target_names:
                scope.shadowed_names.add(name)
                scope.aliases.pop(name, None)
            # Scan calls inside RHS before updating dynamic_sql_vars
            for sub in ast.walk(stmt.value):
                if isinstance(sub, ast.Call):
                    _analyze_call_node(sub, scope=scope, file_path=file_path, target_names=target_names, result=result)
            # Update variable SQL state (reassignment updates/clears cleanly)
            rhs_is_dynamic_sql = _expr_is_dynamic_sql(stmt.value, scope) or _expr_is_dynamic_string_fragment(stmt.value, scope)
            rhs_loader = _resolve_symbol(stmt.value, scope)
            for name in target_names:
                if rhs_is_dynamic_sql:
                    scope.dynamic_sql_vars.add(name)
                else:
                    scope.dynamic_sql_vars.discard(name)
                if rhs_loader and "Loader" in rhs_loader:
                    scope.loader_vars[name] = rhs_loader
                else:
                    scope.loader_vars.pop(name, None)
            continue

        if isinstance(stmt, ast.AnnAssign):
            target_names = _collect_target_names(stmt.target)
            for name in target_names:
                scope.shadowed_names.add(name)
                scope.aliases.pop(name, None)
            if stmt.value is not None:
                for sub in ast.walk(stmt.value):
                    if isinstance(sub, ast.Call):
                        _analyze_call_node(sub, scope=scope, file_path=file_path, target_names=target_names, result=result)
                rhs_is_dynamic = _expr_is_dynamic_sql(stmt.value, scope) or _expr_is_dynamic_string_fragment(stmt.value, scope)
                for name in target_names:
                    if rhs_is_dynamic:
                        scope.dynamic_sql_vars.add(name)
                    else:
                        scope.dynamic_sql_vars.discard(name)
            continue

        # Control-flow statements with nested statement blocks
        nested_blocks: list[list[ast.stmt]] = []
        expr_parts: list[ast.AST] = []
        if isinstance(stmt, ast.If):
            expr_parts.append(stmt.test)
            nested_blocks.extend([stmt.body, stmt.orelse])
        elif isinstance(stmt, (ast.For, ast.AsyncFor)):
            expr_parts.append(stmt.iter)
            nested_blocks.extend([stmt.body, stmt.orelse])
        elif isinstance(stmt, ast.While):
            expr_parts.append(stmt.test)
            nested_blocks.extend([stmt.body, stmt.orelse])
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                expr_parts.append(item.context_expr)
            nested_blocks.append(stmt.body)
        elif isinstance(stmt, ast.Try):
            nested_blocks.extend([stmt.body, stmt.orelse, stmt.finalbody])
            for handler in stmt.handlers:
                nested_blocks.append(handler.body)
        elif hasattr(ast, "TryStar") and isinstance(stmt, ast.TryStar):
            nested_blocks.extend([stmt.body, stmt.orelse, stmt.finalbody])
            for handler in stmt.handlers:
                nested_blocks.append(handler.body)
        else:
            expr_parts.append(stmt)

        for expr in expr_parts:
            for sub in ast.walk(expr):
                if isinstance(sub, ast.Call):
                    _analyze_call_node(sub, scope=scope, file_path=file_path, target_names=[], result=result)

        for block in nested_blocks:
            if block:
                _walk_statement_sequence(
                    block,
                    scope=scope,
                    file_path=file_path,
                    result=result,
                    context=context,
                )


def analyze_python_ast(
    text: str,
    *,
    file_path: str,
    context: ScannerContext,
    max_ast_nodes: int = 50000,
    max_ast_depth: int = 200,
) -> PythonAnalysisResult:
    """Analyze Python source code safely via bounded AST traversal (never executes code)."""
    result = PythonAnalysisResult()
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, MemoryError, RecursionError):
        result.syntax_error = True
        return result

    if not _bounded_ast_metrics(
        tree,
        max_nodes=max_ast_nodes,
        max_depth=max_ast_depth,
        context=context,
    ):
        result.ast_limit_exceeded = True
        return result

    module_scope = _ScopeState()
    if isinstance(tree, ast.Module):
        _walk_statement_sequence(
            tree.body,
            scope=module_scope,
            file_path=file_path,
            result=result,
            context=context,
        )
    return result
