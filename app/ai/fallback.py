"""Offline deterministic rule-based AI enrichment fallback preserving and upgrading Member 5 logic."""

import re

from app.ai.prompts import build_local_fix_prompt
from app.schemas.ai import EnrichmentSource, EnrichmentStatus, FindingEnrichment
from app.schemas.common import FindingType, Severity
from app.schemas.scanner import AggregatedFinding

_CVE_RE = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}|PYSEC-\d{4}-\d+)\b")

_SEVERITY_GUIDANCE: dict[Severity, str] = {
    Severity.CRITICAL: "Critical priority: investigate and remediate immediately before deployment.",
    Severity.HIGH: "High priority: investigate and resolve promptly.",
    Severity.MEDIUM: "Medium priority: review and schedule remediation in the active sprint.",
    Severity.LOW: "Low priority: include in routine hardening and code review.",
}


def generate_rule_based_enrichment(
    finding: AggregatedFinding,
    *,
    finding_key: str,
    status: EnrichmentStatus = EnrichmentStatus.FALLBACK,
    extra_warnings: list[str] | None = None,
) -> FindingEnrichment:
    """Produce deterministic, privacy-safe enrichment for any of the 7 finding types offline."""
    severity_note = _SEVERITY_GUIDANCE[finding.severity]
    title_lower = finding.title.lower()
    ev_lower = finding.redacted_evidence.lower()
    combined = f"{title_lower} {ev_lower}"

    cve_match = _CVE_RE.search(finding.title) or _CVE_RE.search(finding.redacted_evidence)
    advisory_id = cve_match.group(0) if cve_match else None

    if finding.type == FindingType.FAKE_PACKAGE:
        is_release_only = "release" in title_lower and "exists on pypi" in ev_lower
        explanation = (
            "The declared package release could not be verified on the public PyPI registry."
            if is_release_only
            else "The declared package name was not found on the public PyPI registry. This may indicate "
            "an invented/hallucinated dependency, removed package, or private internal package."
        )
        impact = (
            "Installing unverified or nonexistent package names exposes builds to dependency confusion "
            "or slopsquatting attacks if an attacker registers the missing identifier."
        )
        recommended_fix = (
            f"{severity_note} Verify the package identity and official upstream source before installing or "
            "retaining it; remove unverified entries rather than blindly installing unverified alternatives."
        )
        desired_behavior = "Declare only verified packages and releases sourced from trusted official registries."
        steps = [
            "Confirm whether the package is an intended official dependency or a misspelled/hallucinated entry.",
            "If private/internal, configure explicit private registry scoping rather than relying on public fallback.",
            "Re-run dependency verification after updating the manifest.",
        ]
        confidence = (
            "Registry existence heuristic only (HTTP 404 from public PyPI); verify internal/private index usage manually."
        )

    elif finding.type == FindingType.TYPOSQUAT:
        explanation = (
            "This dependency name closely resembles a popular public package and may be a typo or "
            "lookalike dependency (typosquatting risk heuristic)."
        )
        impact = (
            "Typosquatted packages can impersonate widely used libraries to execute unintended code "
            "or exfiltrate developer/CI credentials on installation."
        )
        recommended_fix = (
            f"{severity_note} Compare the declared spelling against the intended official library's registry "
            "page and repository metadata; verify maintainer provenance before selecting a replacement."
        )
        desired_behavior = "Reference only the verified, accurately spelled official package dependency."
        steps = [
            "Cross-check the package name and official documentation URL against the intended library.",
            "Inspect project source imports to confirm which library the codebase intends to use.",
            "Re-run VibeGuard dependency scanning after manifest review.",
        ]
        confidence = (
            "Name-similarity heuristic (with PyPI metadata check when available); neither similarity nor registry existence alone proves malicious intent."
        )

    elif finding.type == FindingType.KNOWN_VULN:
        adv_label = f" ({advisory_id})" if advisory_id else ""
        explanation = (
            f"Static OSV advisory matching indicates this pinned dependency version matches a known "
            f"security advisory{adv_label}."
        )
        impact = (
            "Depending on how the vulnerable API surface is reachable, known flaws can enable integrity, "
            "confidentiality, or availability impacts."
        )
        recommended_fix = (
            f"{severity_note} Consult the official OSV/vendor advisory{adv_label} to confirm whether the "
            "affected code path is reachable and identify an official maintainer-verified remediation version."
        )
        desired_behavior = (
            f"Upgrade to a maintainer-verified unaffected version or apply official mitigations documented for the advisory{adv_label}."
        )
        steps = [
            f"Inspect official advisory details{adv_label} for fixed version ranges and breaking changes.",
            "Upgrade cleanly in manifests/lockfiles only to verified non-vulnerable versions.",
            "Run your test suite and re-scan with VibeGuard to confirm the advisory clears.",
        ]
        confidence = (
            "Advisory database version-range match; exploitability depends on runtime reachability, and no patched version is assumed or fabricated."
        )

    elif finding.type == FindingType.SECRET:
        explanation = (
            "Static pattern or context-aware entropy analysis flagged a suspected hardcoded credential, "
            "token, password, or private key material."
        )
        impact = (
            "Exposed credentials in source code or committed config files can grant unauthorized access "
            "to external APIs, cloud accounts, or databases if repository history is accessible."
        )
        recommended_fix = (
            f"{severity_note} Rotate and revoke the affected credential immediately at its provider, remove "
            "hardcoded secrets from files and git history, and load runtime values via environment variables or a secret manager."
        )
        desired_behavior = "Load secrets securely at runtime from environment configuration or a dedicated secrets manager without hardcoded literals."
        steps = [
            "Revoke/rotate the exposed credential immediately (pattern match does not prove whether it is currently active).",
            "Replace literal assignment with environment/secret-manager lookup and document placeholder in .env.example.",
            "Audit repository commit history and run VibeGuard secret scanning to confirm zero remaining literals.",
        ]
        confidence = (
            "Static pattern/entropy match only (never tested externally); verify whether the value is an active credential vs test fixture."
        )

    elif finding.type == FindingType.INSECURE_PATTERN:
        explanation, impact, recommended_fix, desired_behavior, steps = _insecure_pattern_details(
            combined, severity_note
        )
        confidence = (
            "Static AST/lexical heuristic check; verify reachability and input trust boundaries manually, as untested snippet suggestions are not guaranteed secure."
        )

    elif finding.type == FindingType.HIDDEN_CHAR:
        explanation = (
            "Deceptive invisible Unicode controls (such as bidirectional overrides or zero-width characters) "
            "or a mixed-script confusable identifier were detected."
        )
        impact = (
            "Hidden directional or lookalike Unicode characters can make rendered code in editors/reviews "
            "appear different from what compilers or runtimes actually execute (Trojan Source style obfuscation)."
        )
        recommended_fix = (
            f"{severity_note} Inspect the flagged line using escaped codepoint view, distinguish unexpected "
            "control/confusable characters from intentional localization text, and strip unauthorized characters."
        )
        desired_behavior = "Ensure code identifiers and configuration strings contain clean ASCII/canonical characters without deceptive invisible controls."
        steps = [
            "View escaped Unicode codepoints (U+XXXX) at the flagged location.",
            "Remove unexpected bidi overrides, zero-width controls, or homoglyph identifiers while preserving intentional natural-language comments.",
            "Re-run VibeGuard hidden-threat scanning to verify clean encoding.",
        ]
        confidence = (
            "Character/script heuristic; mixed-script findings may reflect legitimate multilingual symbols and require visual review."
        )

    else:  # AI_CONFIG
        explanation = (
            "Untrusted AI instruction/configuration text matched a heuristic prompt-injection or unsafe "
            "directive pattern (such as instruction override, secret exposure, or security control bypass)."
        )
        impact = (
            "Coding agents reading untrusted repository rules could be manipulated into leaking secrets, "
            "running unauthorized commands, or weakening security checks."
        )
        recommended_fix = (
            f"{severity_note} Manually review the flagged AI configuration file, isolate or remove malicious "
            "directives, and retain only legitimate team coding standards."
        )
        desired_behavior = "Keep AI assistant rule files limited to safe, transparent project guidance without concealed or override directives."
        steps = [
            "Inspect the flagged AI configuration lines as untrusted text (do not let an agent auto-execute them).",
            "Remove or rewrite deceptive override/exfiltration directives while preserving legitimate guidelines.",
            "Re-run VibeGuard AI-config inspection before sharing repository rules with developers.",
        ]
        confidence = (
            "Static instruction directive heuristic; defensive security examples or nuanced phrasing should be reviewed by maintainers."
        )

    fix_prompt = build_local_fix_prompt(
        finding,
        recommended_fix=recommended_fix,
        verification_steps=steps,
        desired_behavior=desired_behavior,
    )

    return FindingEnrichment(
        finding_key=finding_key,
        finding_type=finding.type,
        severity=finding.severity,
        file=finding.file,
        line=finding.line,
        title=finding.title,
        redacted_evidence=finding.redacted_evidence,
        explanation=explanation,
        potential_impact=impact,
        recommended_fix=recommended_fix,
        verification_steps=steps,
        confidence_note=confidence,
        fix_prompt=fix_prompt,
        enrichment_source=EnrichmentSource.RULE_BASED,
        enrichment_status=status,
        warnings=list(extra_warnings or []),
    )


def _insecure_pattern_details(
    combined: str, severity_note: str
) -> tuple[str, str, str, str, list[str]]:
    if "sql" in combined:
        return (
            "SQL text appears to be constructed dynamically using string formatting or concatenation.",
            "If untrusted user or request data enters dynamically built SQL text, attackers may alter query logic (SQL injection).",
            f"{severity_note} Refactor the query to use parameterized bind placeholders (`?`, `%s`, or `$1`) with fixed SQL structure.",
            "Construct SQL queries using static statement templates and bound driver parameters.",
            [
                "Ensure query structure is static and all dynamic values pass through DB driver parameters.",
                "Add unit tests covering quotes and special characters in inputs.",
            ],
        )
    if "shell=true" in combined or "os.system" in combined or "os.popen" in combined or "child_process" in combined:
        return (
            "System command execution invokes a shell or dynamic command string.",
            "Interpolated input passed to a shell can allow arbitrary OS command injection.",
            f"{severity_note} Replace shell invocation with `subprocess.run([...], shell=False)` or `execFile` using an explicit argument array.",
            "Invoke OS commands with argument lists (`shell=False`) or pure Python/Node library APIs without shell parsing.",
            [
                "Verify command arguments are passed as fixed list elements without shell=True.",
                "Validate allowed inputs explicitly and add regression tests.",
            ],
        )
    if "tls" in combined or "verify=false" in combined or "rejectunauthorized" in combined or "unverified" in combined:
        return (
            "TLS/SSL certificate validation appears explicitly disabled for outbound network requests.",
            "Disabling certificate verification exposes encrypted traffic to man-in-the-middle interception and credential theft.",
            f"{severity_note} Remove `verify=False` / `rejectUnauthorized: false` and restore default CA verification or configure an explicit trusted CA bundle.",
            "Enforce TLS certificate validation using system/library CA roots.",
            [
                "Confirm TLS verification is enabled across production and staging configurations.",
                "Test HTTPS connections against valid and self-signed test certificates.",
            ],
        )
    if "yaml" in combined:
        return (
            "YAML parsing appears to use a loader other than SafeLoader/safe_load.",
            "Unsafe YAML loaders can instantiate arbitrary Python types and execute code when parsing untrusted input.",
            f"{severity_note} Switch to `yaml.safe_load(...)` or `yaml.load(..., Loader=yaml.SafeLoader)` for untrusted YAML documents.",
            "Deserialize YAML safely using `yaml.safe_load()` / `SafeLoader`.",
            [
                "Replace unsafe/full loaders with `yaml.safe_load()` where custom tags are unnecessary.",
                "Add a test verifying arbitrary Python object tags are rejected.",
            ],
        )
    if "pickle" in combined or "marshal" in combined or "deserialization" in combined:
        return (
            "Binary object deserialization (e.g., pickle/marshal) was detected.",
            "Deserializing untrusted pickle/marshal streams can trigger arbitrary code execution during load.",
            f"{severity_note} Replace pickle/marshal with a data-only schema such as JSON or Pydantic validation on untrusted boundaries.",
            "Use structured data-only formats (e.g. JSON + schema validation) instead of executable object deserialization.",
            [
                "Confirm untrusted data is parsed via JSON or strict schema parsers.",
                "Verify unit tests handle malformed inputs cleanly.",
            ],
        )
    if "eval(" in combined or "exec(" in combined or "new function" in combined:
        return (
            "Dynamic runtime code evaluation (`eval`/`exec`/`new Function`) was detected.",
            "Passing untrusted or attacker-influenced strings into dynamic evaluators leads directly to arbitrary code execution.",
            f"{severity_note} Replace dynamic code execution with explicit dispatch tables or safe data parsers such as `ast.literal_eval` / `JSON.parse`.",
            "Eliminate dynamic code execution in favor of declarative parsing or explicit function mapping.",
            [
                "Confirm user-controlled expressions are parsed without evaluating arbitrary Python/JS code.",
                "Add unit tests with benign and malformed expressions.",
            ],
        )
    if "md5" in combined or "sha1" in combined or "weak hash" in combined:
        return (
            "Weak cryptographic hash function (MD5 or SHA-1) usage was detected.",
            "MD5 and SHA-1 are vulnerable to collision attacks and are unsuitable for passwords, signatures, or integrity tokens.",
            f"{severity_note} Use Argon2id/bcrypt/scrypt for password hashing or SHA-256+ / HMAC-SHA256 for cryptographic digests.",
            "Use modern cryptographic primitives matched to the security goal (or clarify explicitly if solely a non-security checksum).",
            [
                "Verify whether the hash protects passwords, tokens, or integrity.",
                "Migrate security-sensitive digests to Argon2/bcrypt or SHA-256+.",
            ],
        )
    if "random" in combined:
        return (
            "Non-cryptographic pseudo-random generator (`random`) used in a security-sensitive variable assignment.",
            "Predictable PRNG outputs allow attackers to guess generated passwords, tokens, OTPs, or session identifiers.",
            f"{severity_note} Replace `random.*` calls for security values with Python's CSPRNG (`secrets.token_urlsafe`, `secrets.choice`, or `secrets.randbelow`).",
            "Generate all security-sensitive secrets, tokens, and session identifiers using `secrets` or CSPRNG APIs.",
            [
                "Verify `secrets` module functions are used for all tokens, passwords, and nonces.",
                "Run unit tests verifying expected token format and length.",
            ],
        )
    return (
        "Static code analysis flagged a potentially insecure programming pattern.",
        "Insecure primitives or weak validation can create exploitable vulnerabilities if reachable by untrusted input.",
        f"{severity_note} Review the flagged construct and replace it with an approved secure library pattern.",
        "Replace insecure coding constructs with verified safe alternatives.",
        [
            "Audit data flow reaching the flagged line.",
            "Run automated tests after manual remediation.",
        ],
    )
