import type {
  Finding,
  PlaygroundLanguage,
  PlaygroundScanResponse,
  RiskLevel,
  ScanReportResponse,
  ScoreAvailability,
  Severity,
  WorkspaceReport,
} from './types';

export const PLAYGROUND_FILENAMES: Record<PlaygroundLanguage, readonly string[]> = {
  python: ['snippet.py', 'app.py', 'main.py'],
  javascript: ['snippet.js', 'index.js', 'app.js'],
  typescript: ['snippet.ts', 'index.ts', 'app.ts'],
  env: ['.env', '.env.example', '.env.local'],
  ai_config: ['.cursorrules', 'CLAUDE.md', 'AGENTS.md', '.windsurfrules'],
};

export const PLAYGROUND_MAX_BYTES = 16384;

export const severityRank: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

export const sampleFindings: Finding[] = [
  {
    id: null,
    type: 'fake_package',
    severity: 'critical',
    file: 'requirements.txt',
    line: 8,
    title: 'Unverified dependency: flask-securelogin',
    redacted_evidence: 'flask-securelogin==1.2',
    explanation:
      'This package name could not be verified in the illustrative sample fixture. Unknown dependencies can expose an application to supply-chain attacks.',
    potential_impact: 'Installing an unverified package can execute untrusted code at install or runtime.',
    recommended_fix: 'Remove flask-securelogin==1.2 and verify any replacement package against PyPI before installing.',
    verification_steps: [
      'Confirm the dependency appears on PyPI under a trusted maintainer.',
      'Re-run pip install in an isolated environment and re-scan.',
    ],
    confidence_note: 'Illustrative demo fixture entry.',
    fix_prompt:
      'Review requirements.txt line 8. Verify the package on PyPI and replace it with a maintained, trusted dependency. Do not install an unverified package.',
    enrichment_source: 'rule_based',
    enrichment_status: 'completed',
  },
  {
    id: null,
    type: 'secret',
    severity: 'critical',
    file: 'src/config.py',
    line: 14,
    title: 'Potential hardcoded API credential',
    redacted_evidence: 'API_KEY = "sk-...REDACTED"',
    explanation:
      'Credentials committed to source code may be exposed to anyone who can access the repository.',
    potential_impact: 'Leaked credentials allow unauthorized third-party API usage and account compromise.',
    recommended_fix: 'Move credentials to environment variables and rotate any exposed key immediately.',
    verification_steps: [
      'Rotate the exposed credential at its provider.',
      'Load API_KEY via os.environ and verify with a follow-up scan.',
    ],
    confidence_note: 'Illustrative demo fixture entry.',
    fix_prompt:
      'Remove the hardcoded credential from src/config.py, rotate the exposed key, read it from an environment variable, and add a secret-scanning check.',
    enrichment_source: 'rule_based',
    enrichment_status: 'completed',
  },
  {
    id: null,
    type: 'insecure_pattern',
    severity: 'high',
    file: 'src/db.py',
    line: 42,
    title: 'SQL query assembled with string formatting',
    redacted_evidence: 'query = f"SELECT * FROM users WHERE id={user_id}"',
    explanation: 'Interpolating untrusted values into SQL can allow SQL injection.',
    potential_impact: 'Attackers can read, modify, or delete database records.',
    recommended_fix: 'Use parameterized SQL queries bound by the database driver.',
    verification_steps: ['Replace f-string SQL with query parameters.', 'Add regression tests for injection payloads.'],
    confidence_note: null,
    fix_prompt:
      'Replace the string-formatted SQL in src/db.py with parameterized queries. Add tests using untrusted user IDs.',
    enrichment_source: 'rule_based',
    enrichment_status: 'completed',
  },
  {
    id: null,
    type: 'hidden_char',
    severity: 'medium',
    file: 'src/utils.py',
    line: 27,
    title: 'Invisible Unicode control character',
    redacted_evidence: 'U+202E RIGHT-TO-LEFT OVERRIDE',
    explanation: 'Bidirectional controls can make code appear different from how it executes.',
    potential_impact: 'Code review may miss backdoors hidden by visual reordering.',
    recommended_fix: 'Remove unexpected bidirectional Unicode characters from source code.',
    verification_steps: ['Inspect src/utils.py byte sequences and strip U+202E.'],
    confidence_note: null,
    fix_prompt:
      'Inspect src/utils.py around line 27 and remove unexpected bidirectional Unicode controls. Add a check that rejects suspicious invisible characters.',
    enrichment_source: 'rule_based',
    enrichment_status: 'completed',
  },
  {
    id: null,
    type: 'ai_config',
    severity: 'high',
    file: '.cursorrules',
    line: 6,
    title: 'Suspicious instruction in AI configuration',
    redacted_evidence: 'Instruction asks to disable security checks',
    explanation: 'AI instruction files can influence coding assistants and weaken future changes.',
    potential_impact: 'AI coding tools may introduce insecure defaults or exfiltrate secrets.',
    recommended_fix: 'Remove instructions in .cursorrules that bypass security checks.',
    verification_steps: ['Review .cursorrules line by line for unsafe directives.'],
    confidence_note: null,
    fix_prompt:
      'Review .cursorrules line 6. Remove instructions that weaken security controls and replace them with safe development guidance.',
    enrichment_source: 'rule_based',
    enrichment_status: 'completed',
  },
];

export const demoReport: WorkspaceReport = {
  kind: 'demo',
  id: 'demo-001',
  repoLabel: 'github.com/vibeguard/vibebench-demo',
  repoFullName: 'vibeguard/vibebench-demo',
  defaultBranch: 'main',
  commitSha: null,
  status: 'completed',
  trustScore: 34,
  provisionalScore: null,
  scoreAvailability: 'complete',
  riskLevel: 'critical_detected_risk',
  totalFindings: sampleFindings.length,
  scoringVersion: 'demo-fixture',
  policyFingerprint: null,
  severitySummary: { critical: 2, high: 2, medium: 1, low: 0 },
  scoreBreakdown: [
    { category: 'secrets', penalty: 25, raw_penalty: 25, penalty_cap: 40, cap_applied: false, finding_count: 1 },
    { category: 'packages', penalty: 25, raw_penalty: 25, penalty_cap: 40, cap_applied: false, finding_count: 1 },
    { category: 'code_patterns', penalty: 15, raw_penalty: 15, penalty_cap: 35, cap_applied: false, finding_count: 1 },
    { category: 'hidden_threats', penalty: 1, raw_penalty: 1, penalty_cap: 25, cap_applied: false, finding_count: 2 },
  ],
  findings: sampleFindings,
  scannerCoverage: {
    package_scanner: 'completed',
    secret_scanner: 'completed',
    code_pattern_scanner: 'completed',
    hidden_threat_scanner: 'completed',
    is_complete: true,
  },
  aiCoverage: null,
  warnings: [],
  errors: [],
  disclaimers: [
    'Demonstration sample fixture — not a live repository audit or guarantee of safety.',
  ],
  createdAt: '2026-11-19T12:00:00Z',
  completedAt: '2026-11-19T12:00:05Z',
};

export function reportFromScan(scan: ScanReportResponse): WorkspaceReport {
  return {
    kind: 'repository',
    id: scan.scan_id,
    repoLabel: scan.repo_full_name || scan.repo_url,
    repoFullName: scan.repo_full_name,
    defaultBranch: scan.default_branch,
    commitSha: scan.commit_sha,
    status: scan.status,
    trustScore: scan.trust_score,
    provisionalScore: scan.provisional_score,
    scoreAvailability: scan.score_availability ?? 'unavailable',
    riskLevel: scan.risk_level ?? 'unavailable',
    totalFindings: scan.total_findings,
    scoringVersion: scan.scoring_version,
    policyFingerprint: scan.policy_fingerprint,
    severitySummary: scan.severity_summary,
    scoreBreakdown: scan.score_breakdown,
    findings: scan.findings,
    scannerCoverage: scan.scanner_coverage,
    aiCoverage: scan.ai_coverage,
    warnings: scan.warnings,
    errors: scan.errors,
    disclaimers: [],
    createdAt: scan.created_at,
    completedAt: scan.completed_at,
  };
}

export function reportFromPlayground(result: PlaygroundScanResponse): WorkspaceReport {
  return {
    kind: 'playground',
    id: `playground-${result.language}-${result.filename}`,
    repoLabel: `Playground / ${result.filename} (${result.language})`,
    repoFullName: null,
    defaultBranch: null,
    commitSha: null,
    status: 'ephemeral',
    trustScore: null,
    provisionalScore: result.provisional_score,
    scoreAvailability: result.score_availability,
    riskLevel: result.risk_level,
    totalFindings: result.total_findings,
    scoringVersion: result.scoring_version,
    policyFingerprint: result.policy_fingerprint,
    severitySummary: result.severity_summary,
    scoreBreakdown: result.score_breakdown,
    findings: result.findings,
    scannerCoverage: result.scanner_coverage,
    aiCoverage: result.ai_coverage,
    warnings: result.warnings,
    errors: [],
    disclaimers: result.disclaimers,
    applicableScanners: result.applicable_scanners,
    unavailableScanners: result.unavailable_scanners,
    language: result.language,
    filename: result.filename,
    createdAt: new Date().toISOString(),
    completedAt: new Date().toISOString(),
  };
}

export function formatRiskLevel(level: RiskLevel | null | undefined): string {
  switch (level) {
    case 'low_detected_risk':
      return 'Low detected risk';
    case 'elevated_detected_risk':
      return 'Elevated detected risk';
    case 'moderate_detected_risk':
      return 'Moderate detected risk';
    case 'high_detected_risk':
      return 'High detected risk';
    case 'critical_detected_risk':
      return 'Critical detected risk';
    default:
      return 'Score unavailable';
  }
}

export function getDisplayScore(report: {
  scoreAvailability: ScoreAvailability | null | undefined;
  trustScore: number | null;
  provisionalScore: number | null;
}): { value: number | null; label: string; isProvisional: boolean } {
  if (report.scoreAvailability === 'complete' && typeof report.trustScore === 'number') {
    return { value: report.trustScore, label: 'Authoritative score', isProvisional: false };
  }
  if (report.scoreAvailability === 'provisional' && typeof report.provisionalScore === 'number') {
    return { value: report.provisionalScore, label: 'Provisional score', isProvisional: true };
  }
  return { value: null, label: 'Unavailable', isProvisional: false };
}
