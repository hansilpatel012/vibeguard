export type Severity = 'critical' | 'high' | 'medium' | 'low';

export type FindingType =
  | 'fake_package'
  | 'typosquat'
  | 'known_vuln'
  | 'secret'
  | 'insecure_pattern'
  | 'hidden_char'
  | 'ai_config';

export type ScanStatus =
  | 'pending'
  | 'ingesting'
  | 'scanning'
  | 'scoring'
  | 'analyzing'
  | 'completed'
  | 'partial'
  | 'failed';

export type ScannerModuleStatus = 'completed' | 'failed' | 'timed_out' | 'skipped' | 'unavailable';

export type ScoreAvailability = 'complete' | 'provisional' | 'unavailable';

export type RiskLevel =
  | 'low_detected_risk'
  | 'elevated_detected_risk'
  | 'moderate_detected_risk'
  | 'high_detected_risk'
  | 'critical_detected_risk'
  | 'unavailable';

export type EnrichmentSource = 'llm' | 'rule_based';

export type EnrichmentStatus = 'completed' | 'fallback' | 'unavailable';

export type PlaygroundLanguage = 'python' | 'javascript' | 'typescript' | 'env' | 'ai_config';

export interface Finding {
  id: string | null;
  type: FindingType | string;
  severity: Severity;
  file: string;
  line: number;
  title: string;
  redacted_evidence: string;
  explanation: string | null;
  potential_impact: string | null;
  recommended_fix: string | null;
  verification_steps: string[];
  confidence_note: string | null;
  fix_prompt: string | null;
  enrichment_source: EnrichmentSource | null;
  enrichment_status: EnrichmentStatus | null;
}

export interface SeveritySummary {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface ScoreBreakdownItem {
  category: string;
  penalty: number;
  raw_penalty: number | null;
  penalty_cap: number | null;
  cap_applied: boolean | null;
  finding_count: number;
}

export interface ScannerCoverage {
  package_scanner: ScannerModuleStatus;
  secret_scanner: ScannerModuleStatus;
  code_pattern_scanner: ScannerModuleStatus;
  hidden_threat_scanner: ScannerModuleStatus;
  is_complete: boolean;
}

export interface AIEnrichmentCoverage {
  provider_name: string;
  model_name: string | null;
  llm_enabled: boolean;
  external_consent_granted: boolean;
  total_findings: number;
  llm_eligible_findings: number;
  enriched_via_llm: number;
  enriched_via_fallback: number;
  unavailable_count: number;
  skipped_budget_count: number;
  cache_hits: number;
  requests_attempted: number;
  short_circuited: boolean;
  cancelled_or_timed_out: boolean;
  duration_seconds: number;
  warnings: string[];
}

export interface ScanInitResponse {
  scan_id: string;
  repo_url: string;
  status: ScanStatus;
  created_at: string;
  status_url: string | null;
  report_url: string | null;
  idempotent_replay: boolean;
}

export interface ScanStatusResponse {
  scan_id: string;
  status: ScanStatus;
  current_stage: string | null;
  stage_label: string | null;
  is_terminal: boolean;
  warnings: string[];
  created_at: string;
  completed_at: string | null;
}

export interface ScanReportResponse {
  scan_id: string;
  repo_url: string;
  repo_full_name: string | null;
  default_branch: string | null;
  commit_sha: string | null;
  repository_metadata: Record<string, unknown> | null;
  status: ScanStatus;
  trust_score: number | null;
  provisional_score: number | null;
  score_availability: ScoreAvailability | null;
  risk_level: RiskLevel | null;
  total_findings: number;
  scoring_version: string | null;
  policy_fingerprint: string | null;
  severity_summary: SeveritySummary;
  score_breakdown: ScoreBreakdownItem[];
  findings: Finding[];
  scanner_coverage: ScannerCoverage;
  ai_coverage: AIEnrichmentCoverage | null;
  warnings: string[];
  errors: string[];
  created_at: string;
  completed_at: string | null;
}

export interface ScanHistoryItem {
  scan_id: string;
  repo_url: string;
  repo_full_name: string | null;
  default_branch: string | null;
  commit_sha: string | null;
  status: ScanStatus;
  trust_score: number | null;
  provisional_score: number | null;
  score_availability: ScoreAvailability | null;
  risk_level: RiskLevel | null;
  total_findings: number;
  is_terminal: boolean;
  created_at: string;
  completed_at: string | null;
}

export interface ScanHistoryResponse {
  items: ScanHistoryItem[];
  limit: number;
  offset: number;
  returned_count: number;
  has_more: boolean;
  pagination_note: string;
}

export interface PlaygroundScanRequest {
  code: string;
  language: PlaygroundLanguage;
  filename?: string;
  allow_external_enrichment: boolean;
}

export interface PlaygroundScanResponse {
  language: PlaygroundLanguage;
  filename: string;
  is_repository_complete: false;
  persisted: false;
  applicable_scanners: string[];
  unavailable_scanners: string[];
  trust_score: null;
  provisional_score: number | null;
  score_availability: ScoreAvailability;
  risk_level: RiskLevel;
  scoring_version: string;
  policy_fingerprint: string;
  total_findings: number;
  severity_summary: SeveritySummary;
  score_breakdown: ScoreBreakdownItem[];
  findings: Finding[];
  scanner_coverage: ScannerCoverage;
  ai_coverage: AIEnrichmentCoverage;
  warnings: string[];
  disclaimers: string[];
}

export interface HealthResponse {
  status: string;
  service: string;
  version: string;
  environment: string;
  database_configured: boolean;
  timestamp: string;
}

export interface WorkspaceReport {
  kind: 'repository' | 'playground' | 'demo';
  id: string;
  repoLabel: string;
  repoFullName: string | null;
  defaultBranch: string | null;
  commitSha: string | null;
  status: ScanStatus | 'ephemeral';
  trustScore: number | null;
  provisionalScore: number | null;
  scoreAvailability: ScoreAvailability;
  riskLevel: RiskLevel;
  totalFindings: number;
  scoringVersion: string | null;
  policyFingerprint: string | null;
  severitySummary: SeveritySummary;
  scoreBreakdown: ScoreBreakdownItem[];
  findings: Finding[];
  scannerCoverage: ScannerCoverage | null;
  aiCoverage: AIEnrichmentCoverage | null;
  warnings: string[];
  errors: string[];
  disclaimers: string[];
  applicableScanners?: string[];
  unavailableScanners?: string[];
  language?: PlaygroundLanguage;
  filename?: string;
  createdAt: string;
  completedAt: string | null;
}
