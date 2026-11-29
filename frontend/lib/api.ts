import { getApiBaseUrl } from './supabase/config';
import type {
  AIEnrichmentCoverage,
  Finding,
  HealthResponse,
  PlaygroundScanRequest,
  PlaygroundScanResponse,
  RiskLevel,
  ScanHistoryItem,
  ScanHistoryResponse,
  ScanInitResponse,
  ScannerCoverage,
  ScannerModuleStatus,
  ScanReportResponse,
  ScanStatus,
  ScanStatusResponse,
  ScoreAvailability,
  ScoreBreakdownItem,
  Severity,
  SeveritySummary,
} from './types';

export class ApiError extends Error {
  status: number;
  errorCode: string;
  retryAfterSeconds: number | null;
  requiresReauth: boolean;

  constructor(
    message: string,
    status: number,
    errorCode = 'api_error',
    retryAfterSeconds: number | null = null,
    requiresReauth = false
  ) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.errorCode = errorCode;
    this.retryAfterSeconds = retryAfterSeconds;
    this.requiresReauth = requiresReauth;
  }
}

export interface ApiClientAuth {
  getAccessToken: () => Promise<string | null>;
  refreshSession: () => Promise<string | null>;
  onAuthExpired?: () => void;
}

const VALID_SEVERITIES: ReadonlySet<string> = new Set(['critical', 'high', 'medium', 'low']);
const VALID_STATUSES: ReadonlySet<string> = new Set([
  'pending',
  'ingesting',
  'scanning',
  'scoring',
  'analyzing',
  'completed',
  'partial',
  'failed',
]);
const VALID_SCANNER_STATUSES: ReadonlySet<string> = new Set([
  'completed',
  'failed',
  'timed_out',
  'skipped',
  'unavailable',
]);
const VALID_AVAILABILITIES: ReadonlySet<string> = new Set([
  'complete',
  'provisional',
  'unavailable',
]);
const VALID_RISK_LEVELS: ReadonlySet<string> = new Set([
  'low_detected_risk',
  'elevated_detected_risk',
  'moderate_detected_risk',
  'high_detected_risk',
  'critical_detected_risk',
  'unavailable',
]);
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const IDEMPOTENCY_KEY_RE = /^[A-Za-z0-9._:-]{1,128}$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function asString(value: unknown, field: string): string {
  if (typeof value !== 'string') {
    throw new Error(`Invalid API response: expected string for "${field}".`);
  }
  return value;
}

function asOptionalString(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  return typeof value === 'string' ? value : String(value);
}

function asNumber(value: unknown, field: string): number {
  if (typeof value !== 'number' || Number.isNaN(value)) {
    throw new Error(`Invalid API response: expected number for "${field}".`);
  }
  return value;
}

function asOptionalNumber(value: unknown): number | null {
  if (value === null || value === undefined) return null;
  return typeof value === 'number' && !Number.isNaN(value) ? value : null;
}

function asStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === 'string');
}

function parseScanStatus(value: unknown): ScanStatus {
  const s = asString(value, 'status');
  if (!VALID_STATUSES.has(s)) {
    throw new Error(`Invalid API response: unrecognized scan status "${s}".`);
  }
  return s as ScanStatus;
}

function parseScannerModuleStatus(value: unknown, field: string): ScannerModuleStatus {
  const s = asString(value, field);
  if (!VALID_SCANNER_STATUSES.has(s)) {
    return 'unavailable';
  }
  return s as ScannerModuleStatus;
}

function parseSeverity(value: unknown): Severity {
  if (typeof value === 'string' && VALID_SEVERITIES.has(value)) {
    return value as Severity;
  }
  return 'medium';
}

function parseSeveritySummary(raw: unknown): SeveritySummary {
  if (!isRecord(raw)) {
    throw new Error('Invalid API response: missing severity_summary object.');
  }
  return {
    critical: typeof raw.critical === 'number' ? raw.critical : 0,
    high: typeof raw.high === 'number' ? raw.high : 0,
    medium: typeof raw.medium === 'number' ? raw.medium : 0,
    low: typeof raw.low === 'number' ? raw.low : 0,
  };
}

function parseScannerCoverage(raw: unknown): ScannerCoverage {
  if (!isRecord(raw)) {
    throw new Error('Invalid API response: missing scanner_coverage object.');
  }
  return {
    package_scanner: parseScannerModuleStatus(raw.package_scanner, 'scanner_coverage.package_scanner'),
    secret_scanner: parseScannerModuleStatus(raw.secret_scanner, 'scanner_coverage.secret_scanner'),
    code_pattern_scanner: parseScannerModuleStatus(raw.code_pattern_scanner, 'scanner_coverage.code_pattern_scanner'),
    hidden_threat_scanner: parseScannerModuleStatus(raw.hidden_threat_scanner, 'scanner_coverage.hidden_threat_scanner'),
    is_complete: Boolean(raw.is_complete),
  };
}

function parseAICoverage(raw: unknown): AIEnrichmentCoverage | null {
  if (raw === null || raw === undefined) return null;
  if (!isRecord(raw)) return null;
  return {
    provider_name: asOptionalString(raw.provider_name) || 'unknown',
    model_name: asOptionalString(raw.model_name),
    llm_enabled: Boolean(raw.llm_enabled),
    external_consent_granted: Boolean(raw.external_consent_granted),
    total_findings: typeof raw.total_findings === 'number' ? raw.total_findings : 0,
    llm_eligible_findings: typeof raw.llm_eligible_findings === 'number' ? raw.llm_eligible_findings : 0,
    enriched_via_llm: typeof raw.enriched_via_llm === 'number' ? raw.enriched_via_llm : 0,
    enriched_via_fallback: typeof raw.enriched_via_fallback === 'number' ? raw.enriched_via_fallback : 0,
    unavailable_count: typeof raw.unavailable_count === 'number' ? raw.unavailable_count : 0,
    skipped_budget_count: typeof raw.skipped_budget_count === 'number' ? raw.skipped_budget_count : 0,
    cache_hits: typeof raw.cache_hits === 'number' ? raw.cache_hits : 0,
    requests_attempted: typeof raw.requests_attempted === 'number' ? raw.requests_attempted : 0,
    short_circuited: Boolean(raw.short_circuited),
    cancelled_or_timed_out: Boolean(raw.cancelled_or_timed_out),
    duration_seconds: typeof raw.duration_seconds === 'number' ? raw.duration_seconds : 0,
    warnings: asStringArray(raw.warnings),
  };
}

function parseScoreBreakdown(raw: unknown): ScoreBreakdownItem[] {
  if (!Array.isArray(raw)) return [];
  return raw.filter(isRecord).map((item) => ({
    category: asString(item.category, 'score_breakdown.category'),
    penalty: asNumber(item.penalty, 'score_breakdown.penalty'),
    raw_penalty: asOptionalNumber(item.raw_penalty),
    penalty_cap: asOptionalNumber(item.penalty_cap),
    cap_applied: typeof item.cap_applied === 'boolean' ? item.cap_applied : null,
    finding_count: typeof item.finding_count === 'number' ? item.finding_count : 0,
  }));
}

function parseFindings(raw: unknown): Finding[] {
  if (!Array.isArray(raw)) {
    throw new Error('Invalid API response: findings must be an array.');
  }
  return raw.map((entry, idx) => {
    if (!isRecord(entry)) {
      throw new Error(`Invalid API response: finding at index ${idx} is malformed.`);
    }
    const evidence = asOptionalString(entry.redacted_evidence);
    if (evidence === null) {
      throw new Error(`Invalid API response: finding at index ${idx} missing redacted_evidence.`);
    }
    const source =
      entry.enrichment_source === 'llm' || entry.enrichment_source === 'rule_based'
        ? entry.enrichment_source
        : null;
    const status =
      entry.enrichment_status === 'completed' ||
      entry.enrichment_status === 'fallback' ||
      entry.enrichment_status === 'unavailable'
        ? entry.enrichment_status
        : null;
    return {
      id: asOptionalString(entry.id),
      type: asOptionalString(entry.type) || 'insecure_pattern',
      severity: parseSeverity(entry.severity),
      file: asOptionalString(entry.file) || 'unknown',
      line: typeof entry.line === 'number' && Number.isFinite(entry.line) && entry.line >= 0 ? entry.line : 0,
      title: asOptionalString(entry.title) || 'Security finding',
      redacted_evidence: evidence,
      explanation: asOptionalString(entry.explanation),
      potential_impact: asOptionalString(entry.potential_impact),
      recommended_fix: asOptionalString(entry.recommended_fix),
      verification_steps: asStringArray(entry.verification_steps),
      confidence_note: asOptionalString(entry.confidence_note),
      fix_prompt: asOptionalString(entry.fix_prompt),
      enrichment_source: source,
      enrichment_status: status,
    };
  });
}

export function validateScanInitResponse(raw: unknown): ScanInitResponse {
  if (!isRecord(raw)) {
    throw new Error('Invalid API response: expected scan initiation object.');
  }
  return {
    scan_id: asString(raw.scan_id, 'scan_id'),
    repo_url: asString(raw.repo_url, 'repo_url'),
    status: parseScanStatus(raw.status),
    created_at: asString(raw.created_at, 'created_at'),
    status_url: asOptionalString(raw.status_url),
    report_url: asOptionalString(raw.report_url),
    idempotent_replay: Boolean(raw.idempotent_replay),
  };
}

export function validateScanStatusResponse(raw: unknown): ScanStatusResponse {
  if (!isRecord(raw)) {
    throw new Error('Invalid API response: expected scan status object.');
  }
  return {
    scan_id: asString(raw.scan_id, 'scan_id'),
    status: parseScanStatus(raw.status),
    current_stage: asOptionalString(raw.current_stage),
    stage_label: asOptionalString(raw.stage_label),
    is_terminal: Boolean(raw.is_terminal),
    warnings: asStringArray(raw.warnings),
    created_at: asString(raw.created_at, 'created_at'),
    completed_at: asOptionalString(raw.completed_at),
  };
}

export function validateScanReportResponse(raw: unknown): ScanReportResponse {
  if (!isRecord(raw)) {
    throw new Error('Invalid API response: expected scan report object.');
  }
  const avail = asOptionalString(raw.score_availability);
  const risk = asOptionalString(raw.risk_level);
  return {
    scan_id: asString(raw.scan_id, 'scan_id'),
    repo_url: asString(raw.repo_url, 'repo_url'),
    repo_full_name: asOptionalString(raw.repo_full_name),
    default_branch: asOptionalString(raw.default_branch),
    commit_sha: asOptionalString(raw.commit_sha),
    repository_metadata: isRecord(raw.repository_metadata) ? raw.repository_metadata : null,
    status: parseScanStatus(raw.status),
    trust_score: asOptionalNumber(raw.trust_score),
    provisional_score: asOptionalNumber(raw.provisional_score),
    score_availability:
      avail && VALID_AVAILABILITIES.has(avail) ? (avail as ScoreAvailability) : null,
    risk_level: risk && VALID_RISK_LEVELS.has(risk) ? (risk as RiskLevel) : null,
    total_findings: typeof raw.total_findings === 'number' ? raw.total_findings : 0,
    scoring_version: asOptionalString(raw.scoring_version),
    policy_fingerprint: asOptionalString(raw.policy_fingerprint),
    severity_summary: parseSeveritySummary(raw.severity_summary),
    score_breakdown: parseScoreBreakdown(raw.score_breakdown),
    findings: parseFindings(raw.findings),
    scanner_coverage: parseScannerCoverage(raw.scanner_coverage),
    ai_coverage: parseAICoverage(raw.ai_coverage),
    warnings: asStringArray(raw.warnings),
    errors: asStringArray(raw.errors),
    created_at: asString(raw.created_at, 'created_at'),
    completed_at: asOptionalString(raw.completed_at),
  };
}

export function validateScanHistoryResponse(raw: unknown): ScanHistoryResponse {
  if (!isRecord(raw) || !Array.isArray(raw.items)) {
    throw new Error('Invalid API response: expected paginated history response.');
  }
  const items: ScanHistoryItem[] = raw.items.map((item, idx) => {
    if (!isRecord(item)) {
      throw new Error(`Invalid API response: history item at index ${idx} is malformed.`);
    }
    const avail = asOptionalString(item.score_availability);
    const risk = asOptionalString(item.risk_level);
    return {
      scan_id: asString(item.scan_id, 'items.scan_id'),
      repo_url: asString(item.repo_url, 'items.repo_url'),
      repo_full_name: asOptionalString(item.repo_full_name),
      default_branch: asOptionalString(item.default_branch),
      commit_sha: asOptionalString(item.commit_sha),
      status: parseScanStatus(item.status),
      trust_score: asOptionalNumber(item.trust_score),
      provisional_score: asOptionalNumber(item.provisional_score),
      score_availability:
        avail && VALID_AVAILABILITIES.has(avail) ? (avail as ScoreAvailability) : null,
      risk_level: risk && VALID_RISK_LEVELS.has(risk) ? (risk as RiskLevel) : null,
      total_findings: typeof item.total_findings === 'number' ? item.total_findings : 0,
      is_terminal: Boolean(item.is_terminal),
      created_at: asString(item.created_at, 'items.created_at'),
      completed_at: asOptionalString(item.completed_at),
    };
  });

  return {
    items,
    limit: typeof raw.limit === 'number' ? raw.limit : items.length || 20,
    offset: typeof raw.offset === 'number' ? raw.offset : 0,
    returned_count: typeof raw.returned_count === 'number' ? raw.returned_count : items.length,
    has_more: Boolean(raw.has_more),
    pagination_note: asOptionalString(raw.pagination_note) || '',
  };
}

export function validatePlaygroundResponse(raw: unknown): PlaygroundScanResponse {
  if (!isRecord(raw)) {
    throw new Error('Invalid API response: expected playground scan response.');
  }
  const avail = asString(raw.score_availability, 'score_availability');
  const risk = asString(raw.risk_level, 'risk_level');
  const aiCoverage = parseAICoverage(raw.ai_coverage);
  if (!aiCoverage) {
    throw new Error('Invalid API response: playground response missing ai_coverage.');
  }
  return {
    language: asString(raw.language, 'language') as PlaygroundScanResponse['language'],
    filename: asString(raw.filename, 'filename'),
    is_repository_complete: false,
    persisted: false,
    applicable_scanners: asStringArray(raw.applicable_scanners),
    unavailable_scanners: asStringArray(raw.unavailable_scanners),
    trust_score: null,
    provisional_score: asOptionalNumber(raw.provisional_score),
    score_availability: VALID_AVAILABILITIES.has(avail)
      ? (avail as ScoreAvailability)
      : 'unavailable',
    risk_level: VALID_RISK_LEVELS.has(risk) ? (risk as RiskLevel) : 'unavailable',
    scoring_version: asOptionalString(raw.scoring_version) || 'vibeguard-v1.0',
    policy_fingerprint: asOptionalString(raw.policy_fingerprint) || '',
    total_findings: typeof raw.total_findings === 'number' ? raw.total_findings : 0,
    severity_summary: parseSeveritySummary(raw.severity_summary),
    score_breakdown: parseScoreBreakdown(raw.score_breakdown),
    findings: parseFindings(raw.findings),
    scanner_coverage: parseScannerCoverage(raw.scanner_coverage),
    ai_coverage: aiCoverage,
    warnings: asStringArray(raw.warnings),
    disclaimers: asStringArray(raw.disclaimers),
  };
}

export function generateIdempotencyKey(prefix = 'vg'): string {
  const randomPart =
    typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
      ? crypto.randomUUID()
      : `${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
  const candidate = `${prefix}-${randomPart}`.replace(/[^A-Za-z0-9._:-]/g, '');
  return candidate.slice(0, 128);
}

export function isValidUuid(value: string): boolean {
  return UUID_RE.test(value.trim());
}

function mapHttpError(status: number, body: unknown, retryAfterHeader: string | null): ApiError {
  const payload = isRecord(body) ? body : null;
  const errorCode =
    (payload && typeof payload.error_code === 'string' && payload.error_code) || `http_${status}`;
  const serverMessage =
    payload && typeof payload.message === 'string' ? payload.message : null;
  const retryAfter = retryAfterHeader ? Number.parseInt(retryAfterHeader, 10) : NaN;
  const retrySeconds = Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter : null;

  if (status === 401) {
    return new ApiError(
      'Your session has expired or could not be verified. Please sign in again.',
      401,
      errorCode,
      null,
      true
    );
  }
  if (status === 404) {
    return new ApiError(
      'Scan report not found or you do not have access to it.',
      404,
      errorCode
    );
  }
  if (status === 409) {
    return new ApiError(
      serverMessage || 'A request conflict occurred (duplicate or mismatched idempotency key).',
      409,
      errorCode
    );
  }
  if (status === 413) {
    return new ApiError(
      serverMessage || 'Request payload exceeds the allowed size limit.',
      413,
      errorCode
    );
  }
  if (status === 422) {
    return new ApiError(
      serverMessage || 'Validation failed. Check the repository URL or input format.',
      422,
      errorCode
    );
  }
  if (status === 429) {
    return new ApiError(
      retrySeconds
        ? `Rate limit reached. Please retry after ${retrySeconds} seconds.`
        : 'Rate limit reached. Please wait briefly before retrying.',
      429,
      errorCode,
      retrySeconds
    );
  }
  if (status === 503) {
    return new ApiError(
      serverMessage || 'The scanning service is temporarily unavailable or saturated. Please retry shortly.',
      503,
      errorCode
    );
  }
  return new ApiError(
    serverMessage || `Backend request failed with HTTP ${status}.`,
    status,
    errorCode
  );
}

export function createVibeGuardApiClient(auth: ApiClientAuth) {
  let inflightRefresh: Promise<string | null> | null = null;

  async function refreshOnce(): Promise<string | null> {
    if (!inflightRefresh) {
      inflightRefresh = auth.refreshSession().finally(() => {
        inflightRefresh = null;
      });
    }
    return inflightRefresh;
  }

  function requireBaseUrl(): string {
    const base = getApiBaseUrl();
    if (!base) {
      throw new ApiError(
        'Backend API URL is not configured (NEXT_PUBLIC_API_URL).',
        0,
        'api_not_configured'
      );
    }
    return base;
  }

  async function requestJson<T>(
    path: string,
    options: {
      method?: 'GET' | 'POST';
      body?: unknown;
      headers?: Record<string, string>;
      timeoutMs?: number;
      signal?: AbortSignal;
      requireAuth?: boolean;
      validator?: (raw: unknown) => T;
    } = {}
  ): Promise<{ status: number; data: T }> {
    const base = requireBaseUrl();
    const targetUrl = new URL(path, `${base}/`).toString();
    const expectedOrigin = new URL(base).origin;
    if (new URL(targetUrl).origin !== expectedOrigin) {
      throw new Error('Blocked outbound request outside configured backend API origin.');
    }

    const requireAuth = options.requireAuth ?? true;
    const timeoutMs = options.timeoutMs ?? 20_000;

    async function sendAttempt(token: string | null): Promise<Response> {
      const controller = new AbortController();
      const onOuterAbort = () => controller.abort();
      if (options.signal) {
        if (options.signal.aborted) {
          controller.abort();
        } else {
          options.signal.addEventListener('abort', onOuterAbort, { once: true });
        }
      }
      const timer = setTimeout(() => controller.abort(), timeoutMs);

      const headers = new Headers(options.headers);
      if (options.body !== undefined && !headers.has('Content-Type')) {
        headers.set('Content-Type', 'application/json');
      }
      if (requireAuth && token) {
        headers.set('Authorization', `Bearer ${token}`);
      }

      try {
        return await fetch(targetUrl, {
          method: options.method ?? 'GET',
          headers,
          body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
          signal: controller.signal,
        });
      } catch (err) {
        if (err instanceof Error && err.name === 'AbortError') {
          if (options.signal?.aborted) {
            throw err;
          }
          throw new ApiError(
            'Request timed out waiting for the VibeGuard backend.',
            408,
            'request_timeout'
          );
        }
        throw new ApiError(
          'Unable to reach the VibeGuard backend API. Verify the server is running and CORS is enabled.',
          0,
          'network_error'
        );
      } finally {
        clearTimeout(timer);
        if (options.signal) {
          options.signal.removeEventListener('abort', onOuterAbort);
        }
      }
    }

    let token: string | null = null;
    if (requireAuth) {
      token = await auth.getAccessToken();
      if (!token) {
        token = await refreshOnce();
      }
      if (!token) {
        auth.onAuthExpired?.();
        throw new ApiError(
          'Authentication required. Please sign in with Google again.',
          401,
          'missing_token',
          null,
          true
        );
      }
    }

    let response = await sendAttempt(token);

    if (requireAuth && response.status === 401) {
      const refreshedToken = await refreshOnce();
      if (!refreshedToken) {
        auth.onAuthExpired?.();
        throw new ApiError(
          'Your session expired. Please sign in again.',
          401,
          'session_expired',
          null,
          true
        );
      }
      response = await sendAttempt(refreshedToken);
      if (response.status === 401) {
        auth.onAuthExpired?.();
      }
    }

    let parsedBody: unknown = null;
    try {
      const text = await response.text();
      parsedBody = text ? JSON.parse(text) : null;
    } catch {
      parsedBody = null;
    }

    if (!response.ok) {
      throw mapHttpError(response.status, parsedBody, response.headers.get('Retry-After'));
    }

    const validated = options.validator ? options.validator(parsedBody) : (parsedBody as T);
    return { status: response.status, data: validated };
  }

  return {
    async checkHealth(signal?: AbortSignal): Promise<HealthResponse> {
      const { data } = await requestJson<HealthResponse>('/health', {
        method: 'GET',
        requireAuth: false,
        timeoutMs: 8_000,
        signal,
      });
      return data;
    },

    async createScan(
      payload: { repo_url: string; allow_external_enrichment: boolean },
      idempotencyKey?: string,
      signal?: AbortSignal
    ): Promise<ScanInitResponse> {
      const headers: Record<string, string> = {};
      if (idempotencyKey) {
        if (!IDEMPOTENCY_KEY_RE.test(idempotencyKey)) {
          throw new Error('Invalid Idempotency-Key format.');
        }
        headers['Idempotency-Key'] = idempotencyKey;
      }
      const { data } = await requestJson<ScanInitResponse>('/scan', {
        method: 'POST',
        body: payload,
        headers,
        timeoutMs: 30_000,
        signal,
        validator: validateScanInitResponse,
      });
      return data;
    },

    async getScanStatus(scanId: string, signal?: AbortSignal): Promise<ScanStatusResponse> {
      const { data } = await requestJson<ScanStatusResponse>(
        `/scan/${encodeURIComponent(scanId)}/status`,
        {
          method: 'GET',
          timeoutMs: 15_000,
          signal,
          validator: validateScanStatusResponse,
        }
      );
      return data;
    },

    async getScanReportOrStatus(
      scanId: string,
      signal?: AbortSignal
    ): Promise<
      | { ready: false; status: ScanStatusResponse }
      | { ready: true; report: ScanReportResponse }
    > {
      const { status, data } = await requestJson<ScanStatusResponse | ScanReportResponse>(
        `/scan/${encodeURIComponent(scanId)}`,
        {
          method: 'GET',
          timeoutMs: 25_000,
          signal,
          validator: (raw) => {
            if (isRecord(raw) && !('findings' in raw)) {
              return validateScanStatusResponse(raw);
            }
            return validateScanReportResponse(raw);
          },
        }
      );

      if (status === 202 || !('findings' in data)) {
        return { ready: false, status: data as ScanStatusResponse };
      }
      return { ready: true, report: data };
    },

    async getHistory(
      limit = 20,
      offset = 0,
      signal?: AbortSignal
    ): Promise<ScanHistoryResponse> {
      const safeLimit = Math.max(1, Math.min(50, Math.floor(limit)));
      const safeOffset = Math.max(0, Math.min(1000, Math.floor(offset)));
      const { data } = await requestJson<ScanHistoryResponse>(
        `/history?limit=${safeLimit}&offset=${safeOffset}`,
        {
          method: 'GET',
          timeoutMs: 15_000,
          signal,
          validator: validateScanHistoryResponse,
        }
      );
      return data;
    },

    async runPlaygroundScan(
      payload: PlaygroundScanRequest,
      signal?: AbortSignal
    ): Promise<PlaygroundScanResponse> {
      const { data } = await requestJson<PlaygroundScanResponse>('/playground', {
        method: 'POST',
        body: payload,
        timeoutMs: 90_000,
        signal,
        validator: validatePlaygroundResponse,
      });
      return data;
    },
  };
}
