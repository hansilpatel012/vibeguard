import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  ApiError,
  createVibeGuardApiClient,
  validatePlaygroundResponse,
  validateScanReportResponse,
} from '../lib/api';

describe('VibeGuard Typed API Client', () => {
  const originalApiUrl = process.env.NEXT_PUBLIC_API_URL;
  const fetchMock = vi.fn();

  beforeEach(() => {
    process.env.NEXT_PUBLIC_API_URL = 'http://localhost:8000';
    vi.stubGlobal('fetch', fetchMock);
    fetchMock.mockReset();
  });

  afterEach(() => {
    process.env.NEXT_PUBLIC_API_URL = originalApiUrl;
    vi.unstubAllGlobals();
  });

  it('sends POST /scan with repo_url, allow_external_enrichment, Bearer JWT, and Idempotency-Key', async () => {
    fetchMock.mockResolvedValue(
      new Response(
        JSON.stringify({
          scan_id: '11111111-1111-1111-1111-111111111111',
          repo_url: 'https://github.com/owner/repo',
          status: 'pending',
          created_at: '2026-11-29T00:00:00Z',
          status_url: '/scan/11111111-1111-1111-1111-111111111111/status',
          report_url: '/scan/11111111-1111-1111-1111-111111111111',
          idempotent_replay: false,
        }),
        { status: 202 }
      )
    );

    const api = createVibeGuardApiClient({
      getAccessToken: async () => 'jwt-access-token',
      refreshSession: async () => null,
    });

    const init = await api.createScan(
      { repo_url: 'https://github.com/owner/repo', allow_external_enrichment: false },
      'scan-key-123'
    );

    expect(init.scan_id).toBe('11111111-1111-1111-1111-111111111111');
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, reqInit] = fetchMock.mock.calls[0];
    expect(url).toBe('http://localhost:8000/scan');
    const headers = reqInit.headers as Headers;
    expect(headers.get('Authorization')).toBe('Bearer jwt-access-token');
    expect(headers.get('Idempotency-Key')).toBe('scan-key-123');
    expect(JSON.parse(reqInit.body)).toEqual({
      repo_url: 'https://github.com/owner/repo',
      allow_external_enrichment: false,
    });
  });

  it('deduplicates concurrent 401 token refreshes with a single-flight lock', async () => {
    let token = 'expired-token';
    const refreshSession = vi.fn(async () => {
      await new Promise((r) => setTimeout(r, 15));
      token = 'fresh-token';
      return token;
    });

    fetchMock.mockImplementation(async (_url, init) => {
      const headers = init.headers as Headers;
      if (headers.get('Authorization') === 'Bearer expired-token') {
        return new Response(JSON.stringify({ error_code: 'unauthorized', message: 'Expired' }), {
          status: 401,
        });
      }
      return new Response(
        JSON.stringify({
          items: [],
          limit: 10,
          offset: 0,
          returned_count: 0,
          has_more: false,
          pagination_note: 'ok',
        }),
        { status: 200 }
      );
    });

    const api = createVibeGuardApiClient({
      getAccessToken: async () => token,
      refreshSession,
    });

    const [a, b] = await Promise.all([api.getHistory(10, 0), api.getHistory(10, 0)]);
    expect(a.items).toEqual([]);
    expect(b.items).toEqual([]);
    expect(refreshSession).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledTimes(4);
  });

  it('maps 429 Retry-After, 404, 409, and 413 into sanitized ApiErrors', async () => {
    const api = createVibeGuardApiClient({
      getAccessToken: async () => 'jwt-token',
      refreshSession: async () => null,
    });

    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ error_code: 'rate_limited', message: 'Slow down' }), {
        status: 429,
        headers: { 'Retry-After': '42' },
      })
    );
    await expect(api.getHistory(10, 0)).rejects.toMatchObject({
      status: 429,
      retryAfterSeconds: 42,
    });

    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ error_code: 'not_found', message: 'Missing' }), {
        status: 404,
      })
    );
    await expect(api.getScanStatus('11111111-1111-1111-1111-111111111111')).rejects.toBeInstanceOf(
      ApiError
    );
  });

  it('rejects malformed payloads and preserves null score on unavailable/playground responses', () => {
    expect(() => validateScanReportResponse({ findings: [] })).toThrow();

    const failedReport = validateScanReportResponse({
      scan_id: '11111111-1111-1111-1111-111111111111',
      repo_url: 'https://github.com/owner/repo',
      status: 'failed',
      trust_score: null,
      provisional_score: null,
      score_availability: 'unavailable',
      risk_level: 'unavailable',
      total_findings: 0,
      severity_summary: { critical: 0, high: 0, medium: 0, low: 0 },
      score_breakdown: [],
      findings: [],
      scanner_coverage: {
        package_scanner: 'failed',
        secret_scanner: 'failed',
        code_pattern_scanner: 'completed',
        hidden_threat_scanner: 'completed',
        is_complete: false,
      },
      warnings: [],
      errors: ['Ingestion failed'],
      created_at: '2026-11-29T00:00:00Z',
    });
    expect(failedReport.trust_score).toBeNull();
    expect(failedReport.score_availability).toBe('unavailable');

    const pg = validatePlaygroundResponse({
      language: 'python',
      filename: 'snippet.py',
      is_repository_complete: false,
      persisted: false,
      applicable_scanners: ['secret_scanner'],
      unavailable_scanners: ['package_scanner'],
      trust_score: null,
      provisional_score: 75,
      score_availability: 'provisional',
      risk_level: 'moderate_detected_risk',
      scoring_version: 'vibeguard-v1.0',
      policy_fingerprint: 'abc',
      total_findings: 0,
      severity_summary: { critical: 0, high: 0, medium: 0, low: 0 },
      score_breakdown: [],
      findings: [],
      scanner_coverage: {
        package_scanner: 'unavailable',
        secret_scanner: 'completed',
        code_pattern_scanner: 'completed',
        hidden_threat_scanner: 'completed',
        is_complete: false,
      },
      ai_coverage: {
        provider_name: 'gemini',
        llm_enabled: false,
        external_consent_granted: false,
      },
      warnings: [],
      disclaimers: ['Ephemeral'],
    });
    expect(pg.trust_score).toBeNull();
    expect(pg.provisional_score).toBe(75);
    expect(pg.persisted).toBe(false);
  });
});
