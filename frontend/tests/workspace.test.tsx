import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const { signInWithOAuthMock, signOutMock, getSessionMock, refreshSessionMock } = vi.hoisted(() => ({
  signInWithOAuthMock: vi.fn(),
  signOutMock: vi.fn().mockResolvedValue({ error: null }),
  getSessionMock: vi.fn(),
  refreshSessionMock: vi.fn(),
}));

vi.mock('../lib/supabase/client', () => ({
  createBrowserSupabaseClient: () => ({
    auth: {
      signInWithOAuth: signInWithOAuthMock,
      signOut: signOutMock,
      getSession: getSessionMock,
      refreshSession: refreshSessionMock,
    },
  }),
}));

vi.mock('framer-motion', () => ({
  MotionConfig: ({ children }: { children: React.ReactNode }) => <>{children}</>,
  AnimatePresence: ({ children }: { children: React.ReactNode }) => <>{children}</>,
  useReducedMotion: () => true,
  motion: {
    div: ({ children, className }: { children?: React.ReactNode; className?: string }) => (
      <div className={className}>{children}</div>
    ),
    button: ({
      children,
      className,
      onClick,
      'aria-current': ariaCurrent,
    }: {
      children?: React.ReactNode;
      className?: string;
      onClick?: () => void;
      'aria-current'?: 'page';
    }) => (
      <button className={className} onClick={onClick} aria-current={ariaCurrent}>
        {children}
      </button>
    ),
    span: ({ children, className }: { children?: React.ReactNode; className?: string }) => (
      <span className={className}>{children}</span>
    ),
  },
}));

vi.mock('next/dynamic', () => ({
  default: () => function DynamicStub() {
    return <div data-testid="dynamic-3d-stub" />;
  },
}));

vi.mock('../components/NeuralLoader', () => ({
  completionPause: () => Promise.resolve(),
  default: ({
    message,
    action,
  }: {
    message?: string;
    action?: React.ReactNode;
  }) => (
    <div data-testid="neural-loader">
      <span>{message}</span>
      {action}
    </div>
  ),
  AuthCompletion: () => null,
}));

vi.mock('recharts', () => ({
  ResponsiveContainer: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
  AreaChart: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
  Area: () => null,
  CartesianGrid: () => null,
  Tooltip: () => null,
  XAxis: () => null,
  YAxis: () => null,
}));

import Welcome from '../components/Welcome';
import Workspace from '../components/Workspace';

describe('VibeGuard Workspace & Welcome Integration', () => {
  const originalApiUrl = process.env.NEXT_PUBLIC_API_URL;
  const fetchMock = vi.fn();

  beforeEach(() => {
    process.env.NEXT_PUBLIC_API_URL = 'http://localhost:8000';
    vi.stubGlobal('fetch', fetchMock);
    fetchMock.mockReset();
    signOutMock.mockClear();
    getSessionMock.mockResolvedValue({
      data: { session: { access_token: 'jwt-test-token' } },
      error: null,
    });
    refreshSessionMock.mockResolvedValue({
      data: { session: { access_token: 'jwt-refreshed-token' } },
      error: null,
    });
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText: vi.fn().mockResolvedValue(undefined) },
    });
  });

  afterEach(() => {
    process.env.NEXT_PUBLIC_API_URL = originalApiUrl;
    vi.unstubAllGlobals();
    localStorage.clear();
  });

  it('renders reduced-motion Welcome cleanly and invokes Supabase Google OAuth', async () => {
    window.matchMedia = vi.fn().mockImplementation((q: string) => ({
      matches: q.includes('reduced-motion'),
      media: q,
      onchange: null,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      addListener: vi.fn(),
      removeListener: vi.fn(),
      dispatchEvent: vi.fn(),
    }));
    signInWithOAuthMock.mockResolvedValue({ data: { url: 'https://accounts.google.com' }, error: null });

    render(<Welcome configured initialError="Previous auth failed" />);
    expect(screen.getByRole('alert')).toHaveTextContent('Previous auth failed');
    const googleBtn = screen.getByRole('button', { name: /Continue with Google/i });
    fireEvent.click(googleBtn);

    await waitFor(() => {
      expect(signInWithOAuthMock).toHaveBeenCalledWith({
        provider: 'google',
        options: { redirectTo: expect.stringContaining('/auth/callback?next=/dashboard') },
      });
    });
  });

  it('runs GitHub scan lifecycle (consent default false, POST /scan, status polling, finding filters, N/A handling, ZIP & pricing guards)', async () => {
    const scanId = '22222222-2222-2222-2222-222222222222';
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      if (url.endsWith('/health')) {
        return new Response(JSON.stringify({ status: 'ok', service: 'vibeguard' }), { status: 200 });
      }
      if (url.includes('/history')) {
        return new Response(
          JSON.stringify({
            items: [
              {
                scan_id: scanId,
                repo_url: 'https://github.com/owner/repo',
                repo_full_name: 'owner/repo',
                status: 'failed',
                trust_score: null,
                provisional_score: null,
                score_availability: 'unavailable',
                risk_level: 'unavailable',
                total_findings: 0,
                is_terminal: true,
                created_at: '2026-11-29T00:00:00Z',
              },
            ],
            limit: 10,
            offset: 0,
            returned_count: 1,
            has_more: false,
            pagination_note: 'ok',
          }),
          { status: 200 }
        );
      }
      if (url.endsWith('/scan') && init?.method === 'POST') {
        const body = JSON.parse(String(init.body));
        expect(body).toEqual({
          repo_url: 'https://github.com/owner/repo',
          allow_external_enrichment: false,
        });
        expect((init.headers as Headers).get('Idempotency-Key')).toBeTruthy();
        return new Response(
          JSON.stringify({
            scan_id: scanId,
            repo_url: 'https://github.com/owner/repo',
            status: 'pending',
            created_at: '2026-11-29T00:00:00Z',
            idempotent_replay: false,
          }),
          { status: 202 }
        );
      }
      if (url.endsWith(`/scan/${scanId}/status`)) {
        return new Response(
          JSON.stringify({
            scan_id: scanId,
            status: 'completed',
            current_stage: 'completed',
            stage_label: 'Scan completed',
            is_terminal: true,
            warnings: [],
            created_at: '2026-11-29T00:00:00Z',
            completed_at: '2026-11-29T00:00:05Z',
          }),
          { status: 200 }
        );
      }
      if (url.endsWith(`/scan/${scanId}`)) {
        return new Response(
          JSON.stringify({
            scan_id: scanId,
            repo_url: 'https://github.com/owner/repo',
            repo_full_name: 'owner/repo',
            status: 'completed',
            trust_score: 72,
            provisional_score: null,
            score_availability: 'complete',
            risk_level: 'moderate_detected_risk',
            total_findings: 2,
            scoring_version: 'vibeguard-v1.0',
            policy_fingerprint: 'fp1234',
            severity_summary: { critical: 1, high: 1, medium: 0, low: 0 },
            score_breakdown: [
              {
                category: 'secrets',
                penalty: 15,
                raw_penalty: 15,
                penalty_cap: 40,
                cap_applied: false,
                finding_count: 1,
              },
            ],
            findings: [
              {
                id: '33333333-3333-3333-3333-333333333333',
                type: 'secret',
                severity: 'high',
                file: 'requirements.txt',
                line: 0,
                title: 'Manifest credential exposure',
                redacted_evidence: 'TOKEN=sk-...REDACTED',
                explanation: 'Token exposed in manifest.',
                potential_impact: 'Unauthorized repository access.',
                recommended_fix: 'Rotate token immediately.',
                verification_steps: ['Revoke old token', 'Re-run scan'],
                confidence_note: 'Verified pattern match',
                fix_prompt: 'Remove hardcoded token from requirements.txt.',
                enrichment_source: 'rule_based',
                enrichment_status: 'fallback',
              },
              {
                id: '44444444-4444-4444-4444-444444444444',
                type: 'fake_package',
                severity: 'critical',
                file: 'package.json',
                line: 12,
                title: 'Hallucinated dependency',
                redacted_evidence: 'bad-pkg-xyz',
                explanation: 'Package does not exist on npm.',
                potential_impact: 'Supply chain hijacking.',
                recommended_fix: 'Remove unverified dependency.',
                verification_steps: ['Verify package registry page'],
                confidence_note: null,
                fix_prompt: 'Remove bad-pkg-xyz from package.json.',
                enrichment_source: 'llm',
                enrichment_status: 'completed',
              },
            ],
            scanner_coverage: {
              package_scanner: 'completed',
              secret_scanner: 'completed',
              code_pattern_scanner: 'completed',
              hidden_threat_scanner: 'completed',
              is_complete: true,
            },
            ai_coverage: {
              provider_name: 'gemini',
              model_name: 'gemini-3.5-flash-lite',
              llm_enabled: true,
              external_consent_granted: false,
              total_findings: 2,
              llm_eligible_findings: 2,
              enriched_via_llm: 1,
              enriched_via_fallback: 1,
              unavailable_count: 0,
              skipped_budget_count: 0,
              cache_hits: 0,
              requests_attempted: 1,
              short_circuited: false,
              cancelled_or_timed_out: false,
              duration_seconds: 0.05,
              warnings: [],
            },
            warnings: [],
            errors: [],
            created_at: '2026-11-29T00:00:00Z',
            completed_at: '2026-11-29T00:00:05Z',
          }),
          { status: 200 }
        );
      }
      return new Response('{}', { status: 404 });
    });

    const onRedirect = vi.fn();
    render(
      <Workspace
        account={{ id: 'user-a', name: 'Alice', image: null }}
        onRedirectHome={onRedirect}
      />
    );

    fireEvent.click(screen.getByRole('button', { name: /^Scan repository$/i }));

    const consentCheckbox = screen.getByRole('checkbox', {
      name: /Allow external Gemini AI enrichment/i,
    }) as HTMLInputElement;
    expect(consentCheckbox.checked).toBe(false);

    fireEvent.change(screen.getByPlaceholderText('https://github.com/owner/repository'), {
      target: { value: 'https://github.com/owner/repo' },
    });

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /Run security scan/i }));
    });

    await waitFor(() => {
      expect(screen.getByText('Manifest credential exposure')).toBeInTheDocument();
    });

    expect(screen.getByText('Hallucinated dependency')).toBeInTheDocument();
    expect(screen.getByText('AI: Gemini LLM')).toBeInTheDocument();
    expect(screen.getAllByText('Rule-based fallback').length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText(/file \/ manifest-wide, line 0/i)).toBeInTheDocument();

    // Expand second finding to verify manifest credential fields and copy prompt.
    fireEvent.click(screen.getByText('Manifest credential exposure'));
    expect(screen.getByText('TOKEN=sk-...REDACTED')).toBeInTheDocument();
    expect(screen.getByText('Unauthorized repository access.')).toBeInTheDocument();
    expect(screen.getByText('Rotate token immediately.')).toBeInTheDocument();
    expect(screen.getByText('Revoke old token')).toBeInTheDocument();

    // Severity filter narrows displayed list to critical only.
    fireEvent.change(screen.getByLabelText('Filter severity'), {
      target: { value: 'critical' },
    });
    expect(screen.getByText('Hallucinated dependency')).toBeInTheDocument();
    expect(screen.queryByText('Manifest credential exposure')).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Copy prompt/i }));
    await waitFor(() => {
      expect(navigator.clipboard.writeText).toHaveBeenCalledWith(
        'Remove bad-pkg-xyz from package.json.'
      );
    });

    expect(localStorage.getItem('vibeguard-history-v2:user-a')).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: /^Scan history$/i }));
    await waitFor(() => {
      expect(screen.getByText('owner/repo')).toBeInTheDocument();
    });
    expect(screen.getAllByText('N/A').length).toBeGreaterThanOrEqual(1);

    fireEvent.click(screen.getByRole('button', { name: /^Scan repository$/i }));
    fireEvent.click(screen.getByRole('button', { name: /^Optimize ZIP$/i }));
    expect(screen.getByText(/Server-side ZIP scanning is currently disabled/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /^Pricing$/i }));
    expect(
      screen.getByRole('button', { name: /Checkout disabled \(preview only\)/i })
    ).toBeDisabled();
  });

  it('supports Code Playground validation and ephemeral submission and isolates account switch', async () => {
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      if (url.endsWith('/health')) {
        return new Response(JSON.stringify({ status: 'ok' }), { status: 200 });
      }
      if (url.includes('/history')) {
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
      }
      if (url.endsWith('/playground')) {
        const body = JSON.parse(String(init?.body));
        expect(body.language).toBe('python');
        expect(body.filename).toBe('app.py');
        return new Response(
          JSON.stringify({
            language: 'python',
            filename: 'app.py',
            is_repository_complete: false,
            persisted: false,
            applicable_scanners: ['secret_scanner', 'code_pattern_scanner'],
            unavailable_scanners: ['package_scanner'],
            trust_score: null,
            provisional_score: 68,
            score_availability: 'provisional',
            risk_level: 'moderate_detected_risk',
            scoring_version: 'vibeguard-v1.0',
            policy_fingerprint: 'fp1',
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
            disclaimers: ['Not persisted'],
          }),
          { status: 200 }
        );
      }
      return new Response('{}', { status: 404 });
    });

    const { rerender } = render(
      <Workspace account={{ id: 'user-1', name: 'One', image: null }} />
    );

    fireEvent.click(screen.getByRole('button', { name: /^Code playground$/i }));
    const textarea = screen.getByLabelText(/Snippet source/i);

    fireEvent.change(textarea, { target: { value: 'a'.repeat(17000) } });
    expect(screen.getByText(/exceeds the 16 KB/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Analyze snippet/i })).toBeDisabled();

    fireEvent.click(screen.getByRole('button', { name: /Load sample snippet/i }));
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /Analyze snippet/i }));
    });

    await waitFor(() => {
      expect(screen.getByText(/Ephemeral Playground result/i)).toBeInTheDocument();
    });
    expect(screen.getByText(/PROVISIONAL · Moderate detected risk/i)).toBeInTheDocument();

    rerender(<Workspace account={{ id: 'user-2', name: 'Two', image: null }} />);
    await waitFor(() => {
      expect(screen.getByText(/github\.com\/vibeguard\/vibebench-demo/i)).toBeInTheDocument();
    });
  });

  it('allows stopping active scan tracking without losing recovery scan ID notice', async () => {
    const scanId = '55555555-5555-5555-5555-555555555555';
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      if (url.endsWith('/health')) {
        return new Response(JSON.stringify({ status: 'ok' }), { status: 200 });
      }
      if (url.includes('/history')) {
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
      }
      if (url.endsWith('/scan') && init?.method === 'POST') {
        return new Response(
          JSON.stringify({
            scan_id: scanId,
            repo_url: 'https://github.com/owner/repo',
            status: 'pending',
            created_at: '2026-11-29T00:00:00Z',
            idempotent_replay: false,
          }),
          { status: 202 }
        );
      }
      if (url.endsWith(`/scan/${scanId}/status`)) {
        return new Response(
          JSON.stringify({
            scan_id: scanId,
            status: 'scanning',
            current_stage: 'scanning',
            stage_label: 'Running scanners',
            is_terminal: false,
            warnings: [],
            created_at: '2026-11-29T00:00:00Z',
          }),
          { status: 200 }
        );
      }
      return new Response('{}', { status: 404 });
    });

    render(<Workspace account={{ id: 'user-stop', name: 'StopTest', image: null }} />);
    fireEvent.click(screen.getByRole('button', { name: /^Scan repository$/i }));
    fireEvent.change(screen.getByPlaceholderText('https://github.com/owner/repository'), {
      target: { value: 'https://github.com/owner/repo' },
    });

    fireEvent.click(screen.getByRole('button', { name: /Run security scan/i }));

    await waitFor(() => {
      expect(screen.getAllByRole('button', { name: /Stop tracking/i }).length).toBeGreaterThanOrEqual(1);
    });

    fireEvent.click(screen.getAllByRole('button', { name: /Stop tracking/i })[0]);
    await waitFor(() => {
      expect(screen.getByText(new RegExp(`Stopped live browser tracking for scan ${scanId}`))).toBeInTheDocument();
    });
  });
});
