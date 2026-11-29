import { beforeEach, describe, expect, it, vi } from 'vitest';

const {
  redirectMock,
  mockGetUser,
  mockExchangeCode,
  mockConfig,
} = vi.hoisted(() => ({
  redirectMock: vi.fn((target: string) => {
    throw new Error(`NEXT_REDIRECT:${target}`);
  }),
  mockGetUser: vi.fn(),
  mockExchangeCode: vi.fn(),
  mockConfig: { value: { url: 'https://proj.supabase.co', publishableKey: 'sb_publishable_test' } as { url: string; publishableKey: string } | null },
}));

vi.mock('next/navigation', () => ({
  redirect: redirectMock,
}));

vi.mock('../components/Welcome', () => ({
  default: ({ configured, initialError }: { configured?: boolean; initialError?: string }) => (
    <div data-testid="welcome-stub" data-configured={String(configured)}>
      {initialError}
    </div>
  ),
}));

vi.mock('../components/Workspace', () => ({
  default: ({ account }: { account: { id: string; name: string } }) => (
    <div data-testid="workspace-stub">{account.id}:{account.name}</div>
  ),
}));

vi.mock('../components/NeuralLoader', () => ({
  AuthCompletion: () => null,
}));

vi.mock('../lib/supabase/config', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/supabase/config')>();
  return {
    ...actual,
    getSupabaseConfig: () => mockConfig.value,
    getApiBaseUrl: () => 'http://localhost:8000',
  };
});

vi.mock('../lib/supabase/server', () => ({
  createServerSupabaseClient: async () =>
    mockConfig.value
      ? {
          auth: {
            getUser: mockGetUser,
            exchangeCodeForSession: mockExchangeCode,
          },
        }
      : null,
}));

import { GET as authCallbackGet } from '../app/auth/callback/route';
import { sanitizeRedirectPath } from '../lib/supabase/config';
import HomePage from '../app/page';
import DashboardPage from '../app/dashboard/page';

describe('Supabase Auth & Open Redirect Guards', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockConfig.value = { url: 'https://proj.supabase.co', publishableKey: 'sb_publishable_test' };
  });

  it('rejects unsafe external redirect targets and preserves safe internal paths', () => {
    expect(sanitizeRedirectPath(null)).toBe('/dashboard');
    expect(sanitizeRedirectPath('https://evil.example.com/steal')).toBe('/dashboard');
    expect(sanitizeRedirectPath('//evil.example.com')).toBe('/dashboard');
    expect(sanitizeRedirectPath('/\\evil.example.com')).toBe('/dashboard');
    expect(sanitizeRedirectPath('javascript:alert(1)')).toBe('/dashboard');
    expect(sanitizeRedirectPath('/dashboard?tab=scan')).toBe('/dashboard?tab=scan');
  });

  it('exchanges valid OAuth code and blocks external next redirect in callback', async () => {
    mockExchangeCode.mockResolvedValue({ error: null });
    const req = new Request(
      'http://localhost:3004/auth/callback?code=auth-code-123&next=https://evil.example.com'
    );
    const res = await authCallbackGet(req);
    expect(mockExchangeCode).toHaveBeenCalledWith('auth-code-123');
    expect(res.status).toBe(307);
    expect(res.headers.get('location')).toBe('http://localhost:3004/dashboard');
  });

  it('redirects cleanly with safe error when OAuth callback fails or cancels', async () => {
    const cancelled = await authCallbackGet(
      new Request('http://localhost:3004/auth/callback?error=access_denied')
    );
    expect(cancelled.headers.get('location')).toBe('http://localhost:3004/?auth_error=oauth_cancelled');

    mockExchangeCode.mockResolvedValue({ error: new Error('bad code') });
    const badExchange = await authCallbackGet(
      new Request('http://localhost:3004/auth/callback?code=bad')
    );
    expect(badExchange.headers.get('location')).toBe('http://localhost:3004/?auth_error=exchange_failed');
  });

  it('protects /dashboard route for unauthenticated or expired sessions and redirects signed-in users from /', async () => {
    mockGetUser.mockResolvedValue({ data: { user: null }, error: new Error('expired') });
    await expect(DashboardPage()).rejects.toThrow('NEXT_REDIRECT:/');

    mockGetUser.mockResolvedValue({
      data: {
        user: {
          id: '11111111-1111-1111-1111-111111111111',
          email: 'dev@example.com',
          user_metadata: { full_name: 'Dev User' },
        },
      },
      error: null,
    });
    await expect(HomePage({ searchParams: Promise.resolve({}) })).rejects.toThrow(
      'NEXT_REDIRECT:/dashboard'
    );
    const dashboardElement = await DashboardPage();
    expect(dashboardElement).toBeTruthy();
  });
});
