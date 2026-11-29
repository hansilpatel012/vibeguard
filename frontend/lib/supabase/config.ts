export interface SupabasePublicConfig {
  url: string;
  publishableKey: string;
}

export function getSupabaseConfig(): SupabasePublicConfig | null {
  const url = process.env.NEXT_PUBLIC_SUPABASE_URL?.trim().replace(/\/+$/, '');
  const publishableKey = (
    process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY ||
    process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY
  )?.trim();

  if (!url || !publishableKey) {
    return null;
  }

  return { url, publishableKey };
}

export function getApiBaseUrl(): string | null {
  const raw = process.env.NEXT_PUBLIC_API_URL?.trim().replace(/\/+$/, '');
  if (!raw) {
    return null;
  }
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return null;
    }
    return parsed.origin + parsed.pathname.replace(/\/+$/, '');
  } catch {
    return null;
  }
}

export function sanitizeRedirectPath(nextParam: string | null): string {
  if (!nextParam) {
    return '/dashboard';
  }
  const trimmed = nextParam.trim();
  if (!trimmed.startsWith('/') || trimmed.startsWith('//') || trimmed.startsWith('/\\')) {
    return '/dashboard';
  }
  if (/[\x00-\x1f\x7f\\]/.test(trimmed) || trimmed.includes('://')) {
    return '/dashboard';
  }
  try {
    const resolved = new URL(trimmed, 'https://vibeguard.local');
    if (resolved.origin !== 'https://vibeguard.local' || !resolved.pathname.startsWith('/')) {
      return '/dashboard';
    }
    return `${resolved.pathname}${resolved.search}`;
  } catch {
    return '/dashboard';
  }
}
