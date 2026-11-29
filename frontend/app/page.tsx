import { redirect } from 'next/navigation';
import Welcome from '../components/Welcome';
import { getSupabaseConfig } from '../lib/supabase/config';
import { createServerSupabaseClient } from '../lib/supabase/server';

export const dynamic = 'force-dynamic';

const AUTH_ERROR_MESSAGES: Record<string, string> = {
  oauth_cancelled: 'Google sign-in was cancelled or denied. Please try again.',
  missing_code: 'Authentication callback did not include an authorization code.',
  not_configured: 'Supabase authentication is not configured yet.',
  exchange_failed: 'Could not complete sign-in session exchange. Please retry.',
  session_expired: 'Your session expired. Please sign in again.',
};

export default async function Home({
  searchParams,
}: {
  searchParams: Promise<{ auth_error?: string }>;
}) {
  const configured = Boolean(getSupabaseConfig());
  const supabase = await createServerSupabaseClient();

  if (configured && supabase) {
    const {
      data: { user },
      error,
    } = await supabase.auth.getUser();
    if (!error && user) {
      redirect('/dashboard');
    }
  }

  const resolvedParams = await searchParams;
  const authError = resolvedParams?.auth_error
    ? AUTH_ERROR_MESSAGES[resolvedParams.auth_error] || 'Authentication could not be completed. Please retry.'
    : '';

  return <Welcome configured={configured} initialError={authError} />;
}
