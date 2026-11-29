import { NextResponse } from 'next/server';
import { sanitizeRedirectPath } from '../../../lib/supabase/config';
import { createServerSupabaseClient } from '../../../lib/supabase/server';

export async function GET(request: Request) {
  const requestUrl = new URL(request.url);
  const configuredOrigin = process.env.NEXT_PUBLIC_SITE_URL?.trim().replace(/\/+$/, '');
  const baseOrigin = configuredOrigin || requestUrl.origin;

  const oauthError = requestUrl.searchParams.get('error');
  if (oauthError) {
    return NextResponse.redirect(new URL('/?auth_error=oauth_cancelled', baseOrigin));
  }

  const code = requestUrl.searchParams.get('code');
  if (!code) {
    return NextResponse.redirect(new URL('/?auth_error=missing_code', baseOrigin));
  }

  const supabase = await createServerSupabaseClient();
  if (!supabase) {
    return NextResponse.redirect(new URL('/?auth_error=not_configured', baseOrigin));
  }

  const { error } = await supabase.auth.exchangeCodeForSession(code);
  if (error) {
    return NextResponse.redirect(new URL('/?auth_error=exchange_failed', baseOrigin));
  }

  const safeNext = sanitizeRedirectPath(requestUrl.searchParams.get('next'));
  return NextResponse.redirect(new URL(safeNext, baseOrigin));
}
