import { redirect } from 'next/navigation';
import { AuthCompletion } from '../../components/NeuralLoader';
import Workspace from '../../components/Workspace';
import { getSupabaseConfig } from '../../lib/supabase/config';
import { createServerSupabaseClient } from '../../lib/supabase/server';

export const dynamic = 'force-dynamic';

export default async function Dashboard() {
  if (!getSupabaseConfig()) {
    redirect('/');
  }

  const supabase = await createServerSupabaseClient();
  if (!supabase) {
    redirect('/');
  }

  const {
    data: { user },
    error,
  } = await supabase.auth.getUser();

  if (error || !user) {
    redirect('/');
  }

  const metadata = user.user_metadata || {};
  const displayName =
    (typeof metadata.full_name === 'string' && metadata.full_name.trim()) ||
    (typeof metadata.name === 'string' && metadata.name.trim()) ||
    user.email ||
    'VibeGuard user';
  const avatarUrl =
    (typeof metadata.avatar_url === 'string' && metadata.avatar_url.trim()) ||
    (typeof metadata.picture === 'string' && metadata.picture.trim()) ||
    null;

  return (
    <>
      <AuthCompletion />
      <Workspace
        account={{
          id: user.id,
          name: displayName,
          email: user.email || null,
          image: avatarUrl,
        }}
      />
    </>
  );
}
