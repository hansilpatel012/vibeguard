'use client';

import { useState, useEffect, useRef, Component, type ReactNode } from 'react';
import dynamic from 'next/dynamic';
import NeuralLoader from './NeuralLoader';
import { createBrowserSupabaseClient } from '../lib/supabase/client';
import { ShieldCheck, ArrowRight, ScanSearch, ChartNoAxesColumn, Copy, Lock, ChevronsRight } from 'lucide-react';

const OnboardingArt = dynamic(() => import('./OnboardingArt'), {
  ssr: false,
  loading: () => <Lock size={120} />,
});

class ShieldFallback extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  render() {
    return this.state.failed ? <ShieldCheck size={150} /> : this.props.children;
  }
}

const steps = [
  {
    tag: 'WELCOME / 01',
    title: 'Secure your digital space.',
    body: 'VibeGuard reviews AI-generated code without executing it. A scan is not a guarantee of safety.',
    icon: ShieldCheck,
  },
  {
    tag: 'REPOSITORY SCANNING / 02',
    title: 'Scan with confidence.',
    body: 'Paste a public GitHub URL, run static Code Playground snippets, or prepare local ZIPs safely before exploring reports.',
    icon: ScanSearch,
  },
  {
    tag: 'SECURITY INTELLIGENCE / 03',
    title: 'Know your trust score.',
    body: 'Inspect authoritative trust scores, coverage badges, and prioritized findings including leaked secrets and suspicious packages.',
    icon: ChartNoAxesColumn,
  },
  {
    tag: 'REMEDIATION / 04',
    title: 'Find it. Fix it.',
    body: 'Copy redacted fix prompts into your coding assistant without leaking secrets, export JSON or PDF reports, and review persistent history.',
    icon: Copy,
  },
  {
    tag: 'SECURE ACCESS / 05',
    title: 'Your workspace awaits.',
    body: 'Sign in with Google via Supabase Auth to enter your VibeGuard workspace. Pricing is an illustrative preview only.',
    icon: Lock,
  },
];

export default function Welcome({
  configured = false,
  tutorialOnly = false,
  initialError = '',
  onClose,
}: {
  configured?: boolean;
  tutorialOnly?: boolean;
  initialError?: string;
  onClose?: () => void;
}) {
  const [step, setStep] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(initialError);
  const [motion, setMotion] = useState(false);
  const stage = useRef<HTMLElement>(null);
  const touch = useRef(0);
  const last = steps.length - 1;

  useEffect(() => {
    setError(initialError);
  }, [initialError]);

  useEffect(() => {
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    const update = () => setMotion(!mq.matches);
    update();
    mq.addEventListener('change', update);
    if (!tutorialOnly) {
      try {
        if (localStorage.getItem('vg-onboarding-v6') === 'done' || initialError) {
          setStep(last);
        }
      } catch {
        if (initialError) {
          setStep(last);
        }
      }
    }
    return () => mq.removeEventListener('change', update);
  }, [tutorialOnly, last, initialError]);

  function go(n: number) {
    setStep(Math.max(0, Math.min(last, n)));
  }

  useEffect(() => {
    const el = stage.current;
    if (!el) return;
    let total = 0;
    let lockedUntil = 0;
    let lastEvent = 0;
    const wheel = (e: WheelEvent) => {
      if (e.ctrlKey) return;
      e.preventDefault();
      const now = performance.now();
      if (now - lastEvent > 180) total = 0;
      lastEvent = now;
      if (now < lockedUntil) return;
      total +=
        (Math.abs(e.deltaX) > Math.abs(e.deltaY) ? e.deltaX : e.deltaY) *
        (e.deltaMode === 1 ? 16 : e.deltaMode === 2 ? 400 : 1);
      if (Math.abs(total) < 35) return;
      const direction = Math.sign(total);
      setStep((n) => Math.max(0, Math.min(last, n + direction)));
      total = 0;
      lockedUntil = now + 700;
    };
    el.addEventListener('wheel', wheel, { passive: false });
    return () => el.removeEventListener('wheel', wheel);
  }, [last]);

  useEffect(() => {
    if (step === last && !tutorialOnly) {
      try {
        localStorage.setItem('vg-onboarding-v6', 'done');
      } catch {}
    }
  }, [step, last, tutorialOnly]);

  function finish() {
    if (tutorialOnly) {
      onClose?.();
      return;
    }
    try {
      localStorage.setItem('vg-onboarding-v6', 'done');
    } catch {}
    go(last);
  }

  async function login() {
    setBusy(true);
    setError('');
    try {
      const supabase = createBrowserSupabaseClient();
      if (!supabase) {
        setError('Supabase sign-in is not configured in this environment.');
        setBusy(false);
        return;
      }

      sessionStorage.setItem('vg-auth-pending', '1');
      const siteOrigin =
        process.env.NEXT_PUBLIC_SITE_URL?.trim().replace(/\/+$/, '') || window.location.origin;

      const { data, error: oauthError } = await supabase.auth.signInWithOAuth({
        provider: 'google',
        options: {
          redirectTo: `${siteOrigin}/auth/callback?next=/dashboard`,
        },
      });

      if (oauthError) {
        throw oauthError;
      }
      if (data?.url && typeof window !== 'undefined' && data.url !== window.location.href) {
        // Supabase SDK normally initiates navigation; explicit fallback handles mocked/deferred flows safely.
      }
    } catch {
      try {
        sessionStorage.removeItem('vg-auth-pending');
      } catch {}
      setError('Unable to start Google sign-in via Supabase Auth. Please retry.');
      setBusy(false);
    }
  }

  return (
    <main className="cinema-shell">
      {busy && <NeuralLoader message="CONNECTING TO GOOGLE" />}
      <header className="cinema-header">
        <div className="welcome-brand">
          <ShieldCheck size={32} /> Vibe<span>Guard</span>
        </div>
        <button className="ghost" onClick={finish}>
          {tutorialOnly ? 'Close manual' : 'Skip to sign-in'} <ChevronsRight size={16} />
        </button>
      </header>
      <section ref={stage} className="cinema-stage individual-stage">
        <div
          className="coverflow-track"
          tabIndex={0}
          aria-label="Tutorial slides. Scroll or use arrow keys."
          onTouchStart={(e) => {
            touch.current = e.touches[0].clientX;
          }}
          onTouchEnd={(e) => {
            const d = touch.current - e.changedTouches[0].clientX;
            if (Math.abs(d) > 35) go(step + Math.sign(d));
          }}
          onKeyDown={(e) => {
            if (['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown'].includes(e.key)) {
              e.preventDefault();
              go(step + (['ArrowRight', 'ArrowDown'].includes(e.key) ? 1 : -1));
            }
          }}
        >
          {steps.map((current, i) => {
            const Icon = current.icon;
            const d = i - step;
            return (
              <article
                key={current.tag}
                aria-hidden={d !== 0}
                className="individual-slide coverflow-card"
                style={{
                  transform: `translate(-50%,-50%) translateX(${d * 65}%) translateZ(${d === 0 ? 0 : -100 * Math.abs(d)}px) rotateY(${d === 0 ? 0 : d > 0 ? -12 : 12}deg) scale(${d === 0 ? 1 : 0.84})`,
                  zIndex: 10 - Math.abs(d),
                  opacity: Math.abs(d) > 1 ? 0 : d === 0 ? 1 : 0.7,
                  filter: d === 0 ? 'none' : 'brightness(.7)',
                }}
              >
                <div className="individual-art" aria-hidden="true">
                  <div className="individual-halo" />
                  <div className="individual-platform" />
                  <div className="individual-model">
                    {motion && step === i ? (
                      <ShieldFallback>
                        <OnboardingArt kind={i} />
                      </ShieldFallback>
                    ) : (
                      <Icon size={120} />
                    )}
                  </div>
                </div>
                <p className="welcome-kicker">{current.tag}</p>
                <h1>{current.title}</h1>
                <p className="cinema-description">
                  {tutorialOnly && i === last
                    ? 'You are ready to return to your security workspace.'
                    : current.body}
                </p>
              </article>
            );
          })}
        </div>
        <div className="individual-controls">
          <div className="cinema-dots" aria-label={`Slide ${step + 1} of ${steps.length}`}>
            {steps.map((s, i) => (
              <span key={s.tag} className={step === i ? 'selected' : ''} />
            ))}
          </div>
          {step === last ? (
            <div className="cinema-login">
              {tutorialOnly ? (
                <button className="primary wide" onClick={finish}>
                  Return to workspace <ArrowRight size={18} />
                </button>
              ) : (
                <>
                  <button
                    className="google-button"
                    disabled={!configured || busy}
                    onClick={login}
                  >
                    <span className="google-g">G</span>
                    {busy ? 'Connecting…' : 'Continue with Google'}
                  </button>
                  {!configured && (
                    <p role="status">
                      Google sign-in requires Supabase public URL and publishable key configuration.
                    </p>
                  )}
                  {error && <p role="alert">{error}</p>}
                </>
              )}
              <button className="ghost" onClick={() => go(0)}>
                Replay tutorial
              </button>
            </div>
          ) : (
            <div className="cinema-scroll-status">
              <span>
                0{step + 1} / 0{steps.length}
              </span>
              <span>
                Scroll to explore <ArrowRight size={18} />
              </span>
            </div>
          )}
          <p className="cinema-hint">Mouse wheel ↓ / ↑ · Trackpad or touch ← / →</p>
        </div>
      </section>
      <footer className="welcome-footer">
        <Lock size={14} /> Google &amp; Supabase handle your credentials. VibeGuard never asks for your Gmail password.
      </footer>
    </main>
  );
}
