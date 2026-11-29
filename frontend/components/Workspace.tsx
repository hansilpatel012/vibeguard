'use client';

import { motion, AnimatePresence, MotionConfig, useReducedMotion } from 'framer-motion';
import NeuralLoader, { completionPause } from './NeuralLoader';
import Welcome from './Welcome';
import ZipUpload from './ZipUpload';
import PlaygroundPanel from './PlaygroundPanel';
import { ignoreTemplate } from '../lib/zip';
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import dynamic from 'next/dynamic';
import {
  Shield,
  ShieldCheck,
  ScanSearch,
  LayoutDashboard,
  History,
  Code2,
  CreditCard,
  ArrowRight,
  ArrowUpRight,
  Check,
  Copy,
  Download,
  AlertTriangle,
  LoaderCircle,
  Lock,
  Activity,
  FileCode,
  Search,
  RefreshCw,
  ChevronRight,
  CheckCircle2,
  Info,
  Zap,
  Github,
  ShieldAlert,
} from 'lucide-react';
import { AreaChart, Area, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import {
  demoReport,
  formatRiskLevel,
  getDisplayScore,
  reportFromPlayground,
  reportFromScan,
  severityRank,
} from '../lib/data';
import {
  ApiError,
  createVibeGuardApiClient,
  generateIdempotencyKey,
  isValidUuid,
} from '../lib/api';
import { getApiBaseUrl } from '../lib/supabase/config';
import { createBrowserSupabaseClient } from '../lib/supabase/client';
import type {
  Finding,
  PlaygroundScanRequest,
  ScanHistoryItem,
  ScannerModuleStatus,
  WorkspaceReport,
} from '../lib/types';

const Shield3D = dynamic(() => import('./Shield3D'), {
  ssr: false,
  loading: () => (
    <div className="shield-fallback">
      <ShieldCheck size={145} />
    </div>
  ),
});

export type Page = 'home' | 'scan' | 'playground' | 'report' | 'history' | 'pricing';

const nav: [Page, string, typeof Shield][] = [
  ['home', 'Overview', Shield],
  ['scan', 'Scan repository', ScanSearch],
  ['playground', 'Code playground', Code2],
  ['report', 'Security report', LayoutDashboard],
  ['history', 'Scan history', History],
  ['pricing', 'Pricing', CreditCard],
];

const POLL_INTERVAL_MS = 2500;
const HISTORY_PAGE_SIZE = 10;

function sleepWithAbort(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) {
      reject(new DOMException('Polling aborted', 'AbortError'));
      return;
    }
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(new DOMException('Polling aborted', 'AbortError'));
    };
    signal.addEventListener('abort', onAbort, { once: true });
  });
}

function getScannerChipClass(status: ScannerModuleStatus): string {
  if (status === 'completed') return 'status-chip ok';
  if (status === 'skipped' || status === 'unavailable') return 'status-chip warn';
  return 'status-chip bad';
}

function formatEnrichmentBadge(f: Finding): { text: string; tone: string } {
  if (f.enrichment_source === 'llm' && f.enrichment_status === 'completed') {
    return { text: 'AI: Gemini LLM', tone: 'status-chip ok' };
  }
  if (f.enrichment_source === 'rule_based' && f.enrichment_status === 'fallback') {
    return { text: 'Rule-based fallback', tone: 'status-chip warn' };
  }
  if (f.enrichment_source === 'rule_based') {
    return { text: 'Rule-based', tone: 'status-chip' };
  }
  if (f.enrichment_status === 'unavailable') {
    return { text: 'AI unavailable', tone: 'status-chip bad' };
  }
  return { text: 'Standard finding', tone: 'status-chip' };
}

function getHistoryNumericScore(item: ScanHistoryItem): number | null {
  if (item.score_availability === 'complete' && typeof item.trust_score === 'number') {
    return item.trust_score;
  }
  if (item.score_availability === 'provisional' && typeof item.provisional_score === 'number') {
    return item.provisional_score;
  }
  return null;
}

export interface WorkspaceAccount {
  id: string;
  name: string;
  email?: string | null;
  image: string | null;
}

export default function Workspace({
  account,
  onRedirectHome,
}: {
  account: WorkspaceAccount;
  onRedirectHome?: () => void;
}) {
  const apiBaseUrl = getApiBaseUrl();
  const apiConfigured = Boolean(apiBaseUrl);
  const supabase = useMemo(() => createBrowserSupabaseClient(), []);

  const redirectHome = useCallback(() => {
    if (onRedirectHome) {
      onRedirectHome();
      return;
    }
    if (typeof window !== 'undefined') {
      window.location.assign('/');
    }
  }, [onRedirectHome]);

  const [manual, setManual] = useState(false);
  const [source, setSource] = useState<'github' | 'zip'>('github');
  const [page, setPage] = useState<Page>('home');
  const [direction, setDirection] = useState(1);
  const reduced = useReducedMotion();

  const [current, setCurrent] = useState<WorkspaceReport>(demoReport);
  const [url, setUrl] = useState('');
  const [resumeScanId, setResumeScanId] = useState('');
  const [allowExternalEnrichment, setAllowExternalEnrichment] = useState(false);

  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  const [error, setError] = useState('');
  const [statusMessage, setStatusMessage] = useState('');
  const [activePollScanId, setActivePollScanId] = useState<string | null>(null);
  const [pollWarnings, setPollWarnings] = useState<string[]>([]);
  const [trackingNotice, setTrackingNotice] = useState('');

  const [apiHealthStatus, setApiHealthStatus] = useState<'checking' | 'online' | 'offline' | 'demo'>(
    apiConfigured ? 'checking' : 'demo'
  );

  const [historyItems, setHistoryItems] = useState<ScanHistoryItem[]>([]);
  const [historyOffset, setHistoryOffset] = useState(0);
  const [historyHasMore, setHistoryHasMore] = useState(false);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [historyError, setHistoryError] = useState('');

  const [severity, setSeverity] = useState('all');
  const [query, setQuery] = useState('');
  const [expanded, setExpanded] = useState<number[]>([0]);
  const [copied, setCopied] = useState('');
  const [paymentMsg, setPaymentMsg] = useState('');

  const pollAbortRef = useRef<AbortController | null>(null);
  const idempotencyRef = useRef<{ signature: string; key: string } | null>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      pollAbortRef.current?.abort();
    };
  }, []);

  const api = useMemo(
    () =>
      createVibeGuardApiClient({
        async getAccessToken() {
          if (!supabase) return null;
          const { data } = await supabase.auth.getSession();
          return data.session?.access_token ?? null;
        },
        async refreshSession() {
          if (!supabase) return null;
          const { data, error: refreshError } = await supabase.auth.refreshSession();
          if (refreshError) return null;
          return data.session?.access_token ?? null;
        },
        onAuthExpired() {
          pollAbortRef.current?.abort();
          if (!mountedRef.current) return;
          setBusy(false);
          setActivePollScanId(null);
          setError('Your authentication session expired. Please sign in with Google again.');
        },
      }),
    [supabase]
  );

  const loadHistory = useCallback(
    async (offsetToLoad = 0) => {
      if (!apiConfigured) {
        setHistoryItems([]);
        setHistoryHasMore(false);
        return;
      }
      setHistoryLoading(true);
      setHistoryError('');
      try {
        const res = await api.getHistory(HISTORY_PAGE_SIZE, offsetToLoad);
        if (!mountedRef.current) return;
        setHistoryItems(res.items);
        setHistoryOffset(res.offset);
        setHistoryHasMore(res.has_more);
      } catch (e) {
        if (!mountedRef.current) return;
        setHistoryError(e instanceof Error ? e.message : 'Unable to load scan history.');
      } finally {
        if (mountedRef.current) {
          setHistoryLoading(false);
        }
      }
    },
    [api, apiConfigured]
  );

  // Isolate user state whenever account identity changes.
  useEffect(() => {
    pollAbortRef.current?.abort();
    pollAbortRef.current = null;
    idempotencyRef.current = null;
    setCurrent(demoReport);
    setHistoryItems([]);
    setHistoryOffset(0);
    setHistoryHasMore(false);
    setHistoryError('');
    setActivePollScanId(null);
    setPollWarnings([]);
    setTrackingNotice('');
    setError('');
    setBusy(false);
    setDone(false);
    setAllowExternalEnrichment(false);
    setUrl('');
    setResumeScanId('');

    if (apiConfigured) {
      void api
        .checkHealth()
        .then(() => {
          if (mountedRef.current) setApiHealthStatus('online');
        })
        .catch(() => {
          if (mountedRef.current) setApiHealthStatus('offline');
        });
      void loadHistory(0);
    } else {
      setApiHealthStatus('demo');
    }
  }, [account.id, api, apiConfigured, loadHistory]);

  function navigate(p: Page) {
    setDirection(nav.findIndex((x) => x[0] === p) >= nav.findIndex((x) => x[0] === page) ? 1 : -1);
    setPage(p);
    setError('');
    if (p === 'history' && apiConfigured) {
      void loadHistory(historyOffset);
    }
    if (typeof window !== 'undefined' && typeof window.scrollTo === 'function') {
      window.scrollTo({ top: 0, behavior: 'smooth' });
    }
  }

  async function handleSignOut() {
    pollAbortRef.current?.abort();
    idempotencyRef.current = null;
    setHistoryItems([]);
    setCurrent(demoReport);
    setActivePollScanId(null);
    setError('');
    try {
      sessionStorage.removeItem('vg-auth-pending');
    } catch {}
    if (supabase) {
      await supabase.auth.signOut();
    }
    redirectHome();
  }

  async function runDemo() {
    setBusy(true);
    setStatusMessage('Preparing sample report…');
    setDone(true);
    await completionPause();
    if (!mountedRef.current) return;
    setDone(false);
    setBusy(false);
    setStatusMessage('');
    setCurrent({ ...demoReport, createdAt: new Date().toISOString() });
    setExpanded([0]);
    navigate('report');
  }

  const pollScanUntilTerminal = useCallback(
    async (scanId: string) => {
      pollAbortRef.current?.abort();
      const controller = new AbortController();
      pollAbortRef.current = controller;

      setBusy(true);
      setDone(false);
      setError('');
      setTrackingNotice('');
      setActivePollScanId(scanId);
      setStatusMessage('Queued repository scan…');

      try {
        while (!controller.signal.aborted) {
          const st = await api.getScanStatus(scanId, controller.signal);
          if (controller.signal.aborted || !mountedRef.current) return;

          setPollWarnings(st.warnings);
          setStatusMessage(st.stage_label || `Stage: ${st.status}`);

          if (st.is_terminal) {
            const reportOrStatus = await api.getScanReportOrStatus(scanId, controller.signal);
            if (controller.signal.aborted || !mountedRef.current) return;

            if (reportOrStatus.ready) {
              setDone(true);
              setStatusMessage(
                reportOrStatus.report.status === 'failed'
                  ? 'Scan finished with errors'
                  : 'Security report ready'
              );
              await completionPause();
              if (controller.signal.aborted || !mountedRef.current) return;
              setDone(false);
              setBusy(false);
              setActivePollScanId(null);
              setStatusMessage('');
              setCurrent(reportFromScan(reportOrStatus.report));
              setExpanded([0]);
              void loadHistory(0);
              navigate('report');
              return;
            }
          }

          await sleepWithAbort(POLL_INTERVAL_MS, controller.signal);
        }
      } catch (e) {
        if (e instanceof Error && e.name === 'AbortError') {
          return;
        }
        if (!mountedRef.current) return;
        setBusy(false);
        setDone(false);
        setActivePollScanId(null);
        setStatusMessage('');
        setError(e instanceof Error ? e.message : 'Unable to track scan status.');
      }
    },
    [api, loadHistory]
  );

  function stopTracking() {
    const scanId = activePollScanId;
    pollAbortRef.current?.abort();
    pollAbortRef.current = null;
    setBusy(false);
    setDone(false);
    setActivePollScanId(null);
    setStatusMessage('');
    if (scanId) {
      setTrackingNotice(
        `Stopped live browser tracking for scan ${scanId}. The job continues running on the server and can be opened later from Scan history or resumed by Scan ID.`
      );
      setResumeScanId(scanId);
    }
  }

  async function scanRepo(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setTrackingNotice('');

    let parsed: URL;
    try {
      parsed = new URL(url.trim());
      if (
        parsed.protocol !== 'https:' ||
        parsed.hostname.toLowerCase() !== 'github.com' ||
        parsed.pathname.split('/').filter(Boolean).length < 2
      ) {
        throw new Error(
          'Use a public GitHub repository URL, e.g. https://github.com/owner/repo'
        );
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Enter a valid GitHub repository URL.');
      return;
    }

    if (!apiConfigured) {
      setError(
        'Live scanning requires NEXT_PUBLIC_API_URL connected to VibeGuard FastAPI. Or use "Try sample scan".'
      );
      return;
    }

    const normalizedUrl = parsed.toString().replace(/\/+$/, '');
    const signature = `${normalizedUrl}|${allowExternalEnrichment}`;
    if (!idempotencyRef.current || idempotencyRef.current.signature !== signature) {
      idempotencyRef.current = {
        signature,
        key: generateIdempotencyKey('scan'),
      };
    }

    setBusy(true);
    setStatusMessage('Submitting scan request…');
    try {
      const init = await api.createScan(
        {
          repo_url: normalizedUrl,
          allow_external_enrichment: allowExternalEnrichment,
        },
        idempotencyRef.current.key
      );
      idempotencyRef.current = null;
      await pollScanUntilTerminal(init.scan_id);
    } catch (err) {
      if (!mountedRef.current) return;
      if (err instanceof ApiError && err.status !== 409) {
        // Keep key on transient errors (429/503/network) so retry uses idempotency safely.
      }
      setBusy(false);
      setDone(false);
      setStatusMessage('');
      setError(err instanceof Error ? err.message : 'Unable to start repository scan.');
    }
  }

  async function handleResumeById(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    const candidate = resumeScanId.trim();
    if (!isValidUuid(candidate)) {
      setError('Enter a valid scan UUID to resume or inspect a scan.');
      return;
    }
    await openHistoryScan(candidate);
  }

  async function openHistoryScan(scanId: string, knownTerminal?: boolean) {
    if (!apiConfigured) return;
    setError('');
    if (knownTerminal === false) {
      navigate('scan');
      await pollScanUntilTerminal(scanId);
      return;
    }

    setBusy(true);
    setStatusMessage('Loading security report…');
    try {
      const result = await api.getScanReportOrStatus(scanId);
      if (!mountedRef.current) return;
      if (!result.ready) {
        navigate('scan');
        await pollScanUntilTerminal(scanId);
        return;
      }
      setBusy(false);
      setStatusMessage('');
      setCurrent(reportFromScan(result.report));
      setExpanded([0]);
      navigate('report');
    } catch (err) {
      if (!mountedRef.current) return;
      setBusy(false);
      setStatusMessage('');
      setError(err instanceof Error ? err.message : 'Unable to load scan report.');
    }
  }

  async function runPlayground(payload: PlaygroundScanRequest) {
    setError('');
    setBusy(true);
    setStatusMessage('Running ephemeral snippet analysis…');
    try {
      const response = await api.runPlaygroundScan(payload);
      if (!mountedRef.current) return;
      setDone(true);
      setStatusMessage('Snippet analysis complete');
      await completionPause();
      if (!mountedRef.current) return;
      setDone(false);
      setBusy(false);
      setStatusMessage('');
      setCurrent(reportFromPlayground(response));
      setExpanded([0]);
      navigate('report');
    } catch (err) {
      if (!mountedRef.current) return;
      setBusy(false);
      setDone(false);
      setStatusMessage('');
      setError(err instanceof Error ? err.message : 'Playground scan failed.');
    }
  }

  async function copyText(text: string, id: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(id);
      setTimeout(() => {
        if (mountedRef.current) setCopied('');
      }, 1800);
    } catch {
      setError('Clipboard access unavailable.');
    }
  }

  function exportJSON() {
    const blob = new Blob([JSON.stringify(current, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `vibeguard-${current.id}.json`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }

  function printPDF() {
    window.print();
  }

  function previewCheckout() {
    setPaymentMsg(
      'Billing preview only: Razorpay checkout and live subscriptions are disabled in Phase 8. No payment request was sent.'
    );
  }

  const findings = useMemo(
    () =>
      current.findings
        .filter(
          (f) =>
            (severity === 'all' || f.severity === severity) &&
            `${f.title} ${f.file} ${f.type}`.toLowerCase().includes(query.toLowerCase())
        )
        .sort((a, b) => severityRank[a.severity] - severityRank[b.severity]),
    [current, severity, query]
  );

  const counts = current.severitySummary;
  const displayScore = getDisplayScore(current);

  const scoredHistory = useMemo(
    () =>
      historyItems
        .map((item) => ({ item, score: getHistoryNumericScore(item) }))
        .filter((entry): entry is { item: ScanHistoryItem; score: number } => entry.score !== null),
    [historyItems]
  );

  const chartData = useMemo(
    () =>
      [...scoredHistory].reverse().map((entry, idx) => ({
        name: `#${idx + 1}`,
        score: entry.score,
        kind: entry.item.score_availability === 'provisional' ? 'Provisional' : 'Complete',
      })),
    [scoredHistory]
  );

  const latestHistoryScore = scoredHistory.length ? scoredHistory[0].score : null;
  const avgHistoryScore = scoredHistory.length
    ? Math.round(scoredHistory.reduce((acc, row) => acc + row.score, 0) / scoredHistory.length)
    : null;

  if (manual) {
    return <Welcome tutorialOnly onClose={() => setManual(false)} />;
  }

  return (
    <MotionConfig reducedMotion="user">
      <div className="app">
        {busy && (
          <NeuralLoader
            message={statusMessage || 'PROCESSING SECURITY DATA'}
            done={done}
            action={!done && activePollScanId ? (
              <button type="button" className="secondary small" onClick={stopTracking}>
                Stop tracking
              </button>
            ) : undefined}
          />
        )}
        <div className="main">
          <header className="workspace-header">
            <div className="workspace-top">
              <button className="brand" onClick={() => navigate('home')}>
                <span className="brand-icon">
                  <ShieldCheck size={24} />
                </span>
                <span>
                  Vibe<span className="accent">Guard</span>
                  <small>SECURITY INTELLIGENCE</small>
                </span>
              </button>
              <div className="top-actions">
                <span className="live-pill">
                  <span className="status-dot" />
                  {apiHealthStatus === 'online'
                    ? 'API connected'
                    : apiHealthStatus === 'offline'
                    ? 'API unreachable'
                    : apiHealthStatus === 'checking'
                    ? 'Checking API…'
                    : 'Demo mode'}
                </span>
                <button className="ghost" onClick={() => setManual(true)}>
                  User manual
                </button>
                <button className="top-scan" onClick={() => navigate('scan')}>
                  <ScanSearch size={16} /> New scan
                </button>
                <div className="header-profile">
                  <span className="avatar">
                    {account.image ? (
                      <img
                        src={account.image}
                        alt=""
                        referrerPolicy="no-referrer"
                        style={{ width: 32, height: 32, borderRadius: '50%' }}
                      />
                    ) : (
                      account.name.slice(0, 2).toUpperCase()
                    )}
                  </span>
                  <span className="profile-name">{account.name}</span>
                </div>
                <button className="ghost" onClick={handleSignOut}>
                  Sign out
                </button>
              </div>
            </div>
            <nav className="horizontal-nav" aria-label="Workspace navigation">
              {nav.map(([p, label, Icon]) => (
                <motion.button
                  key={p}
                  onClick={() => navigate(p)}
                  aria-current={page === p ? 'page' : undefined}
                  className={`nav-item ${page === p ? 'active' : ''}`}
                  whileHover={reduced ? {} : { y: -3 }}
                  whileTap={reduced ? {} : { scale: 0.86 }}
                >
                  {page === p && (
                    <motion.span
                      className="vg-active-indicator"
                      layoutId="vg-active-tab"
                      transition={
                        reduced
                          ? { duration: 0 }
                          : { type: 'spring', stiffness: 240, damping: 22 }
                      }
                    />
                  )}
                  <Icon size={18} />
                  <span>{label}</span>
                </motion.button>
              ))}
            </nav>
          </header>

          <main className="content">
            <AnimatePresence mode="wait" initial={false} custom={direction}>
              <motion.div
                key={page}
                custom={direction}
                variants={{
                  initial: (dir: number) => ({
                    opacity: 0,
                    x: reduced ? 0 : dir * 33,
                    scale: reduced ? 1 : 0.95,
                    filter: reduced ? 'none' : 'blur(7px)',
                  }),
                  visible: {
                    opacity: 1,
                    x: 0,
                    scale: 1,
                    filter: 'blur(0px)',
                    transition: { duration: reduced ? 0 : 0.66, ease: [0.16, 1, 0.3, 1] },
                  },
                  exit: (dir: number) => ({
                    opacity: 0,
                    x: reduced ? 0 : -dir * 20,
                    scale: reduced ? 1 : 0.96,
                    filter: reduced ? 'none' : 'blur(7px)',
                    transition: { duration: reduced ? 0 : 0.23 },
                  }),
                }}
                initial="initial"
                animate="visible"
                exit="exit"
                className="vg-motion-page"
              >
                {page === 'home' && (
                  <>
                    <section className="hero">
                      <div className="hero-copy">
                        <div className="eyebrow">
                          <Zap size={13} /> CODE SECURITY PLATFORM
                        </div>
                        <h1>
                          Build with confidence.
                          <br />
                          <span>Stay secure.</span>
                        </h1>
                        <p>
                          Identify vulnerabilities, assess deterministic trust scores, and resolve
                          risks before deployment without executing untrusted code.
                        </p>
                        <div className="hero-actions">
                          <button className="primary" onClick={() => navigate('scan')}>
                            Start security scan <ArrowRight size={17} />
                          </button>
                          <button className="secondary" onClick={() => navigate('playground')}>
                            Open Code Playground <Code2 size={16} />
                          </button>
                          <button className="secondary" onClick={runDemo}>
                            View sample report <ArrowUpRight size={16} />
                          </button>
                        </div>
                        <div className="hero-trust">
                          <span>
                            <CheckCircle2 size={15} /> Static analysis
                          </span>
                          <span>
                            <CheckCircle2 size={15} /> Deterministic scoring
                          </span>
                          <span>
                            <CheckCircle2 size={15} /> No code execution
                          </span>
                        </div>
                      </div>
                      <Shield3D />
                      <div className="hero-glow" />
                    </section>
                    <div className="section-title">
                      <div>
                        <span className="kicker">PLATFORM OVERVIEW</span>
                        <h2>Security capabilities</h2>
                      </div>
                    </div>
                    <div className="feature-grid">
                      {[
                        {
                          icon: ShieldAlert,
                          title: 'Dependency intelligence',
                          desc: 'Identify unverified packages, typosquats, and known OSV vulnerabilities.',
                          color: 'mint',
                        },
                        {
                          icon: Lock,
                          title: 'Secret exposure',
                          desc: 'Catch hardcoded credentials with redacted evidence handling.',
                          color: 'violet',
                        },
                        {
                          icon: Code2,
                          title: 'Code safety & Playground',
                          desc: 'Surface dangerous patterns, hidden Unicode characters, and unsafe AI config rules.',
                          color: 'blue',
                        },
                        {
                          icon: Zap,
                          title: 'Consent-gated AI fixes',
                          desc: 'Receive Gemini LLM explanations when consented, or automatic offline rule-based fallback.',
                          color: 'orange',
                        },
                      ].map(({ icon: Icon, title, desc, color }) => (
                        <div className="feature" key={title}>
                          <span className={`feature-icon ${color}`}>
                            <Icon size={23} />
                          </span>
                          <h3>{title}</h3>
                          <p>{desc}</p>
                          <span className="feature-arrow">
                            <ArrowUpRight size={17} />
                          </span>
                        </div>
                      ))}
                    </div>
                    <div className="two-col">
                      <div className="panel how-panel">
                        <span className="kicker">HOW IT WORKS</span>
                        <h2>How it works</h2>
                        {[
                          [
                            '01',
                            'Connect your repository or snippet',
                            'Submit a public GitHub URL or inspect a snippet in the ephemeral Code Playground.',
                          ],
                          [
                            '02',
                            'Run isolated static scanners',
                            'Independent scanners inspect dependencies, secrets, unsafe patterns, and hidden threats.',
                          ],
                          [
                            '03',
                            'Fix with confidence',
                            'Review authoritative coverage badges and copy redacted fix prompts.',
                          ],
                        ].map(([n, t, d]) => (
                          <div className="step" key={n}>
                            <span>{n}</span>
                            <div>
                              <b>{t}</b>
                              <p>{d}</p>
                            </div>
                          </div>
                        ))}
                      </div>
                      <div className="panel spotlight">
                        <div className="spotlight-top">
                          <span className="kicker">SAMPLE SECURITY REPORT</span>
                          <span className="demo-tag">DEMO DATA</span>
                        </div>
                        <div className="spotlight-score">
                          <ScoreRing score={34} availability="complete" />
                          <div>
                            <h3>Sample findings</h3>
                            <p>
                              A realistic sample report illustrating findings VibeGuard detects.
                            </p>
                            <button className="text-link" onClick={runDemo}>
                              View full report <ArrowRight size={16} />
                            </button>
                          </div>
                        </div>
                        <div className="mini-stats">
                          <span>
                            <b>2</b> Critical
                          </span>
                          <span>
                            <b>2</b> High
                          </span>
                          <span>
                            <b>1</b> Medium
                          </span>
                        </div>
                      </div>
                    </div>
                  </>
                )}

                {page === 'scan' && (
                  <>
                    <PageHead
                      kicker="REPOSITORY SCANNER"
                      title="Repository scanner"
                      desc="Submit a public GitHub repository URL or optimize a local ZIP archive."
                    />
                    <div className="scan-layout">
                      <div className="panel scan-form">
                        <div className="source-tabs">
                          <button
                            className={source === 'github' ? 'primary' : 'secondary'}
                            disabled={busy}
                            onClick={() => {
                              setSource('github');
                              setError('');
                            }}
                          >
                            GitHub repository
                          </button>
                          <button
                            className={source === 'zip' ? 'primary' : 'secondary'}
                            disabled={busy}
                            onClick={() => {
                              setSource('zip');
                              setError('');
                            }}
                          >
                            Optimize ZIP
                          </button>
                        </div>

                        {source === 'zip' ? (
                          <ZipUpload />
                        ) : (
                          <>
                            <div className="panel-heading">
                              <div className="heading-icon">
                                <Github size={21} />
                              </div>
                              <div>
                                <h3>GitHub repository</h3>
                                <p>Public repositories only · Authenticated via Supabase JWT</p>
                              </div>
                            </div>
                            <form onSubmit={scanRepo}>
                              <label htmlFor="repo">Repository URL</label>
                              <div className="input-with-icon">
                                <Github size={19} />
                                <input
                                  id="repo"
                                  placeholder="https://github.com/owner/repository"
                                  value={url}
                                  disabled={busy}
                                  onChange={(e) => {
                                    setUrl(e.target.value);
                                    idempotencyRef.current = null;
                                  }}
                                  required
                                />
                              </div>

                              <label className="consent-box">
                                <input
                                  type="checkbox"
                                  checked={allowExternalEnrichment}
                                  disabled={busy}
                                  onChange={(e) => {
                                    setAllowExternalEnrichment(e.target.checked);
                                    idempotencyRef.current = null;
                                  }}
                                />
                                <span>
                                  <strong>
                                    Allow external Gemini AI enrichment (optional, off by default)
                                  </strong>
                                  <small>
                                    When disabled, VibeGuard uses offline rule-based explanations only. When enabled, only redacted finding metadata and snippets are sent — raw secrets and repository files are never transmitted.
                                  </small>
                                </span>
                              </label>

                              <div className="github-notice">
                                <h3>Before you scan</h3>
                                <p>Public GitHub repositories only. Private repositories are not supported.</p>
                                <p>
                                  Keep .env files, credentials, and private keys out of GitHub. Exclude dependencies and build caches using .gitignore.
                                </p>
                                <details>
                                  <summary>Recommended .gitignore</summary>
                                  <pre>{ignoreTemplate}</pre>
                                  <button
                                    type="button"
                                    className="secondary"
                                    onClick={() => copyText(ignoreTemplate, 'ignore')}
                                  >
                                    {copied === 'ignore' ? 'Copied' : 'Copy .gitignore'}
                                  </button>
                                </details>
                              </div>

                              <button className="primary wide" disabled={busy}>
                                {busy ? (
                                  <LoaderCircle size={17} className="spin" />
                                ) : (
                                  <ScanSearch size={17} />
                                )}{' '}
                                {busy ? statusMessage || 'Scanning…' : 'Run security scan'}
                              </button>
                            </form>

                            {activePollScanId && (
                              <div className="poll-banner" role="status">
                                <div>
                                  <strong>Live scan: {activePollScanId}</strong>
                                  <div>{statusMessage}</div>
                                  {pollWarnings.length > 0 && (
                                    <small>{pollWarnings.join(' · ')}</small>
                                  )}
                                </div>
                                <button
                                  type="button"
                                  className="secondary small"
                                  onClick={stopTracking}
                                >
                                  Stop tracking
                                </button>
                              </div>
                            )}

                            {apiConfigured && (
                              <form onSubmit={handleResumeById} className="resume-row">
                                <input
                                  aria-label="Resume scan by ID"
                                  placeholder="Resume or open existing scan UUID…"
                                  value={resumeScanId}
                                  disabled={busy}
                                  onChange={(e) => setResumeScanId(e.target.value)}
                                />
                                <button type="submit" className="secondary small" disabled={busy}>
                                  Open / Resume
                                </button>
                              </form>
                            )}
                          </>
                        )}

                        {trackingNotice && (
                          <div className="demo-banner" role="status">
                            <Info size={17} />
                            <span>{trackingNotice}</span>
                          </div>
                        )}
                        {error && (
                          <div className="error" role="alert">
                            <AlertTriangle size={17} />
                            <span>{error}</span>
                          </div>
                        )}

                        <div className="or">
                          <span>OR EXPLORE INSTANTLY</span>
                        </div>
                        <button className="secondary wide" onClick={runDemo}>
                          <Zap size={17} /> Try sample scan <ArrowRight size={17} />
                        </button>
                      </div>

                      <div className="panel scan-side">
                        <span className="kicker">WHAT WE LOOK FOR</span>
                        {[
                          [
                            '01',
                            'Supply-chain risks',
                            'Fake packages, typosquats, and OSV vulnerabilities',
                          ],
                          ['02', 'Exposed credentials', 'Hardcoded keys, tokens, and secrets'],
                          [
                            '03',
                            'Unsafe code',
                            'Dangerous execution, SQL injection, and TLS issues',
                          ],
                          [
                            '04',
                            'Hidden instructions',
                            'Invisible Unicode characters and suspicious AI configs',
                          ],
                        ].map(([n, t, d]) => (
                          <div className="check-row" key={n}>
                            <span>{n}</span>
                            <div>
                              <b>{t}</b>
                              <p>{d}</p>
                            </div>
                            <Check size={16} />
                          </div>
                        ))}
                        <div className="api-note">
                          <Activity size={18} />
                          <div>
                            <b>Integration status</b>
                            <p>
                              {apiConfigured
                                ? `Connected to ${apiBaseUrl}. POST /scan returns 202 and polls GET /scan/{id}/status every 2.5s.`
                                : 'Set NEXT_PUBLIC_API_URL to connect FastAPI. Demo mode remains available.'}
                            </p>
                          </div>
                        </div>
                      </div>
                    </div>
                  </>
                )}

                {page === 'playground' && (
                  <>
                    <PageHead
                      kicker="CODE PLAYGROUND"
                      title="Static snippet playground"
                      desc="Test Python, JavaScript, TypeScript, .env, or AI config snippets statically via POST /playground."
                    />
                    <PlaygroundPanel
                      busy={busy}
                      allowExternalEnrichment={allowExternalEnrichment}
                      onToggleConsent={setAllowExternalEnrichment}
                      onRun={runPlayground}
                      error={error}
                      apiConfigured={apiConfigured}
                    />
                  </>
                )}

                {page === 'report' && (
                  <>
                    <div className="report-heading">
                      <PageHead
                        kicker={
                          current.kind === 'playground'
                            ? 'PLAYGROUND ANALYSIS (EPHEMERAL)'
                            : current.kind === 'demo'
                            ? 'SAMPLE SECURITY REPORT'
                            : 'SECURITY ANALYSIS'
                        }
                        title="Security report"
                        desc={current.repoLabel}
                      />
                      <div className="report-actions">
                        <button className="secondary small" onClick={exportJSON}>
                          <Download size={16} /> Export JSON
                        </button>
                        <button className="secondary small" onClick={printPDF}>
                          <Download size={16} /> Save PDF
                        </button>
                      </div>
                    </div>

                    {current.kind === 'demo' && (
                      <div className="demo-banner">
                        <Info size={17} /> Demonstration / illustrative sample fixture — not a live
                        security audit.
                      </div>
                    )}

                    {current.kind === 'playground' && (
                      <div className="demo-banner">
                        <Info size={17} /> Ephemeral Playground result (not persisted to history,
                        not repository-complete). Score reflects available snippet scanners only.
                      </div>
                    )}

                    {current.scoreAvailability === 'provisional' && current.kind === 'repository' && (
                      <div className="demo-banner">
                        <AlertTriangle size={17} /> Provisional score only — one or more scanners
                        did not complete cleanly. Treat findings and trust score as partial coverage.
                      </div>
                    )}

                    {(current.scoreAvailability === 'unavailable' || current.status === 'failed') && (
                      <div className="error" role="alert">
                        <AlertTriangle size={17} />
                        <span>
                          Authoritative trust score is unavailable for this scan ({current.status}).
                          {current.errors.length > 0 ? ` ${current.errors.join(' ')}` : ''}
                        </span>
                      </div>
                    )}

                    {current.warnings.length > 0 && (
                      <div className="demo-banner">
                        <Info size={17} />
                        <span>{current.warnings.join(' · ')}</span>
                      </div>
                    )}

                    <div className="report-top">
                      <div className="panel score-panel">
                        <div className="panel-mini-head">
                          {displayScore.label.toUpperCase()} <ShieldCheck size={17} />
                        </div>
                        <ScoreRing
                          score={displayScore.value}
                          availability={current.scoreAvailability}
                          large
                        />
                        <div style={{ margin: '8px 0' }}>
                          <span
                            className={
                              current.scoreAvailability === 'complete'
                                ? 'status-chip ok'
                                : current.scoreAvailability === 'provisional'
                                ? 'status-chip warn'
                                : 'status-chip bad'
                            }
                          >
                            {current.scoreAvailability.toUpperCase()} ·{' '}
                            {formatRiskLevel(current.riskLevel)}
                          </span>
                        </div>
                        <p>
                          {displayScore.value === null
                            ? 'Score unavailable due to failed or incomplete mandatory scanner checks.'
                            : displayScore.isProvisional
                            ? 'Provisional score based on subset of scanners; review missing scanner coverage below.'
                            : displayScore.value >= 85
                            ? 'Lower detected risk across completed scanners; still verify findings manually.'
                            : 'Prioritize critical and high findings below and re-scan after remediation.'}
                        </p>
                      </div>

                      <div className="panel severity-panel">
                        <div className="panel-mini-head">
                          FINDINGS BY SEVERITY <Activity size={17} />
                        </div>
                        <div className="severity-grid">
                          {(['critical', 'high', 'medium', 'low'] as const).map((s) => (
                            <div className={`severity-tile ${s}`} key={s}>
                              <span>{s}</span>
                              <strong>{counts[s]}</strong>
                            </div>
                          ))}
                        </div>
                        <div className="score-footer" style={{ flexWrap: 'wrap' }}>
                          <span>
                            <FileCode size={17} /> {current.totalFindings} total findings
                          </span>
                          <span>
                            <History size={17} />{' '}
                            {new Date(current.createdAt).toLocaleDateString()}
                          </span>
                          {current.scoringVersion && (
                            <span>Policy: {current.scoringVersion}</span>
                          )}
                          {current.commitSha && (
                            <span>Commit: {current.commitSha.slice(0, 10)}</span>
                          )}
                        </div>
                      </div>
                    </div>

                    {(current.scannerCoverage || current.aiCoverage || current.scoreBreakdown.length > 0) && (
                      <div className="coverage-grid">
                        {current.scannerCoverage && (
                          <div className="panel">
                            <div className="panel-mini-head">
                              SCANNER COVERAGE <Shield size={16} />
                            </div>
                            <div style={{ marginTop: 12 }}>
                              {(
                                [
                                  ['Package scanner', current.scannerCoverage.package_scanner],
                                  ['Secret scanner', current.scannerCoverage.secret_scanner],
                                  ['Code pattern scanner', current.scannerCoverage.code_pattern_scanner],
                                  ['Hidden threat scanner', current.scannerCoverage.hidden_threat_scanner],
                                ] as const
                              ).map(([label, st]) => (
                                <div className="coverage-row" key={label}>
                                  <span>{label}</span>
                                  <span className={getScannerChipClass(st)}>{st}</span>
                                </div>
                              ))}
                            </div>
                          </div>
                        )}

                        {current.aiCoverage && (
                          <div className="panel">
                            <div className="panel-mini-head">
                              AI ENRICHMENT COVERAGE <Zap size={16} />
                            </div>
                            <div style={{ marginTop: 12 }}>
                              <div className="coverage-row">
                                <span>Provider / Mode</span>
                                <span>
                                  {current.aiCoverage.provider_name}
                                  {current.aiCoverage.model_name
                                    ? ` (${current.aiCoverage.model_name})`
                                    : ''}
                                </span>
                              </div>
                              <div className="coverage-row">
                                <span>Consent granted</span>
                                <span
                                  className={
                                    current.aiCoverage.external_consent_granted
                                      ? 'status-chip ok'
                                      : 'status-chip'
                                  }
                                >
                                  {current.aiCoverage.external_consent_granted ? 'Yes' : 'No (offline)'}
                                </span>
                              </div>
                              <div className="coverage-row">
                                <span>LLM enriched</span>
                                <strong>{current.aiCoverage.enriched_via_llm}</strong>
                              </div>
                              <div className="coverage-row">
                                <span>Rule-based fallback</span>
                                <strong>{current.aiCoverage.enriched_via_fallback}</strong>
                              </div>
                              <div className="coverage-row">
                                <span>Unavailable</span>
                                <strong>{current.aiCoverage.unavailable_count}</strong>
                              </div>
                            </div>
                          </div>
                        )}

                        {current.scoreBreakdown.length > 0 && (
                          <div className="panel">
                            <div className="panel-mini-head">
                              CATEGORY SCORE BREAKDOWN <Activity size={16} />
                            </div>
                            <div className="breakdown-list">
                              {current.scoreBreakdown.map((row) => (
                                <div className="breakdown-row" key={row.category}>
                                  <div>
                                    <strong>{row.category.replaceAll('_', ' ')}</strong>
                                    <div className="muted">
                                      {row.finding_count} finding{row.finding_count === 1 ? '' : 's'}
                                    </div>
                                  </div>
                                  <div className="breakdown-meta">
                                    <strong>-{row.penalty} pts</strong>
                                    {row.penalty_cap !== null && (
                                      <small className="muted">
                                        cap {row.penalty_cap}
                                        {row.raw_penalty !== null ? ` (raw ${row.raw_penalty})` : ''}
                                      </small>
                                    )}
                                    {row.cap_applied && (
                                      <span className="status-chip warn">CAP APPLIED</span>
                                    )}
                                  </div>
                                </div>
                              ))}
                            </div>
                          </div>
                        )}
                      </div>
                    )}

                    <div className="panel findings-panel">
                      <div className="findings-head">
                        <div>
                          <span className="kicker">DETAILED FINDINGS</span>
                          <h2>
                            Detected issues <span className="count-pill">{findings.length}</span>
                          </h2>
                        </div>
                        <div className="filters">
                          <div className="filter-search">
                            <Search size={17} />
                            <input
                              placeholder="Search findings"
                              value={query}
                              onChange={(e) => setQuery(e.target.value)}
                            />
                          </div>
                          <select
                            value={severity}
                            onChange={(e) => setSeverity(e.target.value)}
                            aria-label="Filter severity"
                          >
                            <option value="all">All severities</option>
                            <option value="critical">Critical</option>
                            <option value="high">High</option>
                            <option value="medium">Medium</option>
                            <option value="low">Low</option>
                          </select>
                        </div>
                      </div>

                      {findings.length === 0 ? (
                        <div className="empty">
                          <ShieldCheck size={35} />
                          <h3>No matching findings</h3>
                          <p>Adjust your filters, or scan another project.</p>
                        </div>
                      ) : (
                        findings.map((f, i) => {
                          const enrichBadge = formatEnrichmentBadge(f);
                          const locationText =
                            f.line === 0
                              ? `${f.file} (file / manifest-wide, line 0)`
                              : `${f.file}:${f.line}`;
                          return (
                            <div
                              className="finding"
                              key={f.id || `${f.file}-${f.line}-${f.title}-${i}`}
                            >
                              <button
                                className="finding-toggle"
                                onClick={() =>
                                  setExpanded((a) =>
                                    a.includes(i) ? a.filter((x) => x !== i) : [...a, i]
                                  )
                                }
                              >
                                <span className={`severity-badge ${f.severity}`}>
                                  {f.severity}
                                </span>
                                <span className="finding-summary">
                                  <b>{f.title}</b>
                                  <small>
                                    <FileCode size={13} />
                                    {locationText} · {f.type.replaceAll('_', ' ')}
                                  </small>
                                </span>
                                <span className="finding-badges">
                                  <span className={enrichBadge.tone}>{enrichBadge.text}</span>
                                </span>
                                <ChevronRight
                                  size={19}
                                  className={expanded.includes(i) ? 'rotated' : ''}
                                />
                              </button>

                              {expanded.includes(i) && (
                                <div className="finding-body">
                                  <div className="evidence">
                                    <span>REDACTED EVIDENCE</span>
                                    <code>{f.redacted_evidence}</code>
                                  </div>

                                  <h4>Why it matters</h4>
                                  <p>
                                    {f.explanation ||
                                      'The scanner flagged this pattern for review. Confirm its impact before changing code.'}
                                  </p>

                                  {f.potential_impact && (
                                    <>
                                      <h4>Potential impact</h4>
                                      <p>{f.potential_impact}</p>
                                    </>
                                  )}

                                  {f.recommended_fix && (
                                    <>
                                      <h4>Recommended fix</h4>
                                      <p>{f.recommended_fix}</p>
                                    </>
                                  )}

                                  {f.verification_steps.length > 0 && (
                                    <>
                                      <h4>Verification steps</h4>
                                      <ol className="verify-list">
                                        {f.verification_steps.map((stepText, stepIdx) => (
                                          <li key={stepIdx}>{stepText}</li>
                                        ))}
                                      </ol>
                                    </>
                                  )}

                                  {f.confidence_note && (
                                    <p className="muted" style={{ marginTop: 10 }}>
                                      Note: {f.confidence_note}
                                    </p>
                                  )}

                                  <h4>Suggested AI-ready fix prompt</h4>
                                  <div className="fix-prompt">
                                    <p>
                                      {f.fix_prompt ||
                                        `Review ${f.file} (line ${f.line}) for ${f.title.toLowerCase()}. Recommend a secure fix and tests without changing unrelated behavior.`}
                                    </p>
                                    <button
                                      onClick={() =>
                                        copyText(
                                          f.fix_prompt ||
                                            `Review ${f.file} (line ${f.line}) for ${f.title}.`,
                                          `${i}`
                                        )
                                      }
                                    >
                                      <Copy size={15} />
                                      {copied === `${i}` ? 'Copied' : 'Copy prompt'}
                                    </button>
                                  </div>
                                </div>
                              )}
                            </div>
                          );
                        })
                      )}
                    </div>
                  </>
                )}

                {page === 'history' && (
                  <>
                    <div className="report-heading">
                      <PageHead
                        kicker="SCAN ACTIVITY"
                        title="Your scan history"
                        desc="Authenticated server-backed scan history scoped to your account (excludes ephemeral Playground checks)."
                      />
                      {apiConfigured && (
                        <button
                          className="secondary small"
                          disabled={historyLoading}
                          onClick={() => loadHistory(historyOffset)}
                        >
                          <RefreshCw size={15} className={historyLoading ? 'spin' : ''} /> Refresh
                        </button>
                      )}
                    </div>

                    {historyError && (
                      <div className="error" role="alert">
                        <AlertTriangle size={17} />
                        <span>{historyError}</span>
                      </div>
                    )}

                    <div className="history-top">
                      <div className="panel history-stat">
                        <span>Visible scans</span>
                        <strong>{historyItems.length}</strong>
                        <p>Authenticated server page (limit {HISTORY_PAGE_SIZE})</p>
                      </div>
                      <div className="panel history-stat">
                        <span>Latest scored scan</span>
                        <strong>
                          {latestHistoryScore !== null ? latestHistoryScore : 'N/A'}
                          {latestHistoryScore !== null && <small>/100</small>}
                        </strong>
                        <p>Excludes scans with unavailable score</p>
                      </div>
                      <div className="panel history-stat">
                        <span>Average score</span>
                        <strong>{avgHistoryScore !== null ? avgHistoryScore : 'N/A'}</strong>
                        <p>Across scored scans on this page</p>
                      </div>
                    </div>

                    <div className="panel history-chart">
                      <div className="panel-heading">
                        <div>
                          <h3>Trust score trend</h3>
                          <p>Excludes failed/unavailable scans; marks provisional scores</p>
                        </div>
                      </div>
                      {chartData.length ? (
                        <div className="chart">
                          <ResponsiveContainer width="100%" height="100%">
                            <AreaChart data={chartData}>
                              <defs>
                                <linearGradient id="scoreGradient" x1="0" y1="0" x2="0" y2="1">
                                  <stop offset="0%" stopColor="#bb2d4d" stopOpacity={0.35} />
                                  <stop offset="100%" stopColor="#bb2d4d" stopOpacity={0} />
                                </linearGradient>
                              </defs>
                              <CartesianGrid
                                stroke="#383838"
                                strokeDasharray="3 6"
                                vertical={false}
                              />
                              <XAxis dataKey="name" stroke="#a1a1a1" />
                              <YAxis domain={[0, 100]} stroke="#a1a1a1" />
                              <Tooltip
                                contentStyle={{
                                  background: '#272727',
                                  border: '1px solid #3d3d3d',
                                  borderRadius: 10,
                                  color: '#fff',
                                }}
                              />
                              <Area
                                type="monotone"
                                dataKey="score"
                                stroke="#ba2d4d"
                                strokeWidth={3}
                                fill="url(#scoreGradient)"
                              />
                            </AreaChart>
                          </ResponsiveContainer>
                        </div>
                      ) : (
                        <div className="empty">
                          <Activity size={36} />
                          <h3>No scored scans yet</h3>
                          <p>
                            {apiConfigured
                              ? 'Run a GitHub repository scan to build persistent history.'
                              : 'Connect NEXT_PUBLIC_API_URL to fetch your authenticated scan history.'}
                          </p>
                          <button className="secondary" onClick={() => navigate('scan')}>
                            Go to scanner
                          </button>
                        </div>
                      )}
                    </div>

                    <div className="panel history-list">
                      <div className="panel-heading">
                        <h3>Server scan records</h3>
                      </div>
                      {historyItems.map((item) => {
                        const numericScore = getHistoryNumericScore(item);
                        return (
                          <button
                            className="history-item"
                            key={item.scan_id}
                            onClick={() => openHistoryScan(item.scan_id, item.is_terminal)}
                          >
                            <span className="history-shield">
                              <ShieldCheck size={20} />
                            </span>
                            <span className="history-name">
                              <b>{item.repo_full_name || item.repo_url}</b>
                              <small>
                                {new Date(item.created_at).toLocaleString()} · {item.status} ·{' '}
                                {item.total_findings} findings
                                {item.score_availability === 'provisional' ? ' · PROVISIONAL' : ''}
                              </small>
                            </span>
                            <span
                              className={`history-score ${
                                numericScore === null
                                  ? 'warn'
                                  : numericScore < 60
                                  ? 'bad'
                                  : numericScore < 85
                                  ? 'warn'
                                  : ''
                              }`}
                            >
                              {numericScore !== null ? `${numericScore}/100` : 'N/A'}
                            </span>
                            <ChevronRight size={17} />
                          </button>
                        );
                      })}
                      {!historyLoading && historyItems.length === 0 && (
                        <p className="muted">
                          No persisted scans found for your account yet.
                        </p>
                      )}
                      {apiConfigured && (historyOffset > 0 || historyHasMore) && (
                        <div className="history-pagination">
                          <button
                            className="secondary small"
                            disabled={historyLoading || historyOffset === 0}
                            onClick={() =>
                              loadHistory(Math.max(0, historyOffset - HISTORY_PAGE_SIZE))
                            }
                          >
                            Previous page
                          </button>
                          <span className="muted">Offset {historyOffset}</span>
                          <button
                            className="secondary small"
                            disabled={historyLoading || !historyHasMore}
                            onClick={() => loadHistory(historyOffset + HISTORY_PAGE_SIZE)}
                          >
                            Next page
                          </button>
                        </div>
                      )}
                    </div>
                  </>
                )}

                {page === 'pricing' && (
                  <>
                    <PageHead
                      kicker="PLANS & PRICING"
                      title="Security that scales with you."
                      desc="Illustrative pricing preview. Billing and live payments are disabled."
                    />
                    <div className="pricing-grid">
                      <div className="panel pricing-card">
                        <span className="kicker">FOR INDIVIDUAL BUILDERS</span>
                        <h3>Starter</h3>
                        <div className="price">
                          ₹0 <span>/ forever</span>
                        </div>
                        <p>Explore repository scans, Code Playground, and security reports.</p>
                        <button className="secondary wide" onClick={() => navigate('scan')}>
                          Start scanning <ArrowRight size={16} />
                        </button>
                        <ul>
                          {[
                            'GitHub repository security scans',
                            'Ephemeral Code Playground',
                            'JSON & print-to-PDF export',
                          ].map((s) => (
                            <li key={s}>
                              <Check size={17} />
                              {s}
                            </li>
                          ))}
                        </ul>
                      </div>
                      <div className="panel pricing-card featured">
                        <div className="popular">BILLING PREVIEW</div>
                        <span className="kicker">FOR FAST-MOVING TEAMS</span>
                        <h3>Team</h3>
                        <div className="price">
                          ₹499 <span>/ month · illustrative</span>
                        </div>
                        <p>Proposed team tier preview. Live checkout is disabled in Phase 8.</p>
                        <button className="primary wide" disabled onClick={previewCheckout}>
                          Checkout disabled (preview only) <ArrowRight size={16} />
                        </button>
                        <button
                          type="button"
                          className="ghost wide"
                          style={{ marginTop: 8 }}
                          onClick={previewCheckout}
                        >
                          View billing status
                        </button>
                        <ul>
                          {[
                            'Everything in Starter',
                            'Shared reporting (planned)',
                            'Team workflows (planned)',
                            'Priority support (planned)',
                          ].map((s) => (
                            <li key={s}>
                              <Check size={17} />
                              {s}
                            </li>
                          ))}
                        </ul>
                      </div>
                    </div>
                    {paymentMsg && (
                      <div className="demo-banner" role="status">
                        <Info size={17} />
                        <span>{paymentMsg}</span>
                      </div>
                    )}
                    <div className="pricing-foot">
                      <Lock size={18} />
                      <p>
                        Billing preview only: no payment scripts are loaded and no transactions can
                        be created or verified in this frontend.
                      </p>
                    </div>
                  </>
                )}
              </motion.div>
            </AnimatePresence>
          </main>

          <footer className="footer">
            <span>© 2026 VibeGuard · Built for Codeverse 2.0</span>
            <span>
              VibeGuard Security Workspace <span className="footer-dot">•</span>{' '}
              <ShieldCheck size={14} /> Security-first by design
            </span>
          </footer>
        </div>
      </div>
    </MotionConfig>
  );
}

function PageHead({ kicker, title, desc }: { kicker: string; title: string; desc: string }) {
  return (
    <div className="page-head">
      <span className="kicker">{kicker}</span>
      <h1>{title}</h1>
      <p>{desc}</p>
    </div>
  );
}

function ScoreRing({
  score,
  availability,
  large = false,
}: {
  score: number | null;
  availability: string;
  large?: boolean;
}) {
  const pct = score === null ? 0 : Math.max(0, Math.min(100, score));
  const ringColor =
    score === null
      ? '#4a4a4a'
      : score >= 85
      ? '#be2d4e'
      : score >= 60
      ? '#f3b95e'
      : '#fb777b';

  return (
    <div
      className={`score-ring ${large ? 'large' : ''}`}
      style={{ '--score': `${pct}%`, '--ring': ringColor } as React.CSSProperties}
      aria-label={
        score === null
          ? `Trust score unavailable (${availability})`
          : `Trust score ${score} out of 100 (${availability})`
      }
    >
      <div className="ring-inner">
        <strong>{score === null ? 'N/A' : score}</strong>
        <span>{score === null ? 'UNAVAILABLE' : '/ 100'}</span>
      </div>
    </div>
  );
}
