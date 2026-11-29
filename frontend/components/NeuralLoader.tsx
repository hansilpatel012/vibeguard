"use client";

import { useEffect, useState, type ReactNode } from 'react';

export const completionPause = () =>
  new Promise<void>((resolve) => setTimeout(resolve, 1400));

export default function NeuralLoader({
  message = 'PROCESSING SECURITY DATA',
  done = false,
  progress,
  action,
}: {
  message?: string;
  done?: boolean;
  progress?: number;
  action?: ReactNode;
}) {
  return (
    <div className={'vg-neural-overlay' + (done ? ' vg-done' : '')} role="status" aria-live="polite">
      <div className="vg-neural-card">
        <svg viewBox="0 0 200 180" aria-hidden="true">
          <g className="vg-links" fill="none">
            <path d="M100 20L35 55 40 130 100 160 160 130 165 55 100 20 100 160M35 55l125 75M165 55L40 130M35 55h130M40 130h120M35 55L100 90 165 55M40 130L100 90 160 130" />
          </g>
          <g className="vg-flow" fill="none">
            <path d="M100 20L35 55 100 90 160 130 100 160M165 55L100 90 40 130M100 20v140" />
          </g>
          {[
            [100, 20],
            [35, 55],
            [165, 55],
            [40, 130],
            [160, 130],
            [100, 160],
          ].map(([x, y]) => (
            <circle key={`${x},${y}`} className="vg-node" cx={x} cy={y} r="5" />
          ))}
          <circle className="vg-wave" cx="100" cy="90" r="57" fill="none" />
          <circle className="vg-core" cx="100" cy="90" r="24" />
          <circle className="vg-pulse" cx="100" cy="90" r="13" />
          <path
            className="vg-tick"
            d="M84 90l11 11 22-24"
            fill="none"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
        <strong>{message}</strong>
        {progress !== undefined && !done && <progress max={100} value={progress} />}
        <small>VibeGuard · Security intelligence</small>
        {action && <div style={{ marginTop: 4 }}>{action}</div>}
      </div>
    </div>
  );
}

export function AuthCompletion() {
  const [show, setShow] = useState(false);
  useEffect(() => {
    try {
      if (sessionStorage.getItem('vg-auth-pending') === '1') {
        sessionStorage.removeItem('vg-auth-pending');
        setShow(true);
        const t = setTimeout(() => setShow(false), 1400);
        return () => clearTimeout(t);
      }
    } catch {}
  }, []);
  return show ? <NeuralLoader done message="ACCESS GRANTED" /> : null;
}
