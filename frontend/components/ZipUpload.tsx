'use client';

import { useState } from 'react';
import { Info } from 'lucide-react';
import NeuralLoader, { completionPause } from './NeuralLoader';
import { MAX_UPLOAD, optimizeZip } from '../lib/zip';

export default function ZipUpload() {
  const [file, setFile] = useState<File | null>(null);
  const [rules, setRules] = useState(true);
  const [cache, setCache] = useState(true);
  const [secrets, setSecrets] = useState(true);
  const [result, setResult] = useState<Awaited<ReturnType<typeof optimizeZip>> | null>(null);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState(0);
  const [error, setError] = useState('');
  const [done, setDone] = useState(false);

  const mb = (n: number) => (n / 1024 / 1024).toFixed(2) + ' MB';

  function select(f?: File) {
    setResult(null);
    setError('');
    setFile(null);
    if (!f) return;
    if (!/\.zip$/i.test(f.name) || f.size > MAX_UPLOAD) {
      setError('Choose a ZIP file up to 100 MB.');
      return;
    }
    setFile(f);
  }

  async function prepare() {
    if (!file) return;
    setBusy(true);
    setError('');
    setProgress(0);
    try {
      setResult(await optimizeZip(file, { rules, cache, secrets }, setProgress));
      setDone(true);
      await completionPause();
      setDone(false);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  function download() {
    if (!result || !file) return;
    const url = URL.createObjectURL(result.blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = file.name.replace(/\.zip$/i, '-optimized.zip');
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  return (
    <div className="zip-upload">
      {busy && (
        <NeuralLoader
          message={done ? 'ZIP optimization complete' : 'Optimizing ZIP'}
          done={done}
          progress={!done ? progress : undefined}
        />
      )}
      <h3>Optimize local project ZIP</h3>
      <div className="demo-banner" role="status">
        <Info size={17} />
        <div>
          <strong>Server-side ZIP scanning is currently disabled.</strong> The VibeGuard backend scans public GitHub repositories via <code>POST /scan</code> and code snippets via <code>POST /playground</code>. You can still optimize archives locally and inspect excluded files here.
        </div>
      </div>

      <div
        className="zip-drop"
        onDragOver={(e) => e.preventDefault()}
        onDrop={(e) => {
          e.preventDefault();
          if (!busy) select(e.dataTransfer.files[0]);
        }}
      >
        <strong>Drag and drop a ZIP file</strong>
        <input
          aria-label="Choose ZIP file"
          type="file"
          accept=".zip,application/zip"
          disabled={busy}
          onChange={(e) => select(e.target.files?.[0])}
        />
        <span>
          Maximum 100 MB · {file ? `${file.name} (${mb(file.size)})` : 'No file selected'}
        </span>
      </div>

      <div className="zip-options">
        <strong>Smart storage optimization</strong>
        {[
          [rules, setRules, 'Respect project .gitignore rules'],
          [cache, setCache, 'Exclude dependencies, build output and caches'],
          [secrets, setSecrets, 'Exclude sensitive configuration files'],
        ].map(([value, set, label]) => (
          <label key={String(label)}>
            <input
              type="checkbox"
              disabled={busy}
              checked={Boolean(value)}
              onChange={(e) => {
                (set as (v: boolean) => void)(e.target.checked);
                setResult(null);
              }}
            />
            {String(label)}
          </label>
        ))}
        <p>
          Preliminary archive preparation only: excluded files are omitted from the generated download, and source files may still contain secrets. This local tool is not a security audit.
        </p>
      </div>

      <button className="primary wide" disabled={!file || busy} onClick={prepare}>
        Optimize ZIP
      </button>
      {busy && <progress value={progress} max={100} />}

      {result && (
        <>
          <div className="zip-stats">
            <div>
              Original<strong>{mb(result.original)}</strong>
            </div>
            <div>
              Optimized<strong>{mb(result.blob.size)}</strong>
            </div>
            <div>
              Size change
              <strong>{((1 - result.blob.size / result.original) * 100).toFixed(1)}% saved</strong>
            </div>
          </div>
          <p>
            {result.included} files included · {result.excluded.length} excluded
          </p>
          <details>
            <summary>Excluded files ({result.excluded.length})</summary>
            <ul>
              {result.excluded.map((n) => (
                <li key={n}>{n}</li>
              ))}
            </ul>
          </details>
          <div className="zip-actions">
            <button className="secondary" disabled={busy} onClick={download}>
              Download optimized ZIP
            </button>
            <button
              className="primary"
              disabled
              title="Server-side ZIP upload scanning is disabled in Phase 8"
            >
              Server ZIP scan disabled (use GitHub URL or Playground)
            </button>
          </div>
        </>
      )}

      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
    </div>
  );
}
