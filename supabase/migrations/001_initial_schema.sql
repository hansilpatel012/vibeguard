-- VibeGuard Phase 2: Initial Supabase PostgreSQL Schema
-- Target: supabase/migrations/001_initial_schema.sql
-- Security model:
--   - RLS enabled on all tables.
--   - No public access policies and no privileges for anon or authenticated roles.
--   - Explicit CRUD grants for service_role only (auto-grant disabled in project settings).

BEGIN;

-- Ensure UUID generation function is available
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. scans
CREATE TABLE IF NOT EXISTS public.scans (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    repo_url TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    trust_score SMALLINT NULL,
    total_findings INTEGER NOT NULL DEFAULT 0,
    scoring_version TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at TIMESTAMPTZ NULL,

    CONSTRAINT chk_scans_repo_url_not_blank CHECK (char_length(trim(repo_url)) > 0),
    CONSTRAINT chk_scans_status_valid CHECK (
        status IN (
            'pending',
            'ingesting',
            'scanning',
            'scoring',
            'analyzing',
            'completed',
            'partial',
            'failed'
        )
    ),
    CONSTRAINT chk_scans_trust_score_range CHECK (
        trust_score IS NULL OR (trust_score >= 0 AND trust_score <= 100)
    ),
    CONSTRAINT chk_scans_total_findings_non_negative CHECK (total_findings >= 0),
    CONSTRAINT chk_scans_completed_after_created CHECK (
        completed_at IS NULL OR completed_at >= created_at
    )
);

-- 2. findings
CREATE TABLE IF NOT EXISTS public.findings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL REFERENCES public.scans(id) ON DELETE CASCADE,
    type TEXT NOT NULL,
    severity TEXT NOT NULL,
    file TEXT NOT NULL,
    line INTEGER NOT NULL,
    title TEXT NOT NULL,
    redacted_evidence TEXT NOT NULL,
    explanation TEXT NULL,
    recommended_fix TEXT NULL,
    fix_prompt TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT chk_findings_type_valid CHECK (
        type IN (
            'fake_package',
            'typosquat',
            'known_vuln',
            'secret',
            'insecure_pattern',
            'hidden_char',
            'ai_config'
        )
    ),
    CONSTRAINT chk_findings_severity_valid CHECK (
        severity IN ('critical', 'high', 'medium', 'low')
    ),
    CONSTRAINT chk_findings_file_not_blank CHECK (char_length(trim(file)) > 0),
    CONSTRAINT chk_findings_line_non_negative CHECK (line >= 0),
    CONSTRAINT chk_findings_title_not_blank CHECK (char_length(trim(title)) > 0),
    CONSTRAINT chk_findings_redacted_evidence_not_blank CHECK (
        char_length(trim(redacted_evidence)) > 0
    )
);

-- 3. score_breakdowns
CREATE TABLE IF NOT EXISTS public.score_breakdowns (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL REFERENCES public.scans(id) ON DELETE CASCADE,
    category TEXT NOT NULL,
    penalty INTEGER NOT NULL DEFAULT 0,
    finding_count INTEGER NOT NULL DEFAULT 0,

    CONSTRAINT uq_score_breakdowns_scan_category UNIQUE (scan_id, category),
    CONSTRAINT chk_score_breakdowns_category_not_blank CHECK (char_length(trim(category)) > 0),
    CONSTRAINT chk_score_breakdowns_penalty_non_negative CHECK (penalty >= 0),
    CONSTRAINT chk_score_breakdowns_finding_count_non_negative CHECK (finding_count >= 0)
);

-- 4. scan_logs
CREATE TABLE IF NOT EXISTS public.scan_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL REFERENCES public.scans(id) ON DELETE CASCADE,
    stage TEXT NOT NULL,
    status TEXT NOT NULL,
    sanitized_message TEXT NOT NULL,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT chk_scan_logs_stage_not_blank CHECK (char_length(trim(stage)) > 0),
    CONSTRAINT chk_scan_logs_status_not_blank CHECK (char_length(trim(status)) > 0),
    CONSTRAINT chk_scan_logs_message_not_blank CHECK (char_length(trim(sanitized_message)) > 0)
);

-- Indexes
CREATE INDEX IF NOT EXISTS idx_scans_created_at_desc ON public.scans (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_status ON public.scans (status);
CREATE INDEX IF NOT EXISTS idx_scans_repo_url ON public.scans (repo_url);

CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON public.findings (scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_scan_severity ON public.findings (scan_id, severity);
CREATE INDEX IF NOT EXISTS idx_findings_type ON public.findings (type);

CREATE INDEX IF NOT EXISTS idx_score_breakdowns_scan_id ON public.score_breakdowns (scan_id);

CREATE INDEX IF NOT EXISTS idx_scan_logs_scan_id_timestamp ON public.scan_logs (scan_id, timestamp ASC);

-- Row Level Security (mandatory on all tables; no public/anon/authenticated policies)
ALTER TABLE public.scans ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.score_breakdowns ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.scan_logs ENABLE ROW LEVEL SECURITY;

-- Restrictive permissions: revoke public/anon/authenticated, grant CRUD to service_role only
REVOKE ALL ON TABLE
    public.scans,
    public.findings,
    public.score_breakdowns,
    public.scan_logs
FROM PUBLIC, anon, authenticated;

GRANT USAGE ON SCHEMA public TO service_role;

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
    public.scans,
    public.findings,
    public.score_breakdowns,
    public.scan_logs
TO service_role;

COMMIT;
