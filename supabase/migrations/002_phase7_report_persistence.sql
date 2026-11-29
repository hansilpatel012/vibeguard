-- VibeGuard Phase 7B Reviewed Schema Migration (DO NOT APPLY WITHOUT EXPLICIT APPROVAL)
-- Target: supabase/migrations/002_phase7_report_persistence.sql
-- Purpose:
--   1. Add additive repository snapshot, scoring fingerprint/provisional, coverage,
--      AI enrichment metadata, category penalty cap, report digest, provenance, and
--      caller ownership/idempotency columns while preserving all Phase 2 tables, data, and RLS.
--   2. Enforce terminal-state immutability via trigger and provide a single atomic PostgreSQL RPC
--      (`public.persist_final_scan_report`) using native function transaction semantics.
--   3. Restrict function execution strictly to `service_role` with fixed search_path and SECURITY INVOKER.
--   4. Execute inside a single outer BEGIN..COMMIT migration transaction.

BEGIN;

-- 1. Extend public.scans
ALTER TABLE public.scans
    ADD COLUMN IF NOT EXISTS owner_user_id UUID NULL,
    ADD COLUMN IF NOT EXISTS idempotency_key TEXT NULL,
    ADD COLUMN IF NOT EXISTS repo_full_name TEXT NULL,
    ADD COLUMN IF NOT EXISTS default_branch TEXT NULL,
    ADD COLUMN IF NOT EXISTS commit_sha TEXT NULL,
    ADD COLUMN IF NOT EXISTS repository_metadata JSONB NULL,
    ADD COLUMN IF NOT EXISTS provisional_score SMALLINT NULL,
    ADD COLUMN IF NOT EXISTS score_availability TEXT NULL,
    ADD COLUMN IF NOT EXISTS risk_level TEXT NULL,
    ADD COLUMN IF NOT EXISTS policy_fingerprint TEXT NULL,
    ADD COLUMN IF NOT EXISTS scanner_coverage JSONB NULL,
    ADD COLUMN IF NOT EXISTS ai_coverage JSONB NULL,
    ADD COLUMN IF NOT EXISTS warnings JSONB NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS report_digest TEXT NULL,
    ADD COLUMN IF NOT EXISTS execution_provenance TEXT NOT NULL DEFAULT 'production';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_scans_idempotency_key_not_blank') THEN
        ALTER TABLE public.scans
            ADD CONSTRAINT chk_scans_idempotency_key_not_blank CHECK (
                idempotency_key IS NULL OR char_length(trim(idempotency_key)) > 0
            );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_scans_repo_full_name_not_blank') THEN
        ALTER TABLE public.scans
            ADD CONSTRAINT chk_scans_repo_full_name_not_blank CHECK (
                repo_full_name IS NULL OR char_length(trim(repo_full_name)) > 0
            );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_scans_default_branch_not_blank') THEN
        ALTER TABLE public.scans
            ADD CONSTRAINT chk_scans_default_branch_not_blank CHECK (
                default_branch IS NULL OR char_length(trim(default_branch)) > 0
            );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_scans_commit_sha_hex') THEN
        ALTER TABLE public.scans
            ADD CONSTRAINT chk_scans_commit_sha_hex CHECK (
                commit_sha IS NULL OR commit_sha ~ '^[0-9a-f]{40}$'
            );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_scans_policy_fingerprint_hex') THEN
        ALTER TABLE public.scans
            ADD CONSTRAINT chk_scans_policy_fingerprint_hex CHECK (
                policy_fingerprint IS NULL OR policy_fingerprint ~ '^[0-9a-f]{64}$'
            );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_scans_report_digest_hex') THEN
        ALTER TABLE public.scans
            ADD CONSTRAINT chk_scans_report_digest_hex CHECK (
                report_digest IS NULL OR report_digest ~ '^[0-9a-f]{64}$'
            );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_scans_execution_provenance_valid') THEN
        ALTER TABLE public.scans
            ADD CONSTRAINT chk_scans_execution_provenance_valid CHECK (
                execution_provenance IN ('production', 'test_mock', 'test_synthetic')
            );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_scans_provisional_score_range') THEN
        ALTER TABLE public.scans
            ADD CONSTRAINT chk_scans_provisional_score_range CHECK (
                provisional_score IS NULL OR (provisional_score >= 0 AND provisional_score <= 100)
            );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_scans_score_availability_valid') THEN
        ALTER TABLE public.scans
            ADD CONSTRAINT chk_scans_score_availability_valid CHECK (
                score_availability IS NULL OR score_availability IN ('complete', 'provisional', 'unavailable')
            );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_scans_risk_level_valid') THEN
        ALTER TABLE public.scans
            ADD CONSTRAINT chk_scans_risk_level_valid CHECK (
                risk_level IS NULL OR risk_level IN (
                    'low_detected_risk',
                    'elevated_detected_risk',
                    'moderate_detected_risk',
                    'high_detected_risk',
                    'critical_detected_risk',
                    'unavailable'
                )
            );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_scans_score_lifecycle_consistency') THEN
        ALTER TABLE public.scans
            ADD CONSTRAINT chk_scans_score_lifecycle_consistency CHECK (
                score_availability IS NULL
                OR (
                    (
                        score_availability = 'complete'
                        AND trust_score IS NOT NULL
                        AND provisional_score IS NULL
                        AND status IN ('completed', 'analyzing', 'scoring')
                        AND (risk_level IS NULL OR risk_level <> 'unavailable')
                    )
                    OR (
                        score_availability = 'provisional'
                        AND trust_score IS NULL
                        AND provisional_score IS NOT NULL
                        AND status IN ('partial', 'analyzing', 'scoring')
                        AND (risk_level IS NULL OR risk_level <> 'unavailable')
                    )
                    OR (
                        score_availability = 'unavailable'
                        AND trust_score IS NULL
                        AND provisional_score IS NULL
                        AND status IN ('partial', 'failed', 'analyzing', 'scoring')
                        AND (risk_level IS NULL OR risk_level = 'unavailable')
                    )
                )
            );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_scans_completed_status_consistency') THEN
        ALTER TABLE public.scans
            ADD CONSTRAINT chk_scans_completed_status_consistency CHECK (
                status IN ('completed', 'partial', 'failed') OR completed_at IS NULL
            );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_scans_warnings_is_array') THEN
        ALTER TABLE public.scans
            ADD CONSTRAINT chk_scans_warnings_is_array CHECK (
                warnings IS NULL OR jsonb_typeof(warnings) = 'array'
            );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_scans_scanner_coverage_is_object') THEN
        ALTER TABLE public.scans
            ADD CONSTRAINT chk_scans_scanner_coverage_is_object CHECK (
                scanner_coverage IS NULL OR jsonb_typeof(scanner_coverage) = 'object'
            );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_scans_ai_coverage_is_object') THEN
        ALTER TABLE public.scans
            ADD CONSTRAINT chk_scans_ai_coverage_is_object CHECK (
                ai_coverage IS NULL OR jsonb_typeof(ai_coverage) = 'object'
            );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_scans_repository_metadata_is_object') THEN
        ALTER TABLE public.scans
            ADD CONSTRAINT chk_scans_repository_metadata_is_object CHECK (
                repository_metadata IS NULL OR jsonb_typeof(repository_metadata) = 'object'
            );
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_scans_owner_created_at_desc
    ON public.scans (owner_user_id, created_at DESC, id DESC)
    WHERE owner_user_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_scans_owner_status
    ON public.scans (owner_user_id, status)
    WHERE owner_user_id IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS uq_scans_owner_idempotency
    ON public.scans (owner_user_id, idempotency_key)
    WHERE owner_user_id IS NOT NULL AND idempotency_key IS NOT NULL;

-- Prevent finalized scans ('completed', 'partial', 'failed') from returning to unfinished states
CREATE OR REPLACE FUNCTION public.prevent_terminal_scan_regression()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF OLD.status IN ('completed', 'partial', 'failed') THEN
        IF NEW.status IS DISTINCT FROM OLD.status
           OR NEW.completed_at IS DISTINCT FROM OLD.completed_at
           OR NEW.report_digest IS DISTINCT FROM OLD.report_digest
           OR NEW.trust_score IS DISTINCT FROM OLD.trust_score
           OR NEW.provisional_score IS DISTINCT FROM OLD.provisional_score
           OR NEW.score_availability IS DISTINCT FROM OLD.score_availability
           OR NEW.total_findings IS DISTINCT FROM OLD.total_findings
           OR NEW.execution_provenance IS DISTINCT FROM OLD.execution_provenance
        THEN
            RAISE EXCEPTION 'DUPLICATE_FINALIZATION: Terminal scan % (%) cannot be reverted or modified.', OLD.id, OLD.status;
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.prevent_terminal_scan_regression() FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.prevent_terminal_scan_regression() TO service_role;

DROP TRIGGER IF EXISTS trg_scans_prevent_terminal_regression ON public.scans;
CREATE TRIGGER trg_scans_prevent_terminal_regression
    BEFORE UPDATE ON public.scans
    FOR EACH ROW
    EXECUTE FUNCTION public.prevent_terminal_scan_regression();

-- 2. Extend public.findings with Phase 7A AI enrichment fields and relative path integrity
ALTER TABLE public.findings
    ADD COLUMN IF NOT EXISTS potential_impact TEXT NULL,
    ADD COLUMN IF NOT EXISTS verification_steps JSONB NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS confidence_note TEXT NULL,
    ADD COLUMN IF NOT EXISTS enrichment_source TEXT NULL,
    ADD COLUMN IF NOT EXISTS enrichment_status TEXT NULL;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_findings_enrichment_source_valid') THEN
        ALTER TABLE public.findings
            ADD CONSTRAINT chk_findings_enrichment_source_valid CHECK (
                enrichment_source IS NULL OR enrichment_source IN ('llm', 'rule_based')
            );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_findings_enrichment_status_valid') THEN
        ALTER TABLE public.findings
            ADD CONSTRAINT chk_findings_enrichment_status_valid CHECK (
                enrichment_status IS NULL OR enrichment_status IN ('completed', 'fallback', 'unavailable')
            );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_findings_verification_steps_is_array') THEN
        ALTER TABLE public.findings
            ADD CONSTRAINT chk_findings_verification_steps_is_array CHECK (
                verification_steps IS NULL OR jsonb_typeof(verification_steps) = 'array'
            );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_findings_relative_path') THEN
        ALTER TABLE public.findings
            ADD CONSTRAINT chk_findings_relative_path CHECK (
                file !~ '^/'
                AND strpos(file, chr(92)) = 0
                AND file !~ '^[A-Za-z]:'
                AND file !~ '(^|/)\.\.(/|$)'
            );
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_findings_scan_created_at
    ON public.findings (scan_id, created_at ASC, id ASC);

-- 3. Extend public.score_breakdowns with raw penalty, category cap, and cap-applied attribution
ALTER TABLE public.score_breakdowns
    ADD COLUMN IF NOT EXISTS raw_penalty INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS penalty_cap INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS cap_applied BOOLEAN NOT NULL DEFAULT false;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_score_breakdowns_raw_penalty_non_negative') THEN
        ALTER TABLE public.score_breakdowns
            ADD CONSTRAINT chk_score_breakdowns_raw_penalty_non_negative CHECK (raw_penalty >= 0);
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_score_breakdowns_penalty_cap_non_negative') THEN
        ALTER TABLE public.score_breakdowns
            ADD CONSTRAINT chk_score_breakdowns_penalty_cap_non_negative CHECK (penalty_cap >= 0);
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_score_breakdowns_legacy_or_consistent') THEN
        ALTER TABLE public.score_breakdowns
            ADD CONSTRAINT chk_score_breakdowns_legacy_or_consistent CHECK (
                -- Preserves legacy Phase 2 rows with default (0, 0, false) attribution alongside strict Phase 7B math
                (raw_penalty = 0 AND penalty_cap = 0 AND cap_applied = false)
                OR (
                    raw_penalty >= 0
                    AND penalty_cap >= 0
                    AND penalty = least(raw_penalty, penalty_cap)
                    AND cap_applied = (raw_penalty > penalty_cap)
                )
            );
    END IF;
END $$;

-- 4. Transactional Final Report Persistence RPC
-- Deliberately uses PostgreSQL function transaction semantics (no BEGIN/COMMIT inside PL/pgSQL)
-- and SECURITY INVOKER with fixed search_path. All invalid states raise exceptions so the entire
-- call rolls back atomically.
CREATE OR REPLACE FUNCTION public.persist_final_scan_report(
    p_scan_id UUID,
    p_expected_owner_user_id UUID,
    p_execution_provenance TEXT,
    p_report_digest TEXT,
    p_final_status TEXT,
    p_repo_full_name TEXT,
    p_default_branch TEXT,
    p_commit_sha TEXT,
    p_repository_metadata JSONB,
    p_trust_score SMALLINT,
    p_provisional_score SMALLINT,
    p_score_availability TEXT,
    p_risk_level TEXT,
    p_scoring_version TEXT,
    p_policy_fingerprint TEXT,
    p_total_findings INTEGER,
    p_scanner_coverage JSONB,
    p_ai_coverage JSONB,
    p_warnings JSONB,
    p_findings JSONB,
    p_score_breakdowns JSONB,
    p_log_message TEXT
)
RETURNS TABLE (
    scan_id UUID,
    status TEXT,
    persisted_findings INTEGER,
    persisted_breakdowns INTEGER,
    idempotent_replay BOOLEAN
)
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
    c_v1_fingerprint CONSTANT TEXT := '12adbd1db925464e58db50949e3f649ee979e61fafa94d64cd280f2fb242b327';
    v_scan_row public.scans%ROWTYPE;
    v_existing_findings INTEGER;
    v_existing_breakdowns INTEGER;
    v_inserted_findings INTEGER := 0;
    v_upserted_breakdowns INTEGER := 0;
    v_declared_findings INTEGER := 0;
    v_breakdown_count INTEGER := 0;
    v_distinct_breakdown_categories INTEGER := 0;
    v_breakdown_finding_sum INTEGER := 0;
    v_effective_penalty_sum INTEGER := 0;
    v_expected_score INTEGER;
    v_invalid_finding_count INTEGER := 0;
    v_invalid_breakdown_count INTEGER := 0;
    v_category_mismatch_count INTEGER := 0;
    v_policy_mismatch_count INTEGER := 0;
    v_mock_scanner_count INTEGER := 0;
BEGIN
    IF p_scan_id IS NULL THEN
        RAISE EXCEPTION 'INVALID_PAYLOAD: p_scan_id is required.';
    END IF;

    IF p_expected_owner_user_id IS NULL THEN
        RAISE EXCEPTION 'OWNERSHIP_MISMATCH: p_expected_owner_user_id is required.';
    END IF;

    IF p_execution_provenance IS DISTINCT FROM 'production' THEN
        RAISE EXCEPTION 'PROVENANCE_FORBIDDEN: Non-production report provenance (%) cannot be persisted.', COALESCE(p_execution_provenance, '<null>');
    END IF;

    IF p_scanner_coverage IS NOT NULL AND pg_catalog.jsonb_typeof(p_scanner_coverage) <> 'object' THEN
        RAISE EXCEPTION 'INVALID_PAYLOAD: p_scanner_coverage must be a JSON object.';
    END IF;

    IF p_ai_coverage IS NOT NULL AND pg_catalog.jsonb_typeof(p_ai_coverage) <> 'object' THEN
        RAISE EXCEPTION 'INVALID_PAYLOAD: p_ai_coverage must be a JSON object.';
    END IF;

    IF p_repository_metadata IS NOT NULL AND pg_catalog.jsonb_typeof(p_repository_metadata) <> 'object' THEN
        RAISE EXCEPTION 'INVALID_PAYLOAD: p_repository_metadata must be a JSON object.';
    END IF;

    IF p_scanner_coverage IS NOT NULL AND pg_catalog.jsonb_typeof(p_scanner_coverage->'scanner_results') = 'array' THEN
        SELECT pg_catalog.count(*)
        INTO v_mock_scanner_count
        FROM pg_catalog.jsonb_array_elements(p_scanner_coverage->'scanner_results') AS sr
        WHERE pg_catalog.lower(COALESCE(sr->>'is_mock', 'false')) = 'true';

        IF v_mock_scanner_count > 0 THEN
            RAISE EXCEPTION 'PROVENANCE_FORBIDDEN: Scanner coverage contains mock execution results.';
        END IF;
    END IF;

    IF p_report_digest IS NULL OR p_report_digest !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'INVALID_PAYLOAD: Valid 64-character SHA-256 report_digest is required.';
    END IF;

    IF p_final_status IS NULL OR p_final_status NOT IN ('completed', 'partial', 'failed') THEN
        RAISE EXCEPTION 'INVALID_PAYLOAD: Invalid final scan status: %', COALESCE(p_final_status, '<null>');
    END IF;

    IF p_final_status = 'completed' THEN
        IF p_score_availability IS DISTINCT FROM 'complete'
           OR p_trust_score IS NULL
           OR p_trust_score < 0
           OR p_trust_score > 100
           OR p_provisional_score IS NOT NULL
           OR p_risk_level IS NULL
           OR p_risk_level = 'unavailable'
        THEN
            RAISE EXCEPTION 'INVALID_PAYLOAD: Completed scan status requires complete score_availability, valid trust_score, NULL provisional_score, and classified risk_level.';
        END IF;
    ELSIF p_final_status = 'partial' THEN
        IF p_trust_score IS NOT NULL THEN
            RAISE EXCEPTION 'INVALID_PAYLOAD: Partial scan status must keep official trust_score NULL.';
        END IF;
        IF p_score_availability = 'provisional' THEN
            IF p_provisional_score IS NULL
               OR p_provisional_score < 0
               OR p_provisional_score > 100
               OR p_risk_level IS NULL
               OR p_risk_level = 'unavailable'
            THEN
                RAISE EXCEPTION 'INVALID_PAYLOAD: Provisional score availability requires valid provisional_score and non-unavailable risk_level.';
            END IF;
        ELSIF p_score_availability = 'unavailable' THEN
            IF p_provisional_score IS NOT NULL OR p_risk_level IS DISTINCT FROM 'unavailable' THEN
                RAISE EXCEPTION 'INVALID_PAYLOAD: Unavailable score availability requires NULL provisional_score and risk_level=unavailable.';
            END IF;
        ELSE
            RAISE EXCEPTION 'INVALID_PAYLOAD: Partial scan status cannot use score_availability=%.', COALESCE(p_score_availability, '<null>');
        END IF;
    ELSIF p_final_status = 'failed' THEN
        IF p_score_availability IS DISTINCT FROM 'unavailable'
           OR p_trust_score IS NOT NULL
           OR p_provisional_score IS NOT NULL
           OR p_risk_level IS DISTINCT FROM 'unavailable'
        THEN
            RAISE EXCEPTION 'INVALID_PAYLOAD: Failed scan status requires score_availability=unavailable, NULL scores, and risk_level=unavailable.';
        END IF;
    END IF;

    IF p_total_findings IS NULL OR p_total_findings < 0 THEN
        RAISE EXCEPTION 'INVALID_PAYLOAD: p_total_findings must be a non-negative integer.';
    END IF;

    IF p_findings IS NOT NULL AND pg_catalog.jsonb_typeof(p_findings) <> 'array' THEN
        RAISE EXCEPTION 'INVALID_PAYLOAD: p_findings must be a JSON array.';
    END IF;

    IF p_score_breakdowns IS NOT NULL AND pg_catalog.jsonb_typeof(p_score_breakdowns) <> 'array' THEN
        RAISE EXCEPTION 'INVALID_PAYLOAD: p_score_breakdowns must be a JSON array.';
    END IF;

    IF p_warnings IS NOT NULL AND pg_catalog.jsonb_typeof(p_warnings) <> 'array' THEN
        RAISE EXCEPTION 'INVALID_PAYLOAD: p_warnings must be a JSON array.';
    END IF;

    IF p_final_status IN ('completed', 'partial') AND (p_commit_sha IS NULL OR p_commit_sha !~ '^[0-9a-f]{40}$') THEN
        RAISE EXCEPTION 'INVALID_PAYLOAD: Valid 40-character commit_sha is required for completed or partial scans.';
    END IF;

    -- Validate vibeguard-v1.0 scoring version and trusted policy fingerprint
    v_breakdown_count := pg_catalog.jsonb_array_length(COALESCE(p_score_breakdowns, '[]'::jsonb));
    IF p_scoring_version IS NOT NULL AND p_scoring_version IS DISTINCT FROM 'vibeguard-v1.0' THEN
        RAISE EXCEPTION 'INVALID_PAYLOAD: Unsupported scoring_version (%). Expected vibeguard-v1.0.', p_scoring_version;
    END IF;

    IF p_final_status IN ('completed', 'partial') OR v_breakdown_count > 0 THEN
        IF p_scoring_version IS DISTINCT FROM 'vibeguard-v1.0'
           OR p_policy_fingerprint IS DISTINCT FROM c_v1_fingerprint
        THEN
            RAISE EXCEPTION 'INVALID_PAYLOAD: Finalized report must match trusted vibeguard-v1.0 scoring_version and policy_fingerprint.';
        END IF;
    ELSIF p_policy_fingerprint IS NOT NULL AND p_policy_fingerprint IS DISTINCT FROM c_v1_fingerprint THEN
        RAISE EXCEPTION 'INVALID_PAYLOAD: Policy fingerprint does not match trusted vibeguard-v1.0 policy.';
    END IF;

    IF p_score_availability IN ('complete', 'provisional') AND v_breakdown_count IS DISTINCT FROM 7 THEN
        RAISE EXCEPTION 'INVALID_PAYLOAD: Scored reports must supply all 7 canonical category breakdowns (got %).', v_breakdown_count;
    END IF;

    -- Lock target scan row to serialize concurrent finalization attempts
    SELECT s.*
    INTO v_scan_row
    FROM public.scans AS s
    WHERE s.id = p_scan_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'RECORD_NOT_FOUND: Scan record % not found.', p_scan_id;
    END IF;

    IF v_scan_row.execution_provenance IS DISTINCT FROM 'production' THEN
        RAISE EXCEPTION 'PROVENANCE_FORBIDDEN: Stored scan % has non-production execution_provenance (%).', p_scan_id, COALESCE(v_scan_row.execution_provenance, '<null>');
    END IF;

    IF v_scan_row.owner_user_id IS NULL OR v_scan_row.owner_user_id IS DISTINCT FROM p_expected_owner_user_id THEN
        RAISE EXCEPTION 'OWNERSHIP_MISMATCH: Ownership mismatch for scan %.', p_scan_id;
    END IF;

    -- Explicit idempotent replay vs conflict check when scan is already terminal
    IF v_scan_row.status IN ('completed', 'partial', 'failed') THEN
        IF v_scan_row.report_digest IS NOT NULL
           AND v_scan_row.report_digest = p_report_digest
           AND v_scan_row.status = p_final_status
           AND v_scan_row.total_findings = p_total_findings
           AND v_scan_row.trust_score IS NOT DISTINCT FROM p_trust_score
           AND v_scan_row.provisional_score IS NOT DISTINCT FROM p_provisional_score
           AND v_scan_row.score_availability IS NOT DISTINCT FROM p_score_availability
           AND v_scan_row.risk_level IS NOT DISTINCT FROM p_risk_level
           AND v_scan_row.commit_sha IS NOT DISTINCT FROM p_commit_sha
           AND v_scan_row.scoring_version IS NOT DISTINCT FROM p_scoring_version
           AND v_scan_row.policy_fingerprint IS NOT DISTINCT FROM p_policy_fingerprint
           AND v_scan_row.execution_provenance = p_execution_provenance
           AND v_scan_row.warnings IS NOT DISTINCT FROM COALESCE(p_warnings, '[]'::jsonb)
           AND v_scan_row.scanner_coverage IS NOT DISTINCT FROM p_scanner_coverage
           AND v_scan_row.ai_coverage IS NOT DISTINCT FROM p_ai_coverage
           AND pg_catalog.jsonb_array_length(COALESCE(p_findings, '[]'::jsonb)) = v_scan_row.total_findings
        THEN
            SELECT pg_catalog.count(*)::INTEGER
            INTO v_existing_findings
            FROM public.findings AS f
            WHERE f.scan_id = p_scan_id;

            IF v_existing_findings IS DISTINCT FROM v_scan_row.total_findings THEN
                RAISE EXCEPTION 'INVALID_STATE: Persisted finding count mismatch on finalized scan %.', p_scan_id;
            END IF;

            SELECT pg_catalog.count(*)::INTEGER
            INTO v_existing_breakdowns
            FROM public.score_breakdowns AS sb
            WHERE sb.scan_id = p_scan_id;

            RETURN QUERY SELECT p_scan_id, v_scan_row.status, v_existing_findings, v_existing_breakdowns, true;
            RETURN;
        END IF;

        RAISE EXCEPTION 'DUPLICATE_FINALIZATION: Scan % is already finalized with status %.', p_scan_id, v_scan_row.status;
    END IF;

    -- Non-destructive guard: never delete or overwrite pre-existing findings
    SELECT pg_catalog.count(*)::INTEGER
    INTO v_existing_findings
    FROM public.findings AS f
    WHERE f.scan_id = p_scan_id;

    IF v_existing_findings > 0 THEN
        RAISE EXCEPTION 'INVALID_STATE: Findings already exist for scan %; destructive replacement forbidden.', p_scan_id;
    END IF;

    v_declared_findings := pg_catalog.jsonb_array_length(COALESCE(p_findings, '[]'::jsonb));
    IF p_total_findings IS DISTINCT FROM v_declared_findings THEN
        RAISE EXCEPTION 'INVALID_PAYLOAD: Finding count mismatch (declared %, payload %).', p_total_findings, v_declared_findings;
    END IF;

    IF v_declared_findings > 0 THEN
        SELECT pg_catalog.count(*)::INTEGER
        INTO v_invalid_finding_count
        FROM pg_catalog.jsonb_array_elements(p_findings) AS item
        WHERE item->>'type' IS NULL
           OR item->>'severity' IS NULL
           OR item->>'file' IS NULL
           OR item->>'line' IS NULL
           OR item->>'title' IS NULL
           OR item->>'redacted_evidence' IS NULL;

        IF v_invalid_finding_count > 0 THEN
            RAISE EXCEPTION 'INVALID_PAYLOAD: One or more findings are missing required attributes.';
        END IF;

        INSERT INTO public.findings (
            scan_id,
            type,
            severity,
            file,
            line,
            title,
            redacted_evidence,
            explanation,
            recommended_fix,
            fix_prompt,
            potential_impact,
            verification_steps,
            confidence_note,
            enrichment_source,
            enrichment_status
        )
        SELECT
            p_scan_id,
            item->>'type',
            item->>'severity',
            item->>'file',
            (item->>'line')::INTEGER,
            item->>'title',
            item->>'redacted_evidence',
            item->>'explanation',
            item->>'recommended_fix',
            item->>'fix_prompt',
            item->>'potential_impact',
            COALESCE(item->'verification_steps', '[]'::jsonb),
            item->>'confidence_note',
            item->>'enrichment_source',
            item->>'enrichment_status'
        FROM pg_catalog.jsonb_array_elements(p_findings) AS item;

        GET DIAGNOSTICS v_inserted_findings = ROW_COUNT;
    END IF;

    IF p_total_findings IS DISTINCT FROM v_inserted_findings THEN
        RAISE EXCEPTION 'INVALID_PAYLOAD: Inserted finding count mismatch (declared %, inserted %).', p_total_findings, v_inserted_findings;
    END IF;

    IF v_breakdown_count > 0 THEN
        SELECT pg_catalog.count(*)::INTEGER
        INTO v_invalid_breakdown_count
        FROM pg_catalog.jsonb_array_elements(p_score_breakdowns) AS item
        WHERE item->>'category' IS NULL
           OR item->>'finding_count' IS NULL
           OR item->>'raw_penalty' IS NULL
           OR item->>'penalty_cap' IS NULL
           OR item->>'effective_penalty' IS NULL
           OR item->>'cap_applied' IS NULL
           OR (item->>'category') NOT IN (
                  'fake_package',
                  'typosquat',
                  'known_vuln',
                  'secret',
                  'insecure_pattern',
                  'hidden_char',
                  'ai_config'
              )
           OR (item->>'finding_count')::INTEGER < 0
           OR (item->>'raw_penalty')::INTEGER < 0
           OR (item->>'penalty_cap')::INTEGER < 0
           OR (item->>'effective_penalty')::INTEGER < 0
           OR (item->>'effective_penalty')::INTEGER IS DISTINCT FROM LEAST((item->>'raw_penalty')::INTEGER, (item->>'penalty_cap')::INTEGER)
           OR (item->>'cap_applied')::BOOLEAN IS DISTINCT FROM ((item->>'raw_penalty')::INTEGER > (item->>'penalty_cap')::INTEGER);

        IF v_invalid_breakdown_count > 0 THEN
            RAISE EXCEPTION 'INVALID_PAYLOAD: Score breakdown contains NULL, invalid category, cap, or penalty arithmetic.';
        END IF;

        SELECT
            pg_catalog.count(*)::INTEGER,
            pg_catalog.count(DISTINCT (item->>'category'))::INTEGER,
            COALESCE(pg_catalog.sum((item->>'finding_count')::INTEGER), 0)::INTEGER,
            COALESCE(pg_catalog.sum((item->>'effective_penalty')::INTEGER), 0)::INTEGER
        INTO
            v_breakdown_count,
            v_distinct_breakdown_categories,
            v_breakdown_finding_sum,
            v_effective_penalty_sum
        FROM pg_catalog.jsonb_array_elements(p_score_breakdowns) AS item;

        IF v_distinct_breakdown_categories IS DISTINCT FROM v_breakdown_count
           OR v_distinct_breakdown_categories IS DISTINCT FROM 7
        THEN
            RAISE EXCEPTION 'INVALID_PAYLOAD: Score breakdowns must contain each of the 7 canonical categories exactly once.';
        END IF;

        IF v_breakdown_finding_sum IS DISTINCT FROM v_inserted_findings THEN
            RAISE EXCEPTION 'INVALID_PAYLOAD: Score breakdown finding count sum (%) does not match inserted findings (%).', v_breakdown_finding_sum, v_inserted_findings;
        END IF;

        -- Validate trusted vibeguard-v1.0 category caps and severity weights against inserted findings
        SELECT pg_catalog.count(*)::INTEGER
        INTO v_policy_mismatch_count
        FROM pg_catalog.jsonb_array_elements(p_score_breakdowns) AS item
        WHERE (item->>'penalty_cap')::INTEGER IS DISTINCT FROM (
                  CASE item->>'category'
                      WHEN 'fake_package' THEN 40
                      WHEN 'typosquat' THEN 30
                      WHEN 'known_vuln' THEN 50
                      WHEN 'secret' THEN 50
                      WHEN 'insecure_pattern' THEN 40
                      WHEN 'hidden_char' THEN 25
                      WHEN 'ai_config' THEN 35
                      ELSE -1
                  END
              )
           OR (item->>'raw_penalty')::INTEGER IS DISTINCT FROM COALESCE((
                  SELECT pg_catalog.sum(
                      CASE f.severity
                          WHEN 'critical' THEN 25
                          WHEN 'high' THEN 15
                          WHEN 'medium' THEN 7
                          WHEN 'low' THEN 2
                          ELSE -1
                      END
                  )::INTEGER
                  FROM public.findings AS f
                  WHERE f.scan_id = p_scan_id
                    AND f.type = (item->>'category')
              ), 0);

        IF v_policy_mismatch_count > 0 THEN
            RAISE EXCEPTION 'INVALID_PAYLOAD: Score breakdowns do not match trusted vibeguard-v1.0 severity weights or category caps.';
        END IF;

        SELECT pg_catalog.count(*)::INTEGER
        INTO v_category_mismatch_count
        FROM pg_catalog.jsonb_array_elements(p_score_breakdowns) AS item
        WHERE (item->>'finding_count')::INTEGER IS DISTINCT FROM (
            SELECT pg_catalog.count(*)::INTEGER
            FROM public.findings AS f
            WHERE f.scan_id = p_scan_id
              AND f.type = (item->>'category')
        );

        IF v_category_mismatch_count > 0 THEN
            RAISE EXCEPTION 'INVALID_PAYLOAD: Score breakdown category counts do not match inserted findings.';
        END IF;

        v_expected_score := GREATEST(0, LEAST(100, 100 - v_effective_penalty_sum));
        IF p_score_availability = 'complete' AND p_trust_score IS DISTINCT FROM v_expected_score::SMALLINT THEN
            RAISE EXCEPTION 'INVALID_PAYLOAD: Official trust_score (%) does not match breakdown penalty calculation (%).', p_trust_score, v_expected_score;
        ELSIF p_score_availability = 'provisional' AND p_provisional_score IS DISTINCT FROM v_expected_score::SMALLINT THEN
            RAISE EXCEPTION 'INVALID_PAYLOAD: Provisional score (%) does not match breakdown penalty calculation (%).', p_provisional_score, v_expected_score;
        END IF;

        INSERT INTO public.score_breakdowns (
            scan_id,
            category,
            penalty,
            raw_penalty,
            penalty_cap,
            cap_applied,
            finding_count
        )
        SELECT
            p_scan_id,
            item->>'category',
            (item->>'effective_penalty')::INTEGER,
            (item->>'raw_penalty')::INTEGER,
            (item->>'penalty_cap')::INTEGER,
            (item->>'cap_applied')::BOOLEAN,
            (item->>'finding_count')::INTEGER
        FROM pg_catalog.jsonb_array_elements(p_score_breakdowns) AS item
        ON CONFLICT ON CONSTRAINT uq_score_breakdowns_scan_category
        DO UPDATE SET
            penalty = EXCLUDED.penalty,
            raw_penalty = EXCLUDED.raw_penalty,
            penalty_cap = EXCLUDED.penalty_cap,
            cap_applied = EXCLUDED.cap_applied,
            finding_count = EXCLUDED.finding_count;

        GET DIAGNOSTICS v_upserted_breakdowns = ROW_COUNT;
    END IF;

    UPDATE public.scans AS s
    SET
        status = p_final_status,
        repo_full_name = COALESCE(p_repo_full_name, s.repo_full_name),
        default_branch = COALESCE(p_default_branch, s.default_branch),
        commit_sha = COALESCE(p_commit_sha, s.commit_sha),
        repository_metadata = COALESCE(p_repository_metadata, s.repository_metadata),
        trust_score = p_trust_score,
        provisional_score = p_provisional_score,
        score_availability = p_score_availability,
        risk_level = p_risk_level,
        scoring_version = COALESCE(p_scoring_version, s.scoring_version),
        policy_fingerprint = COALESCE(p_policy_fingerprint, s.policy_fingerprint),
        total_findings = v_inserted_findings,
        scanner_coverage = COALESCE(p_scanner_coverage, s.scanner_coverage),
        ai_coverage = COALESCE(p_ai_coverage, s.ai_coverage),
        warnings = COALESCE(p_warnings, '[]'::jsonb),
        report_digest = p_report_digest,
        execution_provenance = p_execution_provenance,
        completed_at = pg_catalog.now()
    WHERE s.id = p_scan_id;

    INSERT INTO public.scan_logs (scan_id, stage, status, sanitized_message)
    VALUES (
        p_scan_id,
        'persistence',
        p_final_status,
        COALESCE(NULLIF(pg_catalog.btrim(p_log_message), ''), 'Final scan report persisted atomically.')
    );

    RETURN QUERY SELECT p_scan_id, p_final_status, v_inserted_findings, v_upserted_breakdowns, false;
END;
$$;

REVOKE ALL ON FUNCTION public.persist_final_scan_report(
    UUID, UUID, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, JSONB, SMALLINT, SMALLINT, TEXT, TEXT, TEXT, TEXT, INTEGER, JSONB, JSONB, JSONB, JSONB, JSONB, TEXT
) FROM PUBLIC, anon, authenticated;

GRANT EXECUTE ON FUNCTION public.persist_final_scan_report(
    UUID, UUID, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, JSONB, SMALLINT, SMALLINT, TEXT, TEXT, TEXT, TEXT, INTEGER, JSONB, JSONB, JSONB, JSONB, JSONB, TEXT
) TO service_role;

COMMIT;
