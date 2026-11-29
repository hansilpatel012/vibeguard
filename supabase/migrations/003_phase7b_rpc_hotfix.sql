-- VibeGuard Phase 7B Live PostgreSQL RPC Hotfix (DO NOT APPLY WITHOUT EXPLICIT APPROVAL)
-- Target: supabase/migrations/003_phase7b_rpc_hotfix.sql
-- Ordering: Apply AFTER 001_initial_schema.sql and 002_phase7_report_persistence.sql.
-- Purpose:
--   1. Fix SQLSTATE 42883 (`function pg_catalog.least(integer, integer) does not exist`) caused by
--      schema-qualifying PostgreSQL SQL keyword expressions `LEAST(...)` and `GREATEST(...)`.
--   2. Harden explicit NULL checks for `p_final_status`, `p_findings` required fields,
--      `p_score_breakdowns` attributes, and JSON object types, plus full table aliasing.
--   3. Preserve exact 22-parameter signature, SECURITY INVOKER, fixed search_path, row locking,
--      scoring policy invariants (`vibeguard-v1.0`), idempotent replay, and service_role-only grants.

BEGIN;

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
