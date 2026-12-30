-- =============================================================================
-- Genie Agent Trusted Assets -- calibration scorecard (per-customer noise)
-- =============================================================================
-- Reads the scorecard that lakewatch/tools/calibrate.py writes to the customer's own
-- catalog (<catalog>.<schema>.cwd_rule_scorecard). It is not a detection: it answers
-- "which detections should I enable first?" and "how noisy is X on our data?".
--
-- Returns the latest calibration row per rule (latest run_at).
-- ${CATALOG} and ${SCHEMA} are filled in by genie-agent/deploy/install.py (--catalog/--schema) when the space is built. Calibration measures noise only; it
-- cannot show that the environment is clean, and nothing here suppresses an alert.
-- =============================================================================

-- -----------------------------------------------------------------------------
-- detect_rule_scorecard: the latest calibration row for every rule, quietest first.
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ${CATALOG}.${SCHEMA}.detect_rule_scorecard()
RETURNS TABLE (
  rule_name           STRING    COMMENT 'Detection (rule) name',
  measured_on         DATE      COMMENT 'UTC date the calibration ran',
  days_completed      INT       COMMENT 'Days with a result, out of days_planned. Missing days are unknown, not quiet',
  days_planned        INT       COMMENT 'Days calibrated',
  coverage            DOUBLE    COMMENT 'days_completed / days_planned',
  alerts_per_week     DOUBLE    COMMENT 'Expected alerts per week on this environment (median day x 7)',
  alerts_per_week_p90 DOUBLE    COMMENT 'A busy week (90th percentile day x 7)',
  top_source_kind     STRING    COMMENT 'principal or src_ip: what produced most of the alerts',
  top_source          STRING    COMMENT 'The single noisiest principal or source IP',
  top_source_share    DOUBLE    COMMENT 'Share of this rule alerts from top_source'
)
COMMENT 'Measured noise of each detection on THIS environment, from its own audit log over the last 14 days: expected alerts per week, a busy week, the coverage of the measurement, and the single noisiest principal or IP. Use for: which detections should I enable first, how noisy is this detection on our data, which detections are safe to turn on, how many alerts per week would we get, what is the noisiest source, which rules are noisy, calibration, scorecard, alert budget, detections not yet calibrated, which rules have incomplete coverage. Calibration measures noise, not whether the environment is clean.'
RETURN
  SELECT rule_name, measured_on, days_completed, days_planned, coverage,
         alerts_per_week, alerts_per_week_p90, top_source_kind, top_source, top_source_share
  FROM (
    SELECT s.*, row_number() OVER (PARTITION BY s.rule_name ORDER BY s.run_at DESC) AS latest
    FROM ${CATALOG}.${SCHEMA}.cwd_rule_scorecard AS s
  ) AS ranked
  WHERE latest = 1
  ORDER BY alerts_per_week ASC NULLS LAST, rule_name
