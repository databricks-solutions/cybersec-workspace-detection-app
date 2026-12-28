# Databricks notebook source
# MAGIC %run ../../../lib/common

# COMMAND ----------

# MAGIC %md
# MAGIC Generated from `lakewatch/rules/cwdf_sql_burst_new_client_or_volume.yaml` by `lakewatch/tools/build_family_assets.py`.
# MAGIC Do not edit: change the rule, then run the script. The Genie Agent function `detect_sql_burst_new_client_or_volume`
# MAGIC (`genie-agent/functions/05_attack_families.sql`) runs the same SQL.

# COMMAND ----------

# MAGIC %md
# MAGIC ```yaml
# MAGIC dscc:
# MAGIC   author: Arun Pamulapati - Databricks
# MAGIC   created: '2026-12-02T12:00:00'
# MAGIC   modified: '2026-12-02T12:00:00'
# MAGIC   uuid: 298e32de-8c9c-564a-8729-32a0c843382c
# MAGIC   content_type: detection
# MAGIC   detection:
# MAGIC     name: SQL Burst New Client Or Volume
# MAGIC     description: SQL statements from a client application new to the principal, statement
# MAGIC       or row volume far above its own baseline, or a bulk-dump shape (hash-sharded reads).
# MAGIC     objective: 'SQL over a warehouse is a main exfiltration path, and system.query.history
# MAGIC       is the only system table that sees it: the audit log has no row for most Statement Execution
# MAGIC       API reads. Per principal (executed_by), client application and hour in the run window,
# MAGIC       the rule reports: at least 20 statements through a client the principal never used in
# MAGIC       the 32 days before (for example the Statement Execution API from curl or urllib where
# MAGIC       its history is a JDBC/ODBC driver or a BI tool); more statements than both 500 and 10
# MAGIC       times its 99th-percentile hour; at least 20 statements returning more rows than 10 times
# MAGIC       its 99th-percentile hour; or at least 10 hash-sharded statements (pmod(xxhash64(...))),
# MAGIC       a bulk-dump pattern. All arms but the last need at least 7 days of history for the principal:
# MAGIC       a new principal''s first runs have no baseline. Statement text is only counted, never
# MAGIC       returned. query.history has no source IP; correlate with the principal''s token logins
# MAGIC       in the same minutes. False positives: a new BI tool or driver; a backfill job.'
# MAGIC     taxonomy:
# MAGIC     - MITRE.T1567.Exfiltration_Over_Web_Service
# MAGIC     - MITRE.T1213.Data_from_Information_Repositories
# MAGIC     fidelity: medium
# MAGIC     category: DETECTION
# MAGIC     false_positives: see objective
# MAGIC     severity: high
# MAGIC     platform:
# MAGIC     - databricks
# MAGIC dscc-tests:
# MAGIC   tests:
# MAGIC   - function: sql_burst_new_client_or_volume
# MAGIC     input:
# MAGIC       earliest: '2026-11-01'
# MAGIC       latest: '2026-11-02'
# MAGIC     expect:
# MAGIC       count: '>=0'
# MAGIC       schema: []
# MAGIC       data: null
# MAGIC     mocked_inputs:
# MAGIC     - table: system.query.history
# MAGIC       path: None
# MAGIC ```

# COMMAND ----------

@detect(output=Output.asDataFrame)
def sql_burst_new_client_or_volume(earliest: str = None, latest: str = None):
    """cwdf_sql_burst_new_client_or_volume over [earliest, latest). History windows end before earliest, as in a Lakewatch run."""
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    earliest = earliest or (now - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    latest = latest or now.strftime("%Y-%m-%d %H:%M:%S")

    query_history = spark.table("system.query.history")

    query = r"""
        WITH h AS (
          SELECT executed_by, coalesce(client_application, 'unknown') AS client, date_trunc('HOUR', start_time) AS hr,
                 count(*) AS statements, count(DISTINCT compute.warehouse_id) AS warehouses,
                 sum(produced_rows) AS rows_out, sum(read_bytes) AS bytes_read,
                 count_if(lower(statement_text) RLIKE 'pmod\\s*[(]\\s*(xx)?hash(64)?[(]') AS hash_shards,
                 max(start_time) AS last_time
          FROM {query_history}
          WHERE start_time >= (CAST(:window_start AS TIMESTAMP) - INTERVAL 45990 MINUTES) AND start_time < CAST(:window_end AS TIMESTAMP)
            AND executed_by IS NOT NULL
            -- This rule's own text, run by the Lakewatch rule runner, is not a bulk dump. The marker counts only for the
            -- rules' run-as principal, so a comment can't hide a dump.
            AND NOT (executed_by = current_user() AND lower(coalesce(statement_text, '')) LIKE '%hash_shards%')
          GROUP BY executed_by, coalesce(client_application, 'unknown'), date_trunc('HOUR', start_time)
        ),
        p AS (
          SELECT executed_by, percentile(statements, 0.99) AS p99_statements, percentile(rows_out, 0.99) AS p99_rows
          FROM h WHERE hr < (CAST(:window_start AS TIMESTAMP) - INTERVAL 30 MINUTES) GROUP BY executed_by
        ),
        c AS (SELECT DISTINCT executed_by, client FROM h WHERE hr < (CAST(:window_start AS TIMESTAMP) - INTERVAL 30 MINUTES)),
        aged AS (SELECT executed_by FROM h GROUP BY executed_by HAVING min(hr) < (CAST(:window_start AS TIMESTAMP) - INTERVAL 9990 MINUTES)),
        findings AS (
          SELECT h.last_time AS event_time, h.executed_by AS actor,
                 CASE WHEN h.executed_by RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$' THEN 'sp' ELSE 'user' END AS actor_kind,
                 h.client AS client, h.hr AS hr, h.statements AS statements, h.warehouses AS warehouses,
                 h.rows_out AS rows_out, h.bytes_read AS bytes_read, h.hash_shards AS hash_shards,
                 c.client IS NULL AS new_client, round(coalesce(p.p99_statements, 0), 1) AS p99_statements
          FROM h
          LEFT JOIN p ON p.executed_by = h.executed_by
          LEFT JOIN c ON c.executed_by = h.executed_by AND c.client = h.client
          WHERE (h.last_time >= CAST(:window_start AS TIMESTAMP) AND h.last_time < CAST(:window_end AS TIMESTAMP))
            AND ((c.client IS NULL AND h.statements >= 20 AND h.executed_by IN (SELECT executed_by FROM aged))
                 OR (h.executed_by IN (SELECT executed_by FROM aged) AND h.statements > greatest(500, 10 * coalesce(p.p99_statements, 0)))
                 OR (h.executed_by IN (SELECT executed_by FROM aged) AND h.rows_out > 10 * coalesce(p.p99_rows, 0) AND h.statements >= 20)
                 OR h.hash_shards >= 10)
        )
        SELECT * FROM findings
    """
    return spark.sql(query, args={"window_start": earliest, "window_end": latest}, query_history=query_history)

# COMMAND ----------

if __name__ == "__main__" or dbutils.widgets.get("earliest"):
    earliest, latest = get_time_range_from_widgets()
    display(sql_burst_new_client_or_volume(
        earliest=dbutils.widgets.get("earliest"),
        latest=dbutils.widgets.get("latest")
    ))
# COMMAND ----------
