# Databricks notebook source
# MAGIC %run ../../../lib/common

# COMMAND ----------

# MAGIC %md
# MAGIC Generated from `lakewatch/rules/cwdf_run_output_and_query_history_harvest.yaml` by `lakewatch/tools/build_family_assets.py`.
# MAGIC Do not edit: change the rule, then run the script. The Genie Agent function `detect_run_output_and_query_history_harvest`
# MAGIC (`genie-agent/functions/05_attack_families.sql`) runs the same SQL.

# COMMAND ----------

# MAGIC %md
# MAGIC ```yaml
# MAGIC dscc:
# MAGIC   author: Arun Pamulapati - Databricks
# MAGIC   created: '2026-12-02T12:00:00'
# MAGIC   modified: '2026-12-02T12:00:00'
# MAGIC   uuid: fae5199c-bfd3-5803-b346-95184381c1ae
# MAGIC   content_type: detection
# MAGIC   detection:
# MAGIC     name: Run Output And Query History Harvest
# MAGIC     description: Bulk harvest of other principals' SQL query history or job run output by
# MAGIC       one principal from a public IP.
# MAGIC     objective: 'Query history returns other users'' SQL text (which can carry credentials
# MAGIC       and table names) and run output returns whatever jobs printed, including secrets; orchestrators
# MAGIC       poll output only for runs they started, and successfully. Per principal and public source
# MAGIC       IP in the run window, the rule reports at least 200 listHistoryQueries or getHistoryQuery
# MAGIC       calls, or getRunOutput over at least 100 distinct run IDs (fail_ratio shows how many
# MAGIC       were refused: enumerating runs it did not start fails often). False positives: monitoring
# MAGIC       tools that poll run output; query history exporters.'
# MAGIC     taxonomy:
# MAGIC     - MITRE.T1213.Data_from_Information_Repositories
# MAGIC     - MITRE.T1552.Unsecured_Credentials
# MAGIC     fidelity: medium
# MAGIC     category: DETECTION
# MAGIC     false_positives: see objective
# MAGIC     severity: medium
# MAGIC     platform:
# MAGIC     - databricks
# MAGIC dscc-tests:
# MAGIC   tests:
# MAGIC   - function: run_output_and_query_history_harvest
# MAGIC     input:
# MAGIC       earliest: '2026-11-01'
# MAGIC       latest: '2026-11-02'
# MAGIC     expect:
# MAGIC       count: '>=0'
# MAGIC       schema: []
# MAGIC       data: null
# MAGIC     mocked_inputs:
# MAGIC     - table: system.access.audit
# MAGIC       path: None
# MAGIC ```

# COMMAND ----------

@detect(output=Output.asDataFrame)
def run_output_and_query_history_harvest(earliest: str = None, latest: str = None):
    """cwdf_run_output_and_query_history_harvest over [earliest, latest). History windows end before earliest, as in a Lakewatch run."""
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    earliest = earliest or (now - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    latest = latest or now.strftime("%Y-%m-%d %H:%M:%S")

    audit = spark.table("system.access.audit")

    query = r"""
        WITH findings AS (
          SELECT max(a.event_time) AS event_time, a.user_identity.email AS actor,
                 CASE WHEN a.user_identity.email RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$' THEN 'sp' ELSE 'user' END AS actor_kind,
                 a.source_ip_address AS src_ip,
                 CASE WHEN a.action_name = 'getRunOutput' THEN 'getRunOutput' ELSE 'query_history' END AS action,
                 count(*) AS events,
                 count(DISTINCT a.request_params['run_id']) AS distinct_runs,
                 round(avg(CASE WHEN a.response.status_code = 200 THEN 0 ELSE 1 END), 2) AS fail_ratio,
                 min(a.event_time) AS first_time
          FROM {audit} AS a
          WHERE (a.event_time >= CAST(:window_start AS TIMESTAMP) AND a.event_time < CAST(:window_end AS TIMESTAMP))
            AND a.action_name IN ('listHistoryQueries', 'getHistoryQuery', 'getRunOutput')
            AND a.source_ip_address IS NOT NULL AND NOT a.source_ip_address RLIKE '^(::ffff:)?(10[.]|192[.]168[.]|172[.](1[6-9]|2[0-9]|3[01])[.]|100[.](6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])[.]|127[.])|^[fF][cCdD][0-9a-fA-F]*:|^[fF][eE][89abAB][0-9a-fA-F]*:|^::1$'
          -- listHistoryQueries and getHistoryQuery count together: 150 of each is 300 query-history calls
          GROUP BY a.user_identity.email, a.source_ip_address,
                   CASE WHEN a.action_name = 'getRunOutput' THEN 'getRunOutput' ELSE 'query_history' END
          HAVING (max(a.action_name) <> 'getRunOutput' AND count(*) >= 200)
              OR (max(a.action_name) = 'getRunOutput' AND count(DISTINCT a.request_params['run_id']) >= 100)
        )
        SELECT * FROM findings
    """
    return spark.sql(query, args={"window_start": earliest, "window_end": latest}, audit=audit)

# COMMAND ----------

if __name__ == "__main__" or dbutils.widgets.get("earliest"):
    earliest, latest = get_time_range_from_widgets()
    display(run_output_and_query_history_harvest(
        earliest=dbutils.widgets.get("earliest"),
        latest=dbutils.widgets.get("latest")
    ))
# COMMAND ----------
