# Databricks notebook source
# MAGIC %run ../../../lib/common

# COMMAND ----------

# MAGIC %md
# MAGIC Generated from `lakewatch/rules/cwdf_staged_code_one_time_run.yaml` by `lakewatch/tools/build_family_assets.py`.
# MAGIC Do not edit: change the rule, then run the script. The Genie Agent function `detect_staged_code_one_time_run`
# MAGIC (`genie-agent/functions/05_attack_families.sql`) runs the same SQL.

# COMMAND ----------

# MAGIC %md
# MAGIC ```yaml
# MAGIC dscc:
# MAGIC   author: Arun Pamulapati - Databricks
# MAGIC   created: '2026-12-02T12:00:00'
# MAGIC   modified: '2026-12-02T12:00:00'
# MAGIC   uuid: d288f53b-8b72-52de-a4b2-e6af74eb9151
# MAGIC   content_type: detection
# MAGIC   detection:
# MAGIC     name: Staged Code One Time Run
# MAGIC     description: Code staged and run once from a new source -- import or upload, a one-time
# MAGIC       run or a create-and-run job, then the run output fetched or the code deleted, by one
# MAGIC       principal and IP with no run history from that IP.
# MAGIC     objective: 'How actors run code on customer compute without the Command Execution API:
# MAGIC       import a notebook or upload a script, submit a one-time run (or create and run a job),
# MAGIC       read the result through getRunOutput, and delete the evidence. Per principal and public
# MAGIC       source IP in the run window, the rule reports at least one run (submitRun, runNow) with
# MAGIC       staging (importNotebook, workspace import, dbfs put) or a job creation, and an output
# MAGIC       read or a delete, when the principal never submitted a run from that IP in the 32 days
# MAGIC       before. CI/CD also imports and runs, but from fixed runner egress with a long history.'
# MAGIC     taxonomy:
# MAGIC     - MITRE.T1651.Cloud_Administration_Command
# MAGIC     - MITRE.T1070.Indicator_Removal
# MAGIC     fidelity: medium
# MAGIC     category: DETECTION
# MAGIC     benign_scenarios:
# MAGIC     - scenario: A developer's first deployment from a new network that imports a notebook,
# MAGIC         runs it and reads the output.
# MAGIC       allowlist_hint: principal
# MAGIC     - scenario: New CI runners that import code, run it and read the output from fresh egress.
# MAGIC       allowlist_hint: src_ip
# MAGIC     severity: high
# MAGIC     consequence: code_execution
# MAGIC     platform:
# MAGIC     - databricks
# MAGIC dscc-tests:
# MAGIC   tests:
# MAGIC   - function: staged_code_one_time_run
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
def staged_code_one_time_run(earliest: str = None, latest: str = None):
    """cwdf_staged_code_one_time_run over [earliest, latest). History windows end before earliest, as in a Lakewatch run."""
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    earliest = earliest or (now - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    latest = latest or now.strftime("%Y-%m-%d %H:%M:%S")

    audit = spark.table("system.access.audit")

    query = r"""
        WITH s AS (
          SELECT a.user_identity.email AS actor, a.source_ip_address AS src_ip, a.service_name, a.action_name, a.event_time,
                 a.user_agent
          FROM {audit} AS a
          WHERE a.event_time >= (CAST(:window_start AS TIMESTAMP) - INTERVAL 45990 MINUTES) AND a.event_time < CAST(:window_end AS TIMESTAMP)
            AND ((a.service_name = 'notebook' AND a.action_name IN ('importNotebook', 'deleteNotebook'))
                 OR (a.service_name = 'dbfs' AND a.action_name = 'put')
                 OR (a.service_name = 'workspace' AND a.action_name IN ('import', 'delete'))
                 OR (a.service_name = 'jobs' AND a.action_name IN ('create', 'runNow', 'submitRun', 'getRunOutput', 'delete')))
            AND a.source_ip_address IS NOT NULL AND NOT a.source_ip_address RLIKE '^(10[.]|192[.]168[.]|172[.](1[6-9]|2[0-9]|3[01])[.]|100[.](6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])[.]|127[.])'
        ),
        hist AS (
          SELECT DISTINCT actor, src_ip FROM s
          WHERE event_time < (CAST(:window_start AS TIMESTAMP) - INTERVAL 30 MINUTES) AND action_name IN ('submitRun', 'runNow')
        ),
        findings AS (
          SELECT max(s.event_time) AS event_time, s.actor AS actor,
                 CASE WHEN s.actor RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$' THEN 'sp' ELSE 'user' END AS actor_kind,
                 s.src_ip AS src_ip,
                 count_if(s.action_name IN ('importNotebook', 'put', 'import')) AS staged,
                 count_if(s.service_name = 'jobs' AND s.action_name = 'create') AS job_creates,
                 count_if(s.action_name IN ('submitRun', 'runNow')) AS runs,
                 count_if(s.action_name = 'getRunOutput') AS outputs,
                 count_if(s.action_name IN ('deleteNotebook', 'delete')) AS deletes,
                 max_by(s.user_agent, s.event_time) AS user_agent,
                 min(s.event_time) AS first_time
          FROM s
          LEFT ANTI JOIN hist AS h ON h.actor = s.actor AND h.src_ip = s.src_ip
          WHERE (s.event_time >= CAST(:window_start AS TIMESTAMP) AND s.event_time < CAST(:window_end AS TIMESTAMP))
          GROUP BY s.actor, s.src_ip
          HAVING count_if(s.action_name IN ('submitRun', 'runNow')) > 0
             AND (count_if(s.action_name IN ('importNotebook', 'put', 'import')) > 0
                  OR count_if(s.service_name = 'jobs' AND s.action_name = 'create') > 0)
             AND (count_if(s.action_name = 'getRunOutput') > 0 OR count_if(s.action_name IN ('deleteNotebook', 'delete')) > 0)
        )
        SELECT * FROM findings
    """
    return spark.sql(query, args={"window_start": earliest, "window_end": latest}, audit=audit)

# COMMAND ----------

if __name__ == "__main__" or dbutils.widgets.get("earliest"):
    earliest, latest = get_time_range_from_widgets()
    display(staged_code_one_time_run(
        earliest=dbutils.widgets.get("earliest"),
        latest=dbutils.widgets.get("latest")
    ))
# COMMAND ----------
