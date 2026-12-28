# Databricks notebook source
# MAGIC %run ../../../lib/common

# COMMAND ----------

# MAGIC %md
# MAGIC Generated from `lakewatch/rules/cwdf_sql_credential_hunting.yaml` by `lakewatch/tools/build_family_assets.py`.
# MAGIC Do not edit: change the rule, then run the script. The Genie Agent function `detect_sql_credential_hunting`
# MAGIC (`genie-agent/functions/05_attack_families.sql`) runs the same SQL.

# COMMAND ----------

# MAGIC %md
# MAGIC ```yaml
# MAGIC dscc:
# MAGIC   author: Arun Pamulapati - Databricks
# MAGIC   created: '2026-12-02T12:00:00'
# MAGIC   modified: '2026-12-02T12:00:00'
# MAGIC   uuid: f6e17f1b-1300-5558-b974-28b7b0de4489
# MAGIC   content_type: detection
# MAGIC   detection:
# MAGIC     name: SQL Credential Hunting
# MAGIC     description: SQL that hunts for credentials -- information_schema searches for credential-named
# MAGIC       tables or columns, SELECTs of credential columns, read_files() content greps for key
# MAGIC       formats, or repeated secret() calls.
# MAGIC     objective: 'Credential hunting through SQL. Reads system.query.history. Per principal,
# MAGIC       client application and hour in the run window, the rule counts statements that search
# MAGIC       information_schema with LIKE/RLIKE/ILIKE for secret, password, token, api_key, private_key,
# MAGIC       access_key or credential; select a password, api_key, access_key or client_secret column;
# MAGIC       grep file contents through read_files() for key formats (dapi, AKIA, ghp_, sk-, private
# MAGIC       key, jdbc:); and call secret(). It reports one hunting statement, or at least 3 statements
# MAGIC       that call secret(). Statement text is used to classify and never returned: it can hold
# MAGIC       the values found. False positives: data-governance and classification scanners on a
# MAGIC       schedule (add their principals to the allow-list table).'
# MAGIC     taxonomy:
# MAGIC     - MITRE.T1552.Unsecured_Credentials
# MAGIC     - MITRE.T1083.File_and_Directory_Discovery
# MAGIC     fidelity: medium
# MAGIC     category: DETECTION
# MAGIC     false_positives: see objective
# MAGIC     severity: medium
# MAGIC     platform:
# MAGIC     - databricks
# MAGIC dscc-tests:
# MAGIC   tests:
# MAGIC   - function: sql_credential_hunting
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
def sql_credential_hunting(earliest: str = None, latest: str = None):
    """cwdf_sql_credential_hunting over [earliest, latest). History windows end before earliest, as in a Lakewatch run."""
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    earliest = earliest or (now - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    latest = latest or now.strftime("%Y-%m-%d %H:%M:%S")

    query_history = spark.table("system.query.history")

    query = r"""
        WITH q AS (
          SELECT executed_by, client_application, start_time, statement_id, lower(statement_text) AS t
          FROM {query_history}
          WHERE (start_time >= CAST(:window_start AS TIMESTAMP) AND start_time < CAST(:window_end AS TIMESTAMP))
            AND statement_text IS NOT NULL
            -- This rule's own text, run by the Lakewatch rule runner, is not a hunt. The marker counts only for the
            -- rules' run-as principal, so a comment can't hide a hunt. Add other tools to the allow-list table.
            AND NOT (executed_by = current_user() AND lower(statement_text) LIKE '%schema_searches%')
        ),
        scored AS (
          SELECT executed_by, client_application, date_trunc('HOUR', start_time) AS hr,
                 count_if(t LIKE '%information_schema%'
                          AND t RLIKE '(secret|passw|api_?key|private_key|access_key|client_secret|refresh_token|credential|token)'
                          AND t RLIKE '\\b(like|rlike|ilike|regexp)\\b') AS schema_searches,
                 count_if(t RLIKE 'select\\s[^;]*\\b(password|passwd|api_key|apikey|access_key|client_secret)\\b') AS credential_selects,
                 count_if(t LIKE '%read_files(%'
                          AND t RLIKE '(dapi|akia|ghp_|sk-|secret|passw|token|account_?key|private key|jdbc:)') AS read_files_greps,
                 count_if(t RLIKE '\\bsecret\\s*\\(') AS secret_fn_calls,
                 min(start_time) AS first_time, max(start_time) AS event_time,
                 concat_ws(', ', slice(array_sort(collect_set(statement_id)), 1, 10)) AS statement_ids
          FROM q
          GROUP BY executed_by, client_application, date_trunc('HOUR', start_time)
        ),
        findings AS (
          SELECT event_time, executed_by AS actor,
                 CASE WHEN executed_by RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$' THEN 'sp' ELSE 'user' END AS actor_kind,
                 client_application, hr, schema_searches, credential_selects, read_files_greps, secret_fn_calls,
                 statement_ids, first_time
          FROM scored
          WHERE schema_searches + credential_selects + read_files_greps >= 1 OR secret_fn_calls >= 3
        )
        SELECT * FROM findings
    """
    return spark.sql(query, args={"window_start": earliest, "window_end": latest}, query_history=query_history)

# COMMAND ----------

if __name__ == "__main__" or dbutils.widgets.get("earliest"):
    earliest, latest = get_time_range_from_widgets()
    display(sql_credential_hunting(
        earliest=dbutils.widgets.get("earliest"),
        latest=dbutils.widgets.get("latest")
    ))
# COMMAND ----------
