# Databricks notebook source
# MAGIC %run ../../../lib/common

# COMMAND ----------

# MAGIC %md
# MAGIC Generated from `lakewatch/rules/cwdf_temp_credential_vending_new_source.yaml` by `lakewatch/tools/build_family_assets.py`.
# MAGIC Do not edit: change the rule, then run the script. The Genie Agent function `detect_temp_credential_vending_new_source`
# MAGIC (`genie-agent/functions/05_attack_families.sql`) runs the same SQL.

# COMMAND ----------

# MAGIC %md
# MAGIC ```yaml
# MAGIC dscc:
# MAGIC   author: Arun Pamulapati - Databricks
# MAGIC   created: '2026-12-02T12:00:00'
# MAGIC   modified: '2026-12-02T12:00:00'
# MAGIC   uuid: 0b59c274-5643-5160-ab72-9a46ff983a21
# MAGIC   content_type: detection
# MAGIC   detection:
# MAGIC     name: Temp Credential Vending New Source
# MAGIC     description: Temporary data-access credentials or download URLs issued in bulk, refused,
# MAGIC       or to a public IP and client new for the principal's credential vending.
# MAGIC     objective: 'Data access outside SQL. generateTemporaryTableCredential, generateTemporaryPathCredential,
# MAGIC       generateTemporaryVolumeCredential, getSessionCredentials and createDownloadUrl hand
# MAGIC       the caller a short-lived cloud credential or presigned URL; the reads that follow go
# MAGIC       straight to cloud storage and leave no Databricks record. Per principal, public source
# MAGIC       IP and client family in the run window, when that combination drew no such credential
# MAGIC       in the 32 days before, the rule reports at least 10 credentials or URLs issued, or any
# MAGIC       refused request. Private and CGNAT sources are out of scope; vending to public compute
# MAGIC       egress is in scope. False positives: a new external tool (a Delta reader, a notebook
# MAGIC       on a laptop) or a new network for a known one.'
# MAGIC     taxonomy:
# MAGIC     - MITRE.T1530.Data_from_Cloud_Storage
# MAGIC     - MITRE.T1567.Exfiltration_Over_Web_Service
# MAGIC     fidelity: medium
# MAGIC     category: DETECTION
# MAGIC     false_positives: see objective
# MAGIC     severity: medium
# MAGIC     platform:
# MAGIC     - databricks
# MAGIC dscc-tests:
# MAGIC   tests:
# MAGIC   - function: temp_credential_vending_new_source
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
def temp_credential_vending_new_source(earliest: str = None, latest: str = None):
    """cwdf_temp_credential_vending_new_source over [earliest, latest). History windows end before earliest, as in a Lakewatch run."""
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    earliest = earliest or (now - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    latest = latest or now.strftime("%Y-%m-%d %H:%M:%S")

    audit = spark.table("system.access.audit")

    query = r"""
        WITH ev AS (
          SELECT a.user_identity.email AS actor, a.source_ip_address AS src_ip, a.action_name, a.event_time,
                 lower(regexp_extract(coalesce(a.user_agent, ''), '^([^/ ]+)', 1)) AS ua_family,
                 a.response.status_code AS status,
                 coalesce(a.request_params['table_id'], a.request_params['table_full_name'], a.request_params['volume_id'],
                          a.request_params['full_name_arg'], a.request_params['url'], a.request_params['path']) AS target
          FROM {audit} AS a
          WHERE a.action_name IN ('generateTemporaryTableCredential', 'generateTemporaryPathCredential',
                                  'generateTemporaryVolumeCredential', 'getSessionCredentials', 'createDownloadUrl')
            AND a.event_time >= (CAST(:window_start AS TIMESTAMP) - INTERVAL 45990 MINUTES) AND a.event_time < CAST(:window_end AS TIMESTAMP)
            AND a.source_ip_address IS NOT NULL AND NOT a.source_ip_address RLIKE '^(::ffff:)?(10[.]|192[.]168[.]|172[.](1[6-9]|2[0-9]|3[01])[.]|100[.](6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])[.]|127[.])|^[fF][cCdD][0-9a-fA-F]*:|^[fF][eE][89abAB][0-9a-fA-F]*:|^::1$'
        ),
        seen AS (SELECT DISTINCT actor, src_ip, ua_family FROM ev WHERE event_time < (CAST(:window_start AS TIMESTAMP) - INTERVAL 30 MINUTES)),
        findings AS (
          SELECT max(e.event_time) AS event_time, e.actor AS actor,
                 CASE WHEN e.actor RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$' THEN 'sp' ELSE 'user' END AS actor_kind,
                 e.src_ip AS src_ip, e.ua_family AS ua_family,
                 count(*) AS issued, count(DISTINCT e.target) AS targets, count_if(e.status <> 200) AS refused,
                 concat_ws(', ', array_sort(collect_set(e.action_name))) AS actions,
                 min(e.event_time) AS first_time
          FROM ev AS e
          LEFT ANTI JOIN seen AS s ON s.actor = e.actor AND s.src_ip = e.src_ip AND s.ua_family = e.ua_family
          WHERE (e.event_time >= CAST(:window_start AS TIMESTAMP) AND e.event_time < CAST(:window_end AS TIMESTAMP))
          GROUP BY e.actor, e.src_ip, e.ua_family
          HAVING count(*) >= 10 OR count_if(e.status <> 200) > 0
        )
        SELECT * FROM findings
    """
    return spark.sql(query, args={"window_start": earliest, "window_end": latest}, audit=audit)

# COMMAND ----------

if __name__ == "__main__" or dbutils.widgets.get("earliest"):
    earliest, latest = get_time_range_from_widgets()
    display(temp_credential_vending_new_source(
        earliest=dbutils.widgets.get("earliest"),
        latest=dbutils.widgets.get("latest")
    ))
# COMMAND ----------
