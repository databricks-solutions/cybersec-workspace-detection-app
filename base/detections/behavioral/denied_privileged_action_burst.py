# Databricks notebook source
# MAGIC %run ../../../lib/common

# COMMAND ----------

# MAGIC %md
# MAGIC Generated from `lakewatch/rules/cwdf_denied_privileged_action_burst.yaml` by `lakewatch/tools/build_family_assets.py`.
# MAGIC Do not edit: change the rule, then run the script. The Genie Agent function `detect_denied_privileged_action_burst`
# MAGIC (`genie-agent/functions/05_attack_families.sql`) runs the same SQL.

# COMMAND ----------

# MAGIC %md
# MAGIC ```yaml
# MAGIC dscc:
# MAGIC   author: Arun Pamulapati - Databricks
# MAGIC   created: '2026-12-02T12:00:00'
# MAGIC   modified: '2026-12-02T12:00:00'
# MAGIC   uuid: 98c22a56-1cf5-56b8-9122-06eca0309175
# MAGIC   content_type: detection
# MAGIC   detection:
# MAGIC     name: Denied Privileged Action Burst
# MAGIC     description: A burst of refused privileged or data actions by one principal -- many distinct
# MAGIC       refused action types, a self-grant attempt, or failed creates across several workspaces.
# MAGIC     objective: Permission probing with a stolen credential. An actor testing what a credential
# MAGIC       can do fails across many action types; a real user fails on one thing and stops. Per
# MAGIC       principal and source IP in the run window, over refused (status not 200/204/206) Unity
# MAGIC       Catalog creates and grants, Delta Sharing creates, cluster, job, warehouse and DBFS
# MAGIC       creates, and refused secrets and UC reads, the rule reports at least 4 distinct refused
# MAGIC       action types, any refused updatePermissions that names the principal itself, or at least
# MAGIC       3 refused creates in at least 3 workspaces.
# MAGIC     taxonomy:
# MAGIC     - MITRE.T1069.Permission_Groups_Discovery
# MAGIC     - MITRE.T1098.Account_Manipulation
# MAGIC     fidelity: high
# MAGIC     category: DETECTION
# MAGIC     benign_scenarios:
# MAGIC     - scenario: A user exploring a new workspace without the grants they need, refused on
# MAGIC         several action types.
# MAGIC       allowlist_hint: principal
# MAGIC     - scenario: A misconfigured automation repeating refused creates across several workspaces.
# MAGIC       allowlist_hint: principal
# MAGIC     severity: medium
# MAGIC     consequence: access_attempt
# MAGIC     platform:
# MAGIC     - databricks
# MAGIC dscc-tests:
# MAGIC   tests:
# MAGIC   - function: denied_privileged_action_burst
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
def denied_privileged_action_burst(earliest: str = None, latest: str = None):
    """cwdf_denied_privileged_action_burst over [earliest, latest). History windows end before earliest, as in a Lakewatch run."""
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    earliest = earliest or (now - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    latest = latest or now.strftime("%Y-%m-%d %H:%M:%S")

    audit = spark.table("system.access.audit")

    query = r"""
        WITH findings AS (
          SELECT max(a.event_time) AS event_time, a.user_identity.email AS actor,
                 CASE WHEN a.user_identity.email RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$' THEN 'sp' ELSE 'user' END AS actor_kind,
                 a.src_canon AS src_ip,
                 count(*) AS refused,
                 count(DISTINCT a.service_name || '/' || a.action_name) AS refused_actions,
                 count(DISTINCT a.workspace_id) AS workspaces,
                 count_if(a.action_name = 'updatePermissions'
                          AND instr(lower(coalesce(a.request_params['changes'], '')), concat('"', lower(a.user_identity.email), '"')) > 0) AS self_grant_attempts,
                 concat_ws(', ', slice(array_sort(collect_set(a.service_name || '/' || a.action_name)), 1, 15)) AS actions,
                 min(a.event_time) AS first_time
          FROM (
            SELECT a.*,
                   CASE WHEN a.source_ip_address LIKE '%:%' AND NOT a.source_ip_address RLIKE '^::ffff:'
                       THEN concat_ws(':', transform(
                              CASE WHEN lower(a.source_ip_address) LIKE '%::%' THEN concat(
                                  CASE WHEN split(lower(a.source_ip_address), '::')[0] = '' THEN CAST(array() AS ARRAY<STRING>) ELSE split(split(lower(a.source_ip_address), '::')[0], ':') END,
                                  array_repeat('0', 8 - (CASE WHEN split(lower(a.source_ip_address), '::')[0] = '' THEN 0 ELSE size(split(split(lower(a.source_ip_address), '::')[0], ':')) END)
                                                      - (CASE WHEN split(lower(a.source_ip_address), '::')[1] = '' THEN 0 ELSE size(split(split(lower(a.source_ip_address), '::')[1], ':')) END)),
                                  CASE WHEN split(lower(a.source_ip_address), '::')[1] = '' THEN CAST(array() AS ARRAY<STRING>) ELSE split(split(lower(a.source_ip_address), '::')[1], ':') END)
                              ELSE split(lower(a.source_ip_address), ':') END,
                              g -> regexp_replace(g, '^0+(?=.)', '')))
                       ELSE a.source_ip_address END AS src_canon
            FROM {audit} AS a
            WHERE (a.event_time >= CAST(:window_start AS TIMESTAMP) AND a.event_time < CAST(:window_end AS TIMESTAMP))
            AND a.response.status_code NOT IN (200, 204, 206)
            AND a.user_identity.email IS NOT NULL AND a.user_identity.email <> 'System-User'
            AND a.action_name IN ('createCatalog', 'createSchema', 'createExternalLocation', 'createStorageCredential',
                                  'createVolume', 'createConnection', 'updatePermissions', 'requestPermissions',
                                  'createShare', 'createRecipient', 'create', 'createWarehouse', 'put',
                                  'listSecrets', 'getSecret', 'listAcls', 'getTable', 'getSchema', 'listTables',
                                  'generateTemporaryTableCredential', 'generateTemporaryVolumeCredential')
          ) AS a
          GROUP BY a.user_identity.email, a.src_canon
          HAVING count(DISTINCT a.service_name || '/' || a.action_name) >= 4
              OR count_if(a.action_name = 'updatePermissions'
                          AND instr(lower(coalesce(a.request_params['changes'], '')), concat('"', lower(a.user_identity.email), '"')) > 0) > 0
              OR (count(DISTINCT a.workspace_id) >= 3
                  AND count_if(a.action_name IN ('create', 'createWarehouse', 'createCatalog', 'put')) >= 3)
        )
        SELECT * FROM findings
    """
    return spark.sql(query, args={"window_start": earliest, "window_end": latest}, audit=audit)

# COMMAND ----------

if __name__ == "__main__" or dbutils.widgets.get("earliest"):
    earliest, latest = get_time_range_from_widgets()
    display(denied_privileged_action_burst(
        earliest=dbutils.widgets.get("earliest"),
        latest=dbutils.widgets.get("latest")
    ))
# COMMAND ----------
