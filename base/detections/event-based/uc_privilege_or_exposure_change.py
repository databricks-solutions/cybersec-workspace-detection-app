# Databricks notebook source
# MAGIC %run ../../../lib/common

# COMMAND ----------

# MAGIC %md
# MAGIC Generated from `lakewatch/rules/cwdf_uc_privilege_or_exposure_change.yaml` by `lakewatch/tools/build_family_assets.py`.
# MAGIC Do not edit: change the rule, then run the script. The Genie Agent function `detect_uc_privilege_or_exposure_change`
# MAGIC (`genie-agent/functions/05_attack_families.sql`) runs the same SQL.

# COMMAND ----------

# MAGIC %md
# MAGIC ```yaml
# MAGIC dscc:
# MAGIC   author: Arun Pamulapati - Databricks
# MAGIC   created: '2026-12-02T12:00:00'
# MAGIC   modified: '2026-12-02T12:00:00'
# MAGIC   uuid: 31d4b98d-cd28-5dca-827d-0a27bd27a521
# MAGIC   content_type: detection
# MAGIC   detection:
# MAGIC     name: UC Privilege Or Exposure Change
# MAGIC     description: A change that opens data beyond its boundary -- metastore external access
# MAGIC       toggled, EXTERNAL_USE, ALL PRIVILEGES or MANAGE granted, a grant to all account users,
# MAGIC       a Delta Sharing share or recipient created, or a Lakebase superuser role.
# MAGIC     objective: 'Each of these is rare and change-managed in normal operation. In the run window
# MAGIC       the rule reports updateMetastore changing external_access_enabled; updatePermissions
# MAGIC       whose changes include EXTERNAL_USE (which lets outside engines vend credentials), ALL_PRIVILEGES
# MAGIC       or MANAGE, or ''account users''; createShare and createRecipient (refused attempts included);
# MAGIC       and Lakebase createRole/updateRole requesting DATABRICKS_SUPERUSER or bypassrls, or
# MAGIC       refused. Databricks-internal control-plane services (by user agent, from a private or
# MAGIC       absent source IP) and grants on the Databricks-managed system catalog are excluded.
# MAGIC       An event feed: escalate when temporary credential vending or new-client reads of the
# MAGIC       securable follow. False positives: planned platform changes (match them to change tickets).'
# MAGIC     taxonomy:
# MAGIC     - MITRE.T1098.Account_Manipulation
# MAGIC     - MITRE.T1537.Transfer_Data_to_Cloud_Account
# MAGIC     fidelity: high
# MAGIC     category: DETECTION
# MAGIC     false_positives: see objective
# MAGIC     severity: high
# MAGIC     platform:
# MAGIC     - databricks
# MAGIC dscc-tests:
# MAGIC   tests:
# MAGIC   - function: uc_privilege_or_exposure_change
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
def uc_privilege_or_exposure_change(earliest: str = None, latest: str = None):
    """cwdf_uc_privilege_or_exposure_change over [earliest, latest). History windows end before earliest, as in a Lakewatch run."""
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    earliest = earliest or (now - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    latest = latest or now.strftime("%Y-%m-%d %H:%M:%S")

    audit = spark.table("system.access.audit")

    query = r"""
        WITH findings AS (
          SELECT a.event_time AS event_time, a.user_identity.email AS actor,
                 CASE WHEN a.user_identity.email RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$' THEN 'sp' ELSE 'user' END AS actor_kind,
                 a.source_ip_address AS src_ip, a.user_agent AS user_agent, CAST(a.workspace_id AS STRING) AS workspace_id,
                 a.action_name AS action, a.response.status_code AS status,
                 CASE WHEN a.action_name = 'updateMetastore' THEN 'external_access_toggled'
                      WHEN a.action_name IN ('createShare', 'createRecipient') THEN 'delta_sharing_object'
                      WHEN a.service_name = 'postgres' THEN 'lakebase_privileged_role'
                      WHEN upper(a.request_params['changes']) LIKE '%EXTERNAL_USE%' THEN 'external_use_grant'
                      WHEN upper(a.request_params['changes']) RLIKE 'ALL_PRIVILEGES|MANAGE' THEN 'all_privileges_grant'
                      ELSE 'account_users_grant' END AS change_kind,
                 coalesce(a.request_params['securable_full_name'], a.request_params['name'], a.request_params['full_name_arg']) AS securable
          FROM {audit} AS a
          WHERE (a.event_time >= CAST(:window_start AS TIMESTAMP) AND a.event_time < CAST(:window_end AS TIMESTAMP))
            -- Databricks-internal control-plane services (they manage default grants on their own objects). The user
            -- agent is set by the caller, so it excludes a row only when the source is also private or absent.
            AND NOT (coalesce(a.user_agent, '') RLIKE 'Databricks-Service/driver|DBHttpClient/controlPlaneClient'
                     AND (a.source_ip_address IS NULL OR a.source_ip_address RLIKE '^(10[.]|192[.]168[.]|172[.](1[6-9]|2[0-9]|3[01])[.]|100[.](6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])[.]|127[.])'))
            -- grants on the Databricks-managed system catalog
            AND NOT coalesce(a.request_params['securable_full_name'], a.request_params['full_name_arg'], '') RLIKE '^system([.]|$)'
            AND ((a.service_name = 'unityCatalog' AND a.action_name = 'updateMetastore'
                  AND a.request_params['external_access_enabled'] IS NOT NULL)
                 OR (a.service_name = 'unityCatalog' AND a.action_name IN ('createShare', 'createRecipient'))
                 OR (a.service_name = 'unityCatalog' AND a.action_name = 'updatePermissions'
                     AND (upper(coalesce(a.request_params['changes'], '')) RLIKE 'EXTERNAL_USE|ALL_PRIVILEGES|MANAGE'
                          OR lower(coalesce(a.request_params['changes'], '')) LIKE '%account users%'))
                 OR (a.service_name = 'postgres' AND a.action_name IN ('createRole', 'updateRole')
                     AND (to_json(a.request_params) RLIKE 'DATABRICKS_SUPERUSER|bypassrls[^,}}]{{0,6}}true'
                          OR a.response.status_code <> 200)))
        )
        SELECT * FROM findings
    """
    return spark.sql(query, args={"window_start": earliest, "window_end": latest}, audit=audit)

# COMMAND ----------

if __name__ == "__main__" or dbutils.widgets.get("earliest"):
    earliest, latest = get_time_range_from_widgets()
    display(uc_privilege_or_exposure_change(
        earliest=dbutils.widgets.get("earliest"),
        latest=dbutils.widgets.get("latest")
    ))
# COMMAND ----------
