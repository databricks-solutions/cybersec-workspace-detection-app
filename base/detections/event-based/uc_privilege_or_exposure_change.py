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
# MAGIC       a Delta Sharing share or recipient created, or a Lakebase superuser role. The cost of
# MAGIC       the tuning is that a service principal's ALL PRIVILEGES or MANAGE grant is not reported
# MAGIC       (routine automation) unless the grant is to account users, so SP-initiated ALL PRIVILEGES
# MAGIC       grants to other principals are not seen here. A user's ALL PRIVILEGES or MANAGE grant,
# MAGIC       an SP's or user's EXTERNAL_USE grant, and any grant to account users still report.
# MAGIC     objective: 'Each of these is rare and change-managed in normal operation. In the run window
# MAGIC       the rule reports updateMetastore changing external_access_enabled; updatePermissions
# MAGIC       that add an EXTERNAL_USE_* privilege (which lets outside engines vend credentials),
# MAGIC       ALL_PRIVILEGES or MANAGE to a principal (ALL_PRIVILEGES or MANAGE granted by a service
# MAGIC       principal is not reported unless the grant is to account users: service principals grant
# MAGIC       it routinely in automation), or add any privilege to the principal ''account users''
# MAGIC       (privileges are matched as whole names in the add lists; a principal''s name is never
# MAGIC       read as a privilege, and revokes do not count); createShare and createRecipient (refused
# MAGIC       attempts included); and Lakebase createRole/updateRole requesting DATABRICKS_SUPERUSER
# MAGIC       or bypassrls, or refused. Databricks-internal control-plane services (a service principal
# MAGIC       with a control-plane user agent, from a private source IP) and grants on the Databricks-managed
# MAGIC       system catalog are excluded. A user agent alone never excludes. An event feed: escalate
# MAGIC       when temporary credential vending or new-client reads of the securable follow. False
# MAGIC       positives: planned platform changes (match them to change tickets).'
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
        WITH changes AS (
          SELECT a.event_time AS event_time, a.user_identity.email AS actor,
                 CASE WHEN a.user_identity.email RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$' THEN 'sp' ELSE 'user' END AS actor_kind,
                 a.source_ip_address AS src_ip, a.user_agent AS user_agent, CAST(a.workspace_id AS STRING) AS workspace_id,
                 a.action_name AS action, a.response.status_code AS status,
                 CASE WHEN a.action_name = 'updateMetastore' THEN 'external_access_toggled'
                      WHEN a.action_name IN ('createShare', 'createRecipient') THEN 'delta_sharing_object'
                      WHEN a.service_name = 'postgres' THEN 'lakebase_privileged_role'
                      WHEN exists(a.privs, p -> startswith(upper(p), 'EXTERNAL_USE')) THEN 'external_use_grant'
                      -- account users is classified before ALL_PRIVILEGES/MANAGE, so an SP's ALL_PRIVILEGES to account users is kept
                      WHEN exists(a.grants, g -> lower(g.principal) = 'account users' AND coalesce(size(g.add), 0) > 0) THEN 'account_users_grant'
                      WHEN exists(a.privs, p -> upper(replace(p, ' ', '_')) IN ('ALL_PRIVILEGES', 'MANAGE')) THEN 'all_privileges_grant'
                      ELSE 'account_users_grant' END AS change_kind,
                 coalesce(a.request_params['securable_full_name'], a.request_params['name'], a.request_params['full_name_arg']) AS securable
          -- changes is parsed once: grants is [{{principal, add, remove}}]; privs is every privilege in an add list.
          -- Privileges are matched as whole array elements, so a principal's name is never read as a privilege.
          FROM (
            SELECT y.*, flatten(transform(y.grants, g -> g.add)) AS privs
            FROM (
              SELECT x.*, from_json(x.request_params['changes'], 'ARRAY<STRUCT<principal: STRING, add: ARRAY<STRING>>>') AS grants
              FROM {audit} AS x
            ) AS y
          ) AS a
          WHERE (a.event_time >= CAST(:window_start AS TIMESTAMP) AND a.event_time < CAST(:window_end AS TIMESTAMP))
            -- Databricks-internal control-plane services (they manage default grants on their own objects). The user
            -- agent is set by the caller, so it excludes a row only when the actor is a service principal (an application
            -- ID) AND the source is private. A user who sets the control-plane user agent from inside a cluster is not excluded.
            AND NOT (coalesce(a.user_agent, '') RLIKE 'Databricks-Service/driver|DBHttpClient/controlPlaneClient'
                     AND coalesce(a.user_identity.email, '') RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$'
                     AND coalesce(a.source_ip_address, '') RLIKE '^(::ffff:)?(10[.]|192[.]168[.]|172[.](1[6-9]|2[0-9]|3[01])[.]|100[.](6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])[.]|127[.])|^[fF][cCdD][0-9a-fA-F]*:|^[fF][eE][89abAB][0-9a-fA-F]*:|^::1$')
            -- grants on the Databricks-managed system catalog
            AND NOT coalesce(a.request_params['securable_full_name'], a.request_params['full_name_arg'], '') RLIKE '^system([.]|$)'
            AND ((a.service_name = 'unityCatalog' AND a.action_name = 'updateMetastore'
                  AND a.request_params['external_access_enabled'] IS NOT NULL)
                 OR (a.service_name = 'unityCatalog' AND a.action_name IN ('createShare', 'createRecipient'))
                 OR (a.service_name = 'unityCatalog' AND a.action_name = 'updatePermissions'
                     AND (exists(a.privs, p -> startswith(upper(p), 'EXTERNAL_USE'))
                          OR exists(a.privs, p -> upper(replace(p, ' ', '_')) IN ('ALL_PRIVILEGES', 'MANAGE'))
                          OR exists(a.grants, g -> lower(g.principal) = 'account users' AND coalesce(size(g.add), 0) > 0)))
                 OR (a.service_name = 'postgres' AND a.action_name IN ('createRole', 'updateRole')
                     AND (to_json(a.request_params) RLIKE 'DATABRICKS_SUPERUSER|bypassrls[^,}}]{{0,6}}true'
                          OR a.response.status_code <> 200)))
        ),
        -- a service principal granting ALL PRIVILEGES or MANAGE (other than to account users) is routine automation
        findings AS (
          SELECT * FROM changes WHERE NOT (change_kind = 'all_privileges_grant' AND actor_kind = 'sp')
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
