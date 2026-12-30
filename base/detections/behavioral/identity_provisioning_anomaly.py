# Databricks notebook source
# MAGIC %run ../../../lib/common

# COMMAND ----------

# MAGIC %md
# MAGIC Generated from `lakewatch/rules/cwdf_identity_provisioning_anomaly.yaml` by `lakewatch/tools/build_family_assets.py`.
# MAGIC Do not edit: change the rule, then run the script. The Genie Agent function `detect_identity_provisioning_anomaly`
# MAGIC (`genie-agent/functions/05_attack_families.sql`) runs the same SQL.

# COMMAND ----------

# MAGIC %md
# MAGIC ```yaml
# MAGIC dscc:
# MAGIC   author: Arun Pamulapati - Databricks
# MAGIC   created: '2026-12-02T12:00:00'
# MAGIC   modified: '2026-12-02T12:00:00'
# MAGIC   uuid: b4598b69-5120-5e35-9f82-bba6eac2cd1a
# MAGIC   content_type: detection
# MAGIC   detection:
# MAGIC     name: Identity Provisioning Anomaly
# MAGIC     description: An identity is provisioned or elevated outside the normal path -- auto-provisioned
# MAGIC       on a refused login or as an application (an IP new to the account is a reason only alongside
# MAGIC       one of those), or added, re-enabled or made admin by an API client.
# MAGIC     objective: 'Persistence through identities. Actors with tenant-level IdP access auto-create
# MAGIC       their applications in workspaces; actors with an admin token add or re-enable identities.
# MAGIC       The rule reports, in the run window: just-in-time provisioning (accounts add, endpoint
# MAGIC       autoUserCreation) tied to a refused sign-in of the same request, or whose target is
# MAGIC       an application (UUID) rather than a person. A just-in-time provisioning from a source
# MAGIC       IP with no successful sign-in in the account in the 32 days before is reported only
# MAGIC       with one of those reasons; on its own, a first SSO sign-in from a new IP is routine
# MAGIC       and is not reported. SCIM adds and updates, user reactivation, workspace or SQL entitlement
# MAGIC       changes, or admins-group adds made by a non-browser client are reported as well. The
# MAGIC       IdP SCIM connector and Terraform are tuned by principal in the allow-list table.'
# MAGIC     taxonomy:
# MAGIC     - MITRE.T1136.Create_Account
# MAGIC     - MITRE.T1098.Account_Manipulation
# MAGIC     fidelity: high
# MAGIC     category: DETECTION
# MAGIC     benign_scenarios:
# MAGIC     - scenario: The IdP SCIM connector adding or updating users as part of directory sync.
# MAGIC       allowlist_hint: principal
# MAGIC     - scenario: Terraform adding or re-enabling identities during provisioning.
# MAGIC       allowlist_hint: principal
# MAGIC     - scenario: A bulk onboarding script calling the account API to create many users at once.
# MAGIC       allowlist_hint: principal
# MAGIC     severity: medium
# MAGIC     consequence: identity_change
# MAGIC     platform:
# MAGIC     - databricks
# MAGIC dscc-tests:
# MAGIC   tests:
# MAGIC   - function: identity_provisioning_anomaly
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
def identity_provisioning_anomaly(earliest: str = None, latest: str = None):
    """cwdf_identity_provisioning_anomaly over [earliest, latest). History windows end before earliest, as in a Lakewatch run."""
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    earliest = earliest or (now - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    latest = latest or now.strftime("%Y-%m-%d %H:%M:%S")

    audit = spark.table("system.access.audit")

    query = r"""
        WITH ev AS (
          SELECT a.event_time, a.request_id, CAST(a.workspace_id AS STRING) AS workspace_id,
                 a.user_identity.email AS actor, a.source_ip_address AS src_ip, a.user_agent, a.action_name AS action,
                 coalesce(a.request_params['endpoint'], '') AS endpoint,
                 coalesce(a.request_params['targetUserName'], a.request_params['targetUserId']) AS target,
                 a.response.status_code AS status
          FROM {audit} AS a
          WHERE a.service_name = 'accounts' AND (a.event_time >= CAST(:window_start AS TIMESTAMP) AND a.event_time < CAST(:window_end AS TIMESTAMP))
            AND ((a.action_name IN ('add', 'updateUser') AND a.request_params['endpoint'] IN ('autoUserCreation', 'scim'))
                 OR a.action_name IN ('activateUser', 'changeDatabricksWorkspaceAcl', 'changeDatabricksSqlAcl')
                 OR (a.action_name IN ('addPrincipalToGroup', 'addPrincipalsToGroup')
                     AND a.request_params['targetGroupName'] = 'admins'))
        ),
        refused AS (
          SELECT DISTINCT r.request_id
          FROM {audit} AS r
          WHERE r.service_name = 'accounts' AND r.action_name LIKE '%Login' AND r.response.status_code <> 200
            AND (r.event_time >= CAST(:window_start AS TIMESTAMP) AND r.event_time < CAST(:window_end AS TIMESTAMP))
        ),
        seen AS (
          SELECT DISTINCT s.source_ip_address AS ip
          FROM {audit} AS s
          WHERE s.event_time >= (CAST(:window_start AS TIMESTAMP) - INTERVAL 45990 MINUTES) AND s.event_time < (CAST(:window_start AS TIMESTAMP) - INTERVAL 30 MINUTES)
            -- successful sign-ins only: a refused attempt does not make a brute-force source known.
            -- mintOAuthToken is logged under the workspace service.
            AND s.response.status_code = 200
            AND (s.service_name = 'accounts' OR s.action_name = 'mintOAuthToken')
            AND s.action_name IN ('login', 'tokenLogin', 'samlLogin', 'jwtLogin', 'aadTokenLogin', 'oidcTokenAuthorization',
                                  'aadBrowserLogin', 'oidcBrowserLogin', 'mintOAuthToken')
        ),
        scored AS (
          SELECT e.*,
                 r.request_id IS NOT NULL AS on_refused_login,
                 s.ip IS NULL AND e.src_ip IS NOT NULL AS ip_new_to_account,
                 coalesce(e.target RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$', false) AS target_is_app,
                 size(collect_set(e.workspace_id) OVER (PARTITION BY e.target, e.endpoint)) AS target_workspaces
          FROM ev AS e
          LEFT JOIN refused AS r ON r.request_id = e.request_id
          LEFT JOIN seen AS s ON s.ip = e.src_ip
        ),
        findings AS (
          SELECT event_time, actor,
                 CASE WHEN actor RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$' THEN 'sp' ELSE 'user' END AS actor_kind,
                 src_ip, user_agent, workspace_id, action, endpoint, target,
                 on_refused_login, ip_new_to_account, target_is_app, target_workspaces,
                 concat_ws(', ', filter(array(
                   CASE WHEN on_refused_login THEN 'refused_login' END,
                   CASE WHEN endpoint = 'autoUserCreation' AND ip_new_to_account THEN 'jit_from_new_ip' END,
                   CASE WHEN endpoint = 'autoUserCreation' AND target_is_app THEN 'jit_application' END,
                   CASE WHEN endpoint <> 'autoUserCreation' AND NOT coalesce(user_agent, '') LIKE 'Mozilla/%' THEN 'api_client' END),
                   x -> x IS NOT NULL)) AS reasons
          FROM scored
          -- A just-in-time provisioning from a new IP is reported only with another reason (refused sign-in or
          -- application target); jit_from_new_ip still appears in reasons when it contributes.
          WHERE on_refused_login
             OR (endpoint = 'autoUserCreation' AND target_is_app)
             OR (endpoint <> 'autoUserCreation' AND NOT coalesce(user_agent, '') LIKE 'Mozilla/%')
        )
        SELECT * FROM findings
    """
    return spark.sql(query, args={"window_start": earliest, "window_end": latest}, audit=audit)

# COMMAND ----------

if __name__ == "__main__" or dbutils.widgets.get("earliest"):
    earliest, latest = get_time_range_from_widgets()
    display(identity_provisioning_anomaly(
        earliest=dbutils.widgets.get("earliest"),
        latest=dbutils.widgets.get("latest")
    ))
# COMMAND ----------
