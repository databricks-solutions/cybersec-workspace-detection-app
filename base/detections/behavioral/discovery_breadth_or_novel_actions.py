# Databricks notebook source
# MAGIC %run ../../../lib/common

# COMMAND ----------

# MAGIC %md
# MAGIC Generated from `lakewatch/rules/cwdf_discovery_breadth_or_novel_actions.yaml` by `lakewatch/tools/build_family_assets.py`.
# MAGIC Do not edit: change the rule, then run the script. The Genie Agent function `detect_discovery_breadth_or_novel_actions`
# MAGIC (`genie-agent/functions/05_attack_families.sql`) runs the same SQL.

# COMMAND ----------

# MAGIC %md
# MAGIC ```yaml
# MAGIC dscc:
# MAGIC   author: Arun Pamulapati - Databricks
# MAGIC   created: '2026-12-02T12:00:00'
# MAGIC   modified: '2026-12-02T12:00:00'
# MAGIC   uuid: 0c228bc1-631d-520a-81c1-ca54837ea92e
# MAGIC   content_type: detection
# MAGIC   detection:
# MAGIC     name: Discovery Breadth Or Novel Actions
# MAGIC     description: One principal suddenly surveys many surfaces -- five or more discovery families
# MAGIC       from a new source IP, or several discovery actions it has never performed.
# MAGIC     objective: Reconnaissance after a credential is taken. An attacker with a new credential
# MAGIC       surveys every surface in minutes (secrets, storage credentials and external locations,
# MAGIC       connections, Unity Catalog metadata, Delta Sharing, query history and run output, repos
# MAGIC       and git credentials, workspace export); a person or pipeline uses a narrow, repeating
# MAGIC       set. Per principal and source IP in the run window the rule reports either at least
# MAGIC       5 discovery families from a public IP the principal did not sign in from in the 32 days
# MAGIC       before, or -- for service principals and non-browser clients -- at least 3 discovery
# MAGIC       actions the principal never performed in the 32 days before. Principals with no history
# MAGIC       older than 7 days are skipped (everything is new to them); a sign-in older than 7 days
# MAGIC       counts as history. Most read-only listing (users, clusters, jobs) leaves no audit row,
# MAGIC       so the breadth here understates what an actor did.
# MAGIC     taxonomy:
# MAGIC     - MITRE.T1526.Cloud_Service_Discovery
# MAGIC     - MITRE.T1619.Cloud_Storage_Object_Discovery
# MAGIC     fidelity: medium
# MAGIC     category: DETECTION
# MAGIC     benign_scenarios:
# MAGIC     - scenario: A new admin or platform engineer surveying workspace metadata while learning
# MAGIC         the environment.
# MAGIC       allowlist_hint: principal
# MAGIC     - scenario: A newly granted service principal making its first run across several discovery
# MAGIC         surfaces.
# MAGIC       allowlist_hint: principal
# MAGIC     - scenario: Security tooling that inventories secrets, grants and metadata from a fixed
# MAGIC         address.
# MAGIC       allowlist_hint: src_ip
# MAGIC     severity: medium
# MAGIC     consequence: reconnaissance
# MAGIC     platform:
# MAGIC     - databricks
# MAGIC dscc-tests:
# MAGIC   tests:
# MAGIC   - function: discovery_breadth_or_novel_actions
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
def discovery_breadth_or_novel_actions(earliest: str = None, latest: str = None):
    """cwdf_discovery_breadth_or_novel_actions over [earliest, latest). History windows end before earliest, as in a Lakewatch run."""
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    earliest = earliest or (now - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    latest = latest or now.strftime("%Y-%m-%d %H:%M:%S")

    audit = spark.table("system.access.audit")

    query = r"""
        WITH ev AS (
          SELECT a.user_identity.email AS actor, a.source_ip_address AS src_ip, a.service_name, a.action_name,
                 a.event_time, a.user_agent,
                 CASE WHEN a.action_name IN ('listScopes', 'listSecrets', 'getSecret', 'listAcls') THEN 'secrets'
                      WHEN a.action_name IN ('listStorageCredentials', 'getStorageCredential', 'listExternalLocations',
                                             'listConnections', 'getConnection', 'listCredentials') THEN 'storage_and_connections'
                      WHEN a.action_name IN ('listCatalogs', 'listSchemas', 'listMetastores', 'getMetastoreSummary',
                                             'listEffectivePrivilegeAssignments', 'getInformationSchema') THEN 'uc_metadata'
                      WHEN a.action_name IN ('listShares', 'listProviders', 'listRecipients') THEN 'sharing'
                      WHEN a.action_name IN ('listHistoryQueries', 'getRunOutput') THEN 'history_and_output'
                      WHEN a.action_name IN ('listRepos', 'listGitCredentials') THEN 'repos'
                      WHEN a.action_name = 'workspaceExport' THEN 'export' END AS family
          FROM {audit} AS a
          WHERE a.event_time >= (CAST(:window_start AS TIMESTAMP) - INTERVAL 45990 MINUTES) AND a.event_time < CAST(:window_end AS TIMESTAMP)
            AND a.user_identity.email IS NOT NULL AND a.user_identity.email <> 'System-User'
            AND a.action_name IN ('listScopes', 'listSecrets', 'getSecret', 'listAcls', 'listStorageCredentials',
                                  'getStorageCredential', 'listExternalLocations', 'listConnections', 'getConnection',
                                  'listCredentials', 'listCatalogs', 'listSchemas', 'listMetastores', 'getMetastoreSummary',
                                  'listEffectivePrivilegeAssignments', 'getInformationSchema', 'listShares', 'listProviders',
                                  'listRecipients', 'listHistoryQueries', 'getRunOutput', 'listRepos', 'listGitCredentials',
                                  'workspaceExport')
        ),
        win AS (SELECT * FROM ev WHERE (event_time >= CAST(:window_start AS TIMESTAMP) AND event_time < CAST(:window_end AS TIMESTAMP))),
        actors AS (SELECT DISTINCT actor FROM win),
        sign_in_ips AS (
          SELECT DISTINCT l.user_identity.email AS actor, l.source_ip_address AS src_ip
          FROM {audit} AS l
          WHERE l.event_time >= (CAST(:window_start AS TIMESTAMP) - INTERVAL 45990 MINUTES) AND l.event_time < (CAST(:window_start AS TIMESTAMP) - INTERVAL 30 MINUTES)
            AND l.user_identity.email IN (SELECT actor FROM actors)
            AND l.action_name IN ('login', 'tokenLogin', 'samlLogin', 'jwtLogin', 'aadTokenLogin', 'oidcTokenAuthorization',
                                  'aadBrowserLogin', 'oidcBrowserLogin', 'mintOAuthToken')
        ),
        -- History older than 7 days: a discovery event or a sign-in that is itself 7+ days old. (sign_in_ips reaches
        -- back 32 days but stops 2 hours before the run, so a sign-in from yesterday must not satisfy this gate.)
        sign_in_old AS (
          SELECT DISTINCT l.user_identity.email AS actor
          FROM {audit} AS l
          WHERE l.event_time >= (CAST(:window_start AS TIMESTAMP) - INTERVAL 45990 MINUTES) AND l.event_time < (CAST(:window_start AS TIMESTAMP) - INTERVAL 9990 MINUTES)
            AND l.user_identity.email IN (SELECT actor FROM actors)
            AND l.action_name IN ('login', 'tokenLogin', 'samlLogin', 'jwtLogin', 'aadTokenLogin', 'oidcTokenAuthorization',
                                  'aadBrowserLogin', 'oidcBrowserLogin', 'mintOAuthToken')
        ),
        old_enough AS (
          SELECT actor FROM ev WHERE event_time < (CAST(:window_start AS TIMESTAMP) - INTERVAL 9990 MINUTES) GROUP BY actor
          UNION
          SELECT actor FROM sign_in_old
        ),
        base_act AS (
          SELECT DISTINCT actor, service_name, action_name FROM ev
          WHERE event_time < (CAST(:window_start AS TIMESTAMP) - INTERVAL 30 MINUTES)
        ),
        scored AS (
          SELECT w.actor, w.src_ip,
                 count(DISTINCT w.family) AS families,
                 count(DISTINCT CASE WHEN ba.action_name IS NULL THEN w.service_name || '/' || w.action_name END) AS new_action_types,
                 max(si.src_ip IS NULL AND w.src_ip IS NOT NULL AND NOT w.src_ip RLIKE '^(10[.]|192[.]168[.]|172[.](1[6-9]|2[0-9]|3[01])[.]|100[.](6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])[.]|127[.])') AS new_ip,
                 max(NOT coalesce(w.user_agent, '') RLIKE '^Mozilla/') AS non_browser,
                 concat_ws(', ', slice(array_sort(collect_set(w.action_name)), 1, 15)) AS actions,
                 concat_ws(', ', array_sort(collect_set(w.family))) AS families_list,
                 min(w.event_time) AS first_time, max(w.event_time) AS event_time
          FROM win AS w
          JOIN old_enough AS o ON o.actor = w.actor
          LEFT JOIN base_act AS ba ON ba.actor = w.actor AND ba.service_name = w.service_name AND ba.action_name = w.action_name
          LEFT JOIN (SELECT DISTINCT actor, src_ip FROM sign_in_ips) AS si ON si.actor = w.actor AND si.src_ip = w.src_ip
          GROUP BY w.actor, w.src_ip
        ),
        findings AS (
          SELECT event_time,
                 actor,
                 CASE WHEN actor RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$' THEN 'sp' ELSE 'user' END AS actor_kind,
                 src_ip,
                 families,
                 families_list,
                 new_action_types,
                 new_ip,
                 actions,
                 first_time
          FROM scored
          WHERE (families >= 5 AND new_ip)
             OR (new_action_types >= 3 AND (actor RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$' OR non_browser))
        )
        SELECT * FROM findings
    """
    return spark.sql(query, args={"window_start": earliest, "window_end": latest}, audit=audit)

# COMMAND ----------

if __name__ == "__main__" or dbutils.widgets.get("earliest"):
    earliest, latest = get_time_range_from_widgets()
    display(discovery_breadth_or_novel_actions(
        earliest=dbutils.widgets.get("earliest"),
        latest=dbutils.widgets.get("latest")
    ))
# COMMAND ----------
