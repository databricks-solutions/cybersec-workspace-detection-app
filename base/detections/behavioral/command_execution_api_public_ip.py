# Databricks notebook source
# MAGIC %run ../../../lib/common

# COMMAND ----------

# MAGIC %md
# MAGIC Generated from `lakewatch/rules/cwdf_command_execution_api_public_ip.yaml` by `lakewatch/tools/build_family_assets.py`.
# MAGIC Do not edit: change the rule, then run the script. The Genie Agent function `detect_command_execution_api_public_ip`
# MAGIC (`genie-agent/functions/05_attack_families.sql`) runs the same SQL.

# COMMAND ----------

# MAGIC %md
# MAGIC ```yaml
# MAGIC dscc:
# MAGIC   author: Arun Pamulapati - Databricks
# MAGIC   created: '2026-12-02T12:00:00'
# MAGIC   modified: '2026-12-02T12:00:00'
# MAGIC   uuid: ec65efcd-e37d-568f-ba5f-eb83705247ad
# MAGIC   content_type: detection
# MAGIC   detection:
# MAGIC     name: Command Execution API Public IP
# MAGIC     description: Remote command execution through the Command Execution API (1.2) from a public
# MAGIC       IP by a principal and IP with no such history.
# MAGIC     objective: The Command Execution API (1.2) runs arbitrary code on an existing cluster
# MAGIC       without creating a notebook or job; actors use it to dump secrets in the cluster, steal
# MAGIC       instance credentials, mine on production clusters and pivot. Legitimate use is rare
# MAGIC       and comes from IDE plugins or legacy orchestration on stable IPs. The rule reports commandExecute
# MAGIC       calls in the run window from a public IP that is not Databricks platform egress, where
# MAGIC       the (principal, IP) pair has no commandExecute in the 32 days before. Needs verbose
# MAGIC       audit logging for the command text, but the call itself is logged either way.
# MAGIC     taxonomy:
# MAGIC     - MITRE.T1059.Command_and_Scripting_Interpreter
# MAGIC     - MITRE.T1651.Cloud_Administration_Command
# MAGIC     fidelity: high
# MAGIC     category: DETECTION
# MAGIC     benign_scenarios:
# MAGIC     - scenario: A developer's IDE plugin running commands from a new network.
# MAGIC       allowlist_hint: principal
# MAGIC     - scenario: A new orchestration host running commands for a legacy pipeline.
# MAGIC       allowlist_hint: src_ip
# MAGIC     severity: high
# MAGIC     consequence: code_execution
# MAGIC     platform:
# MAGIC     - databricks
# MAGIC dscc-tests:
# MAGIC   tests:
# MAGIC   - function: command_execution_api_public_ip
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
def command_execution_api_public_ip(earliest: str = None, latest: str = None):
    """cwdf_command_execution_api_public_ip over [earliest, latest). History windows end before earliest, as in a Lakewatch run."""
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    earliest = earliest or (now - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    latest = latest or now.strftime("%Y-%m-%d %H:%M:%S")

    audit = spark.table("system.access.audit")

    query = r"""
        WITH platform_ips AS (
          -- Platform egress: IPs Databricks itself authenticates from. An IP counts when it carries a
          -- cluster-internal PAT or in-house OAuth token, or the in-house OAuth client action (Apps,
          -- serverless), from a private address. A public address must be shared on one day: at least 2
          -- principals, with a cluster-internal token or one principal at service volume (200 in-house calls).
          -- An attacker replaying one stolen token from their own IP is one principal, so that IP stays in
          -- scope however often it calls. Two days back, so a full day of service traffic is always in view.
          SELECT ip FROM (
            SELECT ip, auth_day, count(principal) AS principals, sum(internal_auth) AS internal_day,
                   sum(inhouse_auth) AS inhouse_day, max(inhouse_auth) AS inhouse_peak
            FROM (
              SELECT p.source_ip_address AS ip, p.user_identity.email AS principal, to_date(p.event_time) AS auth_day,
                     count_if(p.request_params['authenticationMethod'] IN ('API_INT_PAT_TOKEN', 'API_INHOUSE_OAUTH_TOKEN')) AS internal_auth,
                     count_if(p.action_name IN ('workspaceInHouseOAuthClientAuthentication', 'accountInHouseOAuthClientAuthentication')) AS inhouse_auth
              FROM {audit} AS p
              WHERE p.event_time >= (CAST(:window_start AS TIMESTAMP) - INTERVAL 2790 MINUTES) AND p.event_time < CAST(:window_end AS TIMESTAMP)
                AND (p.request_params['authenticationMethod'] IN ('API_INT_PAT_TOKEN', 'API_INHOUSE_OAUTH_TOKEN')
                     OR p.action_name IN ('workspaceInHouseOAuthClientAuthentication', 'accountInHouseOAuthClientAuthentication'))
              GROUP BY p.source_ip_address, p.user_identity.email, to_date(p.event_time)
            ) AS platform_principal_days
            GROUP BY ip, auth_day
          ) AS platform_days
          GROUP BY ip
          HAVING ((sum(internal_day) > 0 OR sum(inhouse_day) > 0) AND ip RLIKE '^(::ffff:)?(10[.]|192[.]168[.]|172[.](1[6-9]|2[0-9]|3[01])[.]|100[.](6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])[.]|127[.])|^[fF][cCdD][0-9a-fA-F]*:|^[fF][eE][89abAB][0-9a-fA-F]*:|^::1$')
              -- a public address must be shared: one stolen token replayed from the attacker's IP is one principal
              OR max(CASE WHEN principals >= 2 AND (internal_day > 0 OR inhouse_peak >= 200) THEN 1 ELSE 0 END) = 1
        ),
        ce AS (
          SELECT a.user_identity.email AS actor, a.source_ip_address AS src_ip, a.user_agent, a.event_time,
                 CAST(a.workspace_id AS STRING) AS workspace_id,
                 coalesce(a.request_params['cluster_id'], a.request_params['clusterId']) AS cluster_id,
                 a.request_params['language'] AS language
          FROM {audit} AS a
          WHERE a.action_name = 'commandExecute'
            AND a.event_time >= (CAST(:window_start AS TIMESTAMP) - INTERVAL 45990 MINUTES) AND a.event_time < CAST(:window_end AS TIMESTAMP)
        ),
        hist AS (SELECT DISTINCT actor, src_ip FROM ce WHERE event_time < (CAST(:window_start AS TIMESTAMP) - INTERVAL 30 MINUTES)),
        findings AS (
          SELECT max(c.event_time) AS event_time,
                 c.actor AS actor,
                 CASE WHEN c.actor RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$' THEN 'sp' ELSE 'user' END AS actor_kind,
                 c.src_ip AS src_ip,
                 max_by(c.user_agent, c.event_time) AS user_agent,
                 concat_ws(', ', array_sort(collect_set(c.workspace_id))) AS workspaces,
                 concat_ws(', ', slice(array_sort(collect_set(c.cluster_id)), 1, 5)) AS clusters,
                 concat_ws(', ', array_sort(collect_set(c.language))) AS languages,
                 count(*) AS commands,
                 max(coalesce(c.user_agent, '') RLIKE '(?i)^(curl|python-requests|python-urllib|go-http-client|powershell)') AS raw_http_client,
                 min(c.event_time) AS first_time
          FROM ce AS c
          LEFT ANTI JOIN hist AS h ON h.actor = c.actor AND h.src_ip = c.src_ip
          LEFT ANTI JOIN platform_ips AS pi ON pi.ip = c.src_ip
          WHERE (c.event_time >= CAST(:window_start AS TIMESTAMP) AND c.event_time < CAST(:window_end AS TIMESTAMP))
            -- private IPv4 and IPv6 (unique-local, link-local, loopback) is not public
            AND c.src_ip IS NOT NULL AND NOT (c.src_ip RLIKE '^(::ffff:)?(10[.]|192[.]168[.]|172[.](1[6-9]|2[0-9]|3[01])[.]|100[.](6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])[.]|127[.])|^[fF][cCdD][0-9a-fA-F]*:|^[fF][eE][89abAB][0-9a-fA-F]*:|^::1$')
          GROUP BY c.actor, c.src_ip
        )
        SELECT * FROM findings
    """
    return spark.sql(query, args={"window_start": earliest, "window_end": latest}, audit=audit)

# COMMAND ----------

if __name__ == "__main__" or dbutils.widgets.get("earliest"):
    earliest, latest = get_time_range_from_widgets()
    display(command_execution_api_public_ip(
        earliest=dbutils.widgets.get("earliest"),
        latest=dbutils.widgets.get("latest")
    ))
# COMMAND ----------
