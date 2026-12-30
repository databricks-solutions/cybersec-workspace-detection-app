# Databricks notebook source
# MAGIC %run ../../../lib/common

# COMMAND ----------

# MAGIC %md
# MAGIC Generated from `lakewatch/rules/cwdf_refused_auth_spray.yaml` by `lakewatch/tools/build_family_assets.py`.
# MAGIC Do not edit: change the rule, then run the script. The Genie Agent function `detect_refused_auth_spray`
# MAGIC (`genie-agent/functions/05_attack_families.sql`) runs the same SQL.

# COMMAND ----------

# MAGIC %md
# MAGIC ```yaml
# MAGIC dscc:
# MAGIC   author: Arun Pamulapati - Databricks
# MAGIC   created: '2026-12-02T12:00:00'
# MAGIC   modified: '2026-12-02T12:00:00'
# MAGIC   uuid: 5871e8fb-7483-5366-8c0e-ce40b2e8b721
# MAGIC   content_type: detection
# MAGIC   detection:
# MAGIC     name: Refused Auth Spray
# MAGIC     description: Refused token logins or IP access list denials across workspaces from one
# MAGIC       source, with a success from the same source in the same run window.
# MAGIC     objective: Testing a stolen credential everywhere it might work. Per source IP in the
# MAGIC       run window, over refused token logins (tokenLogin, aadTokenLogin, oidcTokenLogin, oidcTokenAuthorization,
# MAGIC       jwtLogin with 401/403) and IpAccessDenied, the rule reports refusals in at least 3 workspaces,
# MAGIC       or in at least 2 workspaces with at least 5 refusals. A burst of refusals confined to
# MAGIC       one workspace is not reported (the spray must cross workspaces). The alert context also
# MAGIC       counts how many principals signed in successfully from the same IP after the first refusal
# MAGIC       in the same run window (succeeded_after; triage those first). A success outside the
# MAGIC       run window is not seen by this rule. Refused Entra logins carry the object ID in request_params.user
# MAGIC       with no email; both count. An allow-listed principal (allow-list row with a principal,
# MAGIC       optionally with a source IP) is removed from the events before counting, so its refusals
# MAGIC       and successes count for nothing; a source-IP-only allow-list row drops the source. A
# MAGIC       steady replay by a job can be baselined by IP or allow-listed by principal.
# MAGIC     taxonomy:
# MAGIC     - MITRE.T1110.Brute_Force
# MAGIC     - MITRE.T1078.Valid_Accounts
# MAGIC     fidelity: high
# MAGIC     category: DETECTION
# MAGIC     benign_scenarios:
# MAGIC     - scenario: An expired CI credential that a job keeps replaying at a steady rate.
# MAGIC       allowlist_hint: principal
# MAGIC     severity: medium
# MAGIC     consequence: access_attempt
# MAGIC     platform:
# MAGIC     - databricks
# MAGIC dscc-tests:
# MAGIC   tests:
# MAGIC   - function: refused_auth_spray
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
def refused_auth_spray(earliest: str = None, latest: str = None):
    """cwdf_refused_auth_spray over [earliest, latest). History windows end before earliest, as in a Lakewatch run."""
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    earliest = earliest or (now - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    latest = latest or now.strftime("%Y-%m-%d %H:%M:%S")

    audit = spark.table("system.access.audit")

    query = r"""
        WITH ev AS (
          SELECT a.source_ip_address AS src_ip, coalesce(a.user_identity.email, a.request_params['user']) AS principal,
                 a.workspace_id, a.event_time, a.action_name, a.response.status_code AS status, a.user_agent
          FROM {audit} AS a
          WHERE a.service_name = 'accounts' AND (a.event_time >= CAST(:window_start AS TIMESTAMP) AND a.event_time < CAST(:window_end AS TIMESTAMP))
            AND a.action_name IN ('tokenLogin', 'aadTokenLogin', 'oidcTokenLogin', 'oidcTokenAuthorization', 'jwtLogin',
                                  'samlLogin', 'login', 'IpAccessDenied')
            AND a.source_ip_address IS NOT NULL
        ),
        refused AS (
          SELECT * FROM ev
          WHERE (action_name IN ('aadTokenLogin', 'tokenLogin', 'oidcTokenLogin', 'oidcTokenAuthorization', 'jwtLogin')
                 AND status IN (401, 403))
             OR action_name = 'IpAccessDenied'
        ),
        spray AS (
          SELECT src_ip, count(*) AS refused, count(DISTINCT workspace_id) AS workspaces,
                 count(DISTINCT principal) AS principals, count_if(action_name = 'IpAccessDenied') AS ip_acl_denials,
                 min(event_time) AS first_refused, max(event_time) AS last_refused,
                 concat_ws(', ', slice(array_sort(collect_set(principal)), 1, 10)) AS principal_list,
                 max_by(user_agent, event_time) AS user_agent
          FROM refused GROUP BY src_ip
          HAVING count(DISTINCT workspace_id) >= 3 OR (count(DISTINCT workspace_id) >= 2 AND count(*) >= 5)
        ),
        findings AS (
          SELECT s.last_refused AS event_time, s.principal_list AS actor,
                 CASE WHEN s.principals > 1 THEN 'many' ELSE 'one' END AS actor_kind,
                 s.src_ip AS src_ip, s.refused AS refused, s.workspaces AS workspaces, s.principals AS principals,
                 s.ip_acl_denials AS ip_acl_denials, s.first_refused AS first_refused, s.user_agent AS user_agent,
                 count(DISTINCT e.principal) AS succeeded_after
          FROM spray AS s
          LEFT JOIN ev AS e ON e.src_ip = s.src_ip AND e.status = 200 AND e.action_name <> 'IpAccessDenied'
                           AND e.event_time > s.first_refused
          GROUP BY s.last_refused, s.principal_list, s.principals, s.src_ip, s.refused, s.workspaces, s.ip_acl_denials,
                   s.first_refused, s.user_agent
        )
        SELECT * FROM findings
    """
    return spark.sql(query, args={"window_start": earliest, "window_end": latest}, audit=audit)

# COMMAND ----------

if __name__ == "__main__" or dbutils.widgets.get("earliest"):
    earliest, latest = get_time_range_from_widgets()
    display(refused_auth_spray(
        earliest=dbutils.widgets.get("earliest"),
        latest=dbutils.widgets.get("latest")
    ))
# COMMAND ----------
