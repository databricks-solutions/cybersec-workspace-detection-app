# Databricks notebook source
# MAGIC %run ../../../lib/common

# COMMAND ----------

# MAGIC %md
# MAGIC Generated from `lakewatch/rules/cwdf_one_new_ip_many_principals.yaml` by `lakewatch/tools/build_family_assets.py`.
# MAGIC Do not edit: change the rule, then run the script. The Genie Agent function `detect_one_new_ip_many_principals`
# MAGIC (`genie-agent/functions/05_attack_families.sql`) runs the same SQL.

# COMMAND ----------

# MAGIC %md
# MAGIC ```yaml
# MAGIC dscc:
# MAGIC   author: Arun Pamulapati - Databricks
# MAGIC   created: '2026-12-02T12:00:00'
# MAGIC   modified: '2026-12-02T12:00:00'
# MAGIC   uuid: 4343190a-de40-5f14-bd5d-c128017ccaa8
# MAGIC   content_type: detection
# MAGIC   detection:
# MAGIC     name: One New IP Many Principals
# MAGIC     description: One public IP with no sign-in history in the account presents the credentials
# MAGIC       of several principals, or reaches several workspaces, within one run.
# MAGIC     objective: 'Credential-dump replay and token-pool validation. Owners do not share a hosting
# MAGIC       IP with each other''s tokens; an actor holding a batch of leaked credentials does. The
# MAGIC       rule takes successful token and OAuth sign-ins (tokenLogin except cluster-internal PATs,
# MAGIC       oidcTokenAuthorization, mintOAuthToken, aadTokenLogin, in-house OAuth client authentication)
# MAGIC       from public IPs in the run window, keeps the /24 networks with no sign-in in the 32
# MAGIC       days before, and reports an IP that signed in as at least 3 distinct principals or reached
# MAGIC       at least 5 workspaces. Many such waves are validation only (a sign-in and nothing else):
# MAGIC       the alert is still the start of the incident. False positives: a new corporate NAT or
# MAGIC       VPN exit, a newly connected SaaS integration (ETL, BI or monitoring vendor) or new CI
# MAGIC       runners; each fires once and then becomes history.'
# MAGIC     taxonomy:
# MAGIC     - MITRE.T1078.Valid_Accounts
# MAGIC     - MITRE.T1110.Brute_Force
# MAGIC     fidelity: high
# MAGIC     category: DETECTION
# MAGIC     false_positives: see objective
# MAGIC     severity: high
# MAGIC     platform:
# MAGIC     - databricks
# MAGIC dscc-tests:
# MAGIC   tests:
# MAGIC   - function: one_new_ip_many_principals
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
def one_new_ip_many_principals(earliest: str = None, latest: str = None):
    """cwdf_one_new_ip_many_principals over [earliest, latest). History windows end before earliest, as in a Lakewatch run."""
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    earliest = earliest or (now - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    latest = latest or now.strftime("%Y-%m-%d %H:%M:%S")

    audit = spark.table("system.access.audit")

    query = r"""
        WITH auth AS (
          SELECT a.source_ip_address AS src_ip,
                 coalesce(nullif(regexp_extract(a.source_ip_address, '^([0-9]+[.][0-9]+[.][0-9]+)[.]', 1), ''),
                          a.source_ip_address) AS net24,
                 a.user_identity.email AS principal,
                 coalesce(a.request_params['tokenId'], a.request_params['client_id'], a.user_identity.email) AS credential,
                 a.workspace_id,
                 a.event_time,
                 a.user_agent
          FROM {audit} AS a
          WHERE a.event_time >= (CAST(:window_start AS TIMESTAMP) - INTERVAL 45990 MINUTES) AND a.event_time < CAST(:window_end AS TIMESTAMP)
            AND a.response.status_code = 200
            AND a.action_name IN ('tokenLogin', 'oidcTokenAuthorization', 'mintOAuthToken', 'aadTokenLogin',
                                  'workspaceInHouseOAuthClientAuthentication', 'accountInHouseOAuthClientAuthentication')
            AND coalesce(a.request_params['authenticationMethod'], '') <> 'API_INT_PAT_TOKEN'
            AND a.user_identity.email IS NOT NULL
            AND NOT a.source_ip_address RLIKE
                '^(10[.]|192[.]168[.]|172[.](1[6-9]|2[0-9]|3[01])[.]|100[.](6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])[.]|127[.])'
        ),
        window_auth AS (SELECT * FROM auth WHERE (event_time >= CAST(:window_start AS TIMESTAMP) AND event_time < CAST(:window_end AS TIMESTAMP))),
        first_in_window AS (SELECT net24, min(event_time) AS first_time FROM window_auth GROUP BY net24),
        new_nets AS (
          SELECT f.* FROM first_in_window AS f
          LEFT ANTI JOIN auth AS h
            ON h.net24 = f.net24 AND h.event_time < f.first_time AND h.event_time >= f.first_time - INTERVAL 30 DAYS
        ),
        findings AS (
          SELECT max(w.event_time) AS event_time,
                 concat_ws(', ', slice(array_sort(collect_set(w.principal)), 1, 10)) AS actor,
                 'many' AS actor_kind,
                 w.src_ip AS src_ip,
                 count(DISTINCT w.principal) AS principals,
                 count(DISTINCT w.credential) AS credentials,
                 count(DISTINCT w.workspace_id) AS workspaces,
                 count(*) AS sign_ins,
                 min(w.event_time) AS first_time,
                 concat_ws(', ', slice(array_sort(collect_set(w.user_agent)), 1, 5)) AS user_agents
          FROM window_auth AS w
          JOIN new_nets AS n ON n.net24 = w.net24
          GROUP BY w.src_ip
          HAVING count(DISTINCT w.principal) >= 3 OR count(DISTINCT w.workspace_id) >= 5
        )
        SELECT * FROM findings
    """
    return spark.sql(query, args={"window_start": earliest, "window_end": latest}, audit=audit)

# COMMAND ----------

if __name__ == "__main__" or dbutils.widgets.get("earliest"):
    earliest, latest = get_time_range_from_widgets()
    display(one_new_ip_many_principals(
        earliest=dbutils.widgets.get("earliest"),
        latest=dbutils.widgets.get("latest")
    ))
# COMMAND ----------
