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
# MAGIC     description: A public /24 with no sign-in history in the account presents the credentials
# MAGIC       of several principals, or reaches several workspaces, within 24 hours of its first sign-in.
# MAGIC     objective: 'Credential-dump replay and token-pool validation. Owners do not share a hosting
# MAGIC       IP with each other''s tokens; an actor holding a batch of leaked credentials does. The
# MAGIC       rule takes successful token and OAuth sign-ins (tokenLogin except cluster-internal PATs,
# MAGIC       oidcTokenAuthorization, mintOAuthToken, aadTokenLogin, in-house OAuth client authentication)
# MAGIC       from public IPs, keeps each /24 active in the run window whose first sign-in in the
# MAGIC       last 24 hours had no sign-in from that /24 in the 30 days before, and counts everything
# MAGIC       since that first sign-in, so waves hours apart add up. A principal counts only with
# MAGIC       a client family it did not sign in with, from any address, between 30 and 3 days before
# MAGIC       (an app host, CI runner or SaaS integration that moves to fresh cloud egress keeps its
# MAGIC       client; the last 3 days are left out so an actor''s own sign-ins from its first new
# MAGIC       network cannot vouch for its tool on the next one). It reports a /24 that signed in
# MAGIC       as at least 3 distinct principals (oauth_passthrough is not one) or reached at least
# MAGIC       5 workspaces. Many such waves are validation only (a sign-in and nothing else): the
# MAGIC       alert is still the start of the incident. False positives: a new corporate NAT or VPN
# MAGIC       exit, a newly connected SaaS integration (ETL, BI or monitoring vendor) or new CI runners;
# MAGIC       each fires for up to 24 hours and then becomes history.'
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
                 a.user_agent,
                 -- Client family (the same expression as cwdf_credential_new_network_and_client)
                 CASE WHEN lower(coalesce(a.user_agent, '')) LIKE 'mozilla/%' THEN
                        CASE WHEN a.user_agent RLIKE '(?i)powershell/' THEN 'powershell'
                             WHEN a.user_agent RLIKE 'Edg[A-Za-z]*/' THEN 'edge'
                             WHEN a.user_agent RLIKE 'OPR/' THEN 'opera'
                             WHEN a.user_agent RLIKE '(Firefox|FxiOS)/' THEN 'firefox'
                             WHEN a.user_agent RLIKE '(Chrome|CriOS)/' THEN 'chrome'
                             WHEN a.user_agent RLIKE 'Safari/' THEN 'safari'
                             ELSE coalesce(nullif(regexp_replace(lower(regexp_extract(a.user_agent,
                                    '[)][ ]*([A-Za-z][A-Za-z0-9_]*([-.][A-Za-z][A-Za-z0-9_]*)*)', 1)), '[-_.]*v?[0-9]+$', ''), ''), 'mozilla')
                        END
                      ELSE regexp_replace(lower(regexp_extract(coalesce(a.user_agent, ''),
                             '^([A-Za-z][A-Za-z0-9_]*([-.][A-Za-z][A-Za-z0-9_]*)*)', 1)), '[-_.]*v?[0-9]+$', '')
                 END AS ua_family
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
        recent_first AS (
          -- First sign-in from each /24 active in this run, within the last 24 hours
          SELECT a.net24, min(a.event_time) AS first_time
          FROM auth AS a
          WHERE a.event_time >= (CAST(:window_start AS TIMESTAMP) - INTERVAL 1350 MINUTES)
            AND a.net24 IN (SELECT net24 FROM window_auth)
          GROUP BY a.net24
        ),
        new_nets AS (
          -- New: no sign-in from the /24 in the 30 days before that first one
          SELECT f.* FROM recent_first AS f
          LEFT ANTI JOIN auth AS h
            ON h.net24 = f.net24 AND h.event_time < f.first_time AND h.event_time >= f.first_time - INTERVAL 30 DAYS
        ),
        since_first AS (
          -- Everything from a new /24 since its first sign-in, so waves hours apart add up. oauth_passthrough is a
          -- placeholder identity, not a principal.
          SELECT a.*, n.first_time AS net_first_time FROM auth AS a
          JOIN new_nets AS n ON n.net24 = a.net24 AND a.event_time >= n.first_time
        ),
        probes AS (
          -- A principal counts only with a client family it did not sign in with, from any address, in the 30 days
          -- before the /24's first sign-in. An app host, CI runner or SaaS integration that moves to fresh cloud
          -- egress keeps its client; a replayed credential usually arrives with the attacker's tool.
          -- Asked once per (principal, client family, first sign-in): the pair is known when its latest sign-in
          -- strictly before net_first_time - 3 days is at or after net_first_time - 30 days. The last 3 days do not
          -- count: an actor's own sign-ins from its first new network would otherwise make its tool look known on
          -- the next one. One ordered scan per pair finds it; probes sort before sign-ins at the same instant.
          SELECT DISTINCT principal, ua_family, net_first_time FROM since_first
        ),
        seq AS (
          SELECT a.principal, a.ua_family, a.event_time AS t, 1 AS ord, CAST(NULL AS TIMESTAMP) AS probe_t
          FROM auth AS a
          LEFT SEMI JOIN (SELECT DISTINCT principal, ua_family FROM probes) AS k
            ON k.principal = a.principal AND k.ua_family = a.ua_family
          UNION ALL
          SELECT principal, ua_family, net_first_time - INTERVAL 3 DAYS AS t, 0 AS ord, net_first_time AS probe_t FROM probes
        ),
        known AS (
          SELECT DISTINCT principal, ua_family, probe_t AS net_first_time FROM (
            SELECT principal, ua_family, probe_t,
                   max(CASE WHEN probe_t IS NULL THEN t END) OVER (
                     PARTITION BY principal, ua_family ORDER BY t, ord
                     ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) AS last_before
            FROM seq) AS scan
          WHERE probe_t IS NOT NULL AND last_before >= probe_t - INTERVAL 30 DAYS
        ),
        novel AS (
          SELECT s.* FROM since_first AS s
          LEFT ANTI JOIN known AS k
            ON k.principal = s.principal AND k.ua_family = s.ua_family AND k.net_first_time = s.net_first_time
        ),
        findings AS (
          SELECT max(w.event_time) AS event_time,
                 concat_ws(', ', slice(array_sort(collect_set(CASE WHEN w.principal <> 'oauth_passthrough' THEN w.principal END)), 1, 10)) AS actor,
                 'many' AS actor_kind,
                 max_by(w.src_ip, w.event_time) AS src_ip,
                 w.net24 AS net24,
                 count(DISTINCT CASE WHEN w.principal <> 'oauth_passthrough' THEN w.principal END) AS principals,
                 count(DISTINCT w.credential) AS credentials,
                 count(DISTINCT w.workspace_id) AS workspaces,
                 count(*) AS sign_ins,
                 min(w.event_time) AS first_time,
                 concat_ws(', ', slice(array_sort(collect_set(w.src_ip)), 1, 10)) AS source_ips,
                 concat_ws(', ', slice(array_sort(collect_set(w.user_agent)), 1, 5)) AS user_agents
          FROM novel AS w
          GROUP BY w.net24
          HAVING count(DISTINCT CASE WHEN w.principal <> 'oauth_passthrough' THEN w.principal END) >= 3
              OR count(DISTINCT w.workspace_id) >= 5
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
