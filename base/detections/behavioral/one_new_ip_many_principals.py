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
# MAGIC     description: A public network (an IPv4 /24, or an IPv6 /64) with no sign-in history in
# MAGIC       the account presents the credentials of several principals, or reaches several workspaces,
# MAGIC       within 24 hours of its first sign-in.
# MAGIC     objective: 'Credential-dump replay and token-pool validation. Owners do not share a hosting
# MAGIC       IP with each other''s tokens; an actor holding a batch of leaked credentials does. The
# MAGIC       rule takes successful token and OAuth sign-ins (tokenLogin except cluster-internal PATs,
# MAGIC       oidcTokenAuthorization, mintOAuthToken, aadTokenLogin, in-house OAuth client authentication)
# MAGIC       from public addresses, keeps each network (an IPv4 /24, or an IPv6 /64) active in the
# MAGIC       run window whose first sign-in in the last 24 hours had no sign-in from that network
# MAGIC       in the 30 days before, and counts everything since that first sign-in, so waves hours
# MAGIC       apart add up. A principal counts toward the principal arm only with a client family
# MAGIC       that is not known for it: a family is known when the principal used it on 3 or more
# MAGIC       distinct days between 30 and 3 days before the network''s first sign-in, from any address
# MAGIC       (an app host, CI runner or SaaS integration that moves to fresh cloud egress keeps its
# MAGIC       client; the last 3 days do not count, so an actor''s own sign-ins from its first new
# MAGIC       network cannot vouch for its tool on the next one). A null user agent is never a known
# MAGIC       client. The alert reports a network that signed in as at least 3 distinct principals
# MAGIC       (oauth_passthrough is not one) or reached at least 5 workspaces, counting every principal''s
# MAGIC       sign-ins (the reasons column says which). Many such waves are validation only (a sign-in
# MAGIC       and nothing else): the alert is still the start of an investigation. Allow-list principal
# MAGIC       entries drop that principal''s sign-ins before counting.'
# MAGIC     taxonomy:
# MAGIC     - MITRE.T1078.Valid_Accounts
# MAGIC     - MITRE.T1110.Brute_Force
# MAGIC     fidelity: high
# MAGIC     category: DETECTION
# MAGIC     benign_scenarios:
# MAGIC     - scenario: A new corporate NAT or VPN exit that several users reach with a client they
# MAGIC         have not used before.
# MAGIC       allowlist_hint: src_ip
# MAGIC     - scenario: A newly connected SaaS integration, such as an ETL, BI or monitoring vendor,
# MAGIC         signing in as several principals.
# MAGIC       allowlist_hint: src_ip
# MAGIC     - scenario: New CI runners that sign in as several service principals with a client those
# MAGIC         principals have not used.
# MAGIC       allowlist_hint: src_ip
# MAGIC     severity: high
# MAGIC     consequence: credential_use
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
        WITH sign_ins AS (
          -- Successful token and OAuth sign-ins from every address. Private sign-ins are history (known clients) but never
          -- candidates. net24 is the network: the /24 of an IPv4 address, the /64 of an IPv6 address (its first four groups).
          SELECT a.source_ip_address AS src_ip,
                 CASE WHEN a.source_ip_address RLIKE '^::ffff:[0-9.]+$'
                        THEN regexp_extract(a.source_ip_address, '^::ffff:([0-9]+[.][0-9]+[.][0-9]+)[.]', 1)
                      WHEN a.source_ip_address LIKE '%:%'
                        THEN -- IPv6: the /64 (first four groups after expanding '::' and dropping leading zeros)
                                      concat_ws(':', slice(transform(
                                        CASE WHEN lower(a.source_ip_address) LIKE '%::%' THEN concat(
                                            CASE WHEN split(lower(a.source_ip_address), '::')[0] = '' THEN CAST(array() AS ARRAY<STRING>) ELSE split(split(lower(a.source_ip_address), '::')[0], ':') END,
                                            array_repeat('0', 8 - (CASE WHEN split(lower(a.source_ip_address), '::')[0] = '' THEN 0 ELSE size(split(split(lower(a.source_ip_address), '::')[0], ':')) END)
                                                                - (CASE WHEN split(lower(a.source_ip_address), '::')[1] = '' THEN 0 ELSE size(split(split(lower(a.source_ip_address), '::')[1], ':')) END)),
                                            CASE WHEN split(lower(a.source_ip_address), '::')[1] = '' THEN CAST(array() AS ARRAY<STRING>) ELSE split(split(lower(a.source_ip_address), '::')[1], ':') END)
                                        ELSE split(lower(a.source_ip_address), ':') END,
                                        g -> regexp_replace(g, '^0+(?=.)', '')), 1, 4))
                      ELSE coalesce(nullif(regexp_extract(a.source_ip_address, '^([0-9]+[.][0-9]+[.][0-9]+)[.]', 1), ''),
                                    a.source_ip_address)
                 END AS net24,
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
                 END AS ua_family,
                 a.source_ip_address RLIKE
                   '^(::ffff:)?(10[.]|192[.]168[.]|172[.](1[6-9]|2[0-9]|3[01])[.]|100[.](6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])[.]|127[.])|^[fF][cCdD][0-9a-fA-F]*:|^[fF][eE][89abAB][0-9a-fA-F]*:|^::1$' AS private_src
          FROM {audit} AS a
          WHERE a.event_time >= (CAST(:window_start AS TIMESTAMP) - INTERVAL 45990 MINUTES) AND a.event_time < CAST(:window_end AS TIMESTAMP)
            AND a.response.status_code = 200
            AND a.action_name IN ('tokenLogin', 'oidcTokenAuthorization', 'mintOAuthToken', 'aadTokenLogin',
                                  'workspaceInHouseOAuthClientAuthentication', 'accountInHouseOAuthClientAuthentication')
            AND coalesce(a.request_params['authenticationMethod'], '') <> 'API_INT_PAT_TOKEN'
            AND a.user_identity.email IS NOT NULL
            AND a.source_ip_address IS NOT NULL
        ),
        auth AS (SELECT * FROM sign_ins WHERE NOT private_src),
        window_auth AS (SELECT * FROM auth WHERE (event_time >= CAST(:window_start AS TIMESTAMP) AND event_time < CAST(:window_end AS TIMESTAMP))),
        recent_first AS (
          -- First public sign-in from each network active in this run, within the last 24 hours
          SELECT a.net24, min(a.event_time) AS first_time
          FROM auth AS a
          WHERE a.event_time >= (CAST(:window_start AS TIMESTAMP) - INTERVAL 1350 MINUTES)
            AND a.net24 IN (SELECT net24 FROM window_auth)
          GROUP BY a.net24
        ),
        new_nets AS (
          -- New: no public sign-in from the network in the 30 days before that first one
          SELECT f.* FROM recent_first AS f
          LEFT ANTI JOIN auth AS h
            ON h.net24 = f.net24 AND h.event_time < f.first_time AND h.event_time >= f.first_time - INTERVAL 30 DAYS
        ),
        since_first AS (
          -- Everything from a new network since its first sign-in, so waves hours apart add up. oauth_passthrough is a
          -- placeholder identity, not a principal. Allow-listed principals are dropped here, before they are counted.
          SELECT a.*, n.first_time AS net_first_time FROM auth AS a
          JOIN new_nets AS n ON n.net24 = a.net24 AND a.event_time >= n.first_time
        ),
        probes AS (
          -- One probe per (principal, client family, network first sign-in): is the family known for the principal?
          SELECT DISTINCT principal, ua_family, net_first_time FROM since_first
        ),
        client_days AS (
          -- The whole days each principal used each client family, from any address. A null user agent is never a client.
          SELECT DISTINCT principal, ua_family, to_date(event_time) AS d FROM sign_ins WHERE ua_family <> ''
        ),
        known AS (
          -- A client is known for a principal when it used the family on 3 or more distinct days from 30 to 3 days before the
          -- network's first sign-in. One validation sign-in (one day) does not make a client known; the last 3 days do not
          -- count, so an actor's own sign-ins from its first new network cannot vouch for its tool on the next one.
          SELECT p.principal, p.ua_family, p.net_first_time
          FROM probes AS p
          JOIN client_days AS d
            ON d.principal = p.principal AND d.ua_family = p.ua_family
           AND d.d >= to_date(p.net_first_time - INTERVAL 30 DAYS) AND d.d < to_date(p.net_first_time - INTERVAL 3 DAYS)
          GROUP BY p.principal, p.ua_family, p.net_first_time
          HAVING count(*) >= 3
        ),
        tagged AS (
          -- novel: the sign-in is with a client the principal did not use before the network. Every sign-in counts toward
          -- the workspace arm; only novel ones count toward the principal arm.
          SELECT s.*, k.principal IS NULL AS novel
          FROM since_first AS s
          LEFT JOIN known AS k
            ON k.principal = s.principal AND k.ua_family = s.ua_family AND k.net_first_time = s.net_first_time
        ),
        agg AS (
          SELECT max(t.event_time) AS event_time,
                 concat_ws(', ', slice(array_sort(collect_set(CASE WHEN t.principal <> 'oauth_passthrough' THEN t.principal END)), 1, 10)) AS actor,
                 'many' AS actor_kind,
                 max_by(t.src_ip, t.event_time) AS src_ip,
                 t.net24 AS net24,
                 count(DISTINCT CASE WHEN t.novel AND t.principal <> 'oauth_passthrough' THEN t.principal END) AS principals,
                 count(DISTINCT t.credential) AS credentials,
                 count(DISTINCT t.workspace_id) AS workspaces,
                 count(*) AS sign_ins,
                 min(t.event_time) AS first_time,
                 concat_ws(', ', slice(array_sort(collect_set(t.src_ip)), 1, 10)) AS source_ips,
                 concat_ws(', ', slice(array_sort(collect_set(t.user_agent)), 1, 5)) AS user_agents
          FROM tagged AS t
          GROUP BY t.net24
        ),
        findings AS (
          SELECT g.*,
                 concat_ws(', ', filter(array(
                   CASE WHEN g.principals >= 3 THEN 'principals' END,
                   CASE WHEN g.workspaces >= 5 THEN 'workspaces' END), x -> x IS NOT NULL)) AS reasons
          FROM agg AS g
          WHERE g.principals >= 3 OR g.workspaces >= 5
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
