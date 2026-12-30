# Databricks notebook source
# MAGIC %run ../../../lib/common

# COMMAND ----------

# MAGIC %md
# MAGIC Generated from `lakewatch/rules/cwdf_token_multi_network_rotation.yaml` by `lakewatch/tools/build_family_assets.py`.
# MAGIC Do not edit: change the rule, then run the script. The Genie Agent function `detect_token_multi_network_rotation`
# MAGIC (`genie-agent/functions/05_attack_families.sql`) runs the same SQL.

# COMMAND ----------

# MAGIC %md
# MAGIC ```yaml
# MAGIC dscc:
# MAGIC   author: Arun Pamulapati - Databricks
# MAGIC   created: '2026-12-02T12:00:00'
# MAGIC   modified: '2026-12-02T12:00:00'
# MAGIC   uuid: 963f408c-03e3-5eae-a2b2-c8fb1941b629
# MAGIC   content_type: detection
# MAGIC   detection:
# MAGIC     name: Token Multi Network Rotation
# MAGIC     description: One PAT or service principal credential authenticates from many networks
# MAGIC       in one run -- at least 10 public networks (IPv4 /24s or IPv6 /64s), or at least 3 networks
# MAGIC       new for that credential.
# MAGIC     objective: A token lives in one place; a leaked one is replayed through proxy pools, Tor,
# MAGIC       rotating hosting exits or several actors at once. Per credential (an external PAT's
# MAGIC       tokenId, or a service principal -- its short-lived OAuth tokens count as the principal)
# MAGIC       over successful authentications from public IPs in the run window, the rule reports
# MAGIC       at least 10 distinct networks (an IPv4 /24, or an IPv6 /64), or at least 3 networks
# MAGIC       the credential did not use in the 32 days before. Private addresses (IPv4 RFC 1918 and
# MAGIC       CGNAT, IPv6 unique-local fc00::/7, link-local, loopback) do not count. Databricks platform
# MAGIC       egress IPs (cluster and Apps / serverless egress) are excluded. Token-keyed counterpart
# MAGIC       of the session rules, which see browser sessions.
# MAGIC     taxonomy:
# MAGIC     - MITRE.T1550.Use_Alternate_Authentication_Material
# MAGIC     - MITRE.T1090.Proxy
# MAGIC     fidelity: medium
# MAGIC     category: DETECTION
# MAGIC     benign_scenarios:
# MAGIC     - scenario: A credential shared across CI runners in several clouds, each with its own
# MAGIC         address range.
# MAGIC       allowlist_hint: principal
# MAGIC     - scenario: A corporate egress pool spanning several /24 networks on a credential's first
# MAGIC         use, which is tuned through the three-new-networks threshold rather than a principal
# MAGIC         allow-list row, since that row would also hide a later replay of a stolen token.
# MAGIC       allowlist_hint: none
# MAGIC     severity: high
# MAGIC     consequence: credential_use
# MAGIC     platform:
# MAGIC     - databricks
# MAGIC dscc-tests:
# MAGIC   tests:
# MAGIC   - function: token_multi_network_rotation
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
def token_multi_network_rotation(earliest: str = None, latest: str = None):
    """cwdf_token_multi_network_rotation over [earliest, latest). History windows end before earliest, as in a Lakewatch run."""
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
        l AS (
          SELECT CASE WHEN a.request_params['authenticationMethod'] = 'API_EXT_PAT_TOKEN' THEN a.request_params['tokenId']
                      ELSE a.user_identity.email END AS credential,
                 a.user_identity.email AS actor, a.event_time, a.user_agent, a.source_ip_address AS src_ip,
                 -- net24 is the network: the /24 of an IPv4 address, or the /64 of an IPv6 address (its first four groups).
                 -- An IPv4-mapped address (::ffff:a.b.c.d), or an IPv4 address with a port (a.b.c.d:443), is its IPv4 /24.
                 CASE WHEN a.source_ip_address RLIKE '^[0-9]+[.][0-9]+[.][0-9]+[.][0-9]+:[0-9]+$'
                        THEN regexp_extract(a.source_ip_address, '^([0-9]+[.][0-9]+[.][0-9]+)[.]', 1)
                      WHEN a.source_ip_address RLIKE '^::ffff:[0-9.]+$'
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
                 END AS net24
          FROM {audit} AS a
          WHERE a.response.status_code = 200
            AND a.event_time >= (CAST(:window_start AS TIMESTAMP) - INTERVAL 45990 MINUTES) AND a.event_time < CAST(:window_end AS TIMESTAMP)
            AND ((a.action_name = 'tokenLogin' AND a.request_params['authenticationMethod'] = 'API_EXT_PAT_TOKEN')
                 OR (a.action_name IN ('oidcTokenAuthorization', 'mintOAuthToken') AND a.user_identity.email RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$'))
            AND a.source_ip_address IS NOT NULL
            -- private IPv4 and IPv6 (ULA fc00::/7, link-local fe80::/10, loopback ::1) are platform or internal, not public
            AND NOT (a.source_ip_address RLIKE '^(::ffff:)?(10[.]|192[.]168[.]|172[.](1[6-9]|2[0-9]|3[01])[.]|100[.](6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])[.]|127[.])|^[fF][cCdD][0-9a-fA-F]*:|^[fF][eE][89abAB][0-9a-fA-F]*:|^::1$')
        ),
        hist AS (SELECT DISTINCT credential, net24 FROM l WHERE event_time < (CAST(:window_start AS TIMESTAMP) - INTERVAL 30 MINUTES)),
        findings AS (
          SELECT max(w.event_time) AS event_time, max(w.actor) AS actor,
                 CASE WHEN max(w.actor) RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$' THEN 'sp' ELSE 'user' END AS actor_kind,
                 concat_ws(', ', slice(array_sort(collect_set(w.src_ip)), 1, 10)) AS src_ip,
                 w.credential AS credential,
                 count(DISTINCT w.net24) AS nets24,
                 -- context only: the /16 of an IPv4 address, or the /48 of an IPv6 address (its first three groups)
                 count(DISTINCT CASE WHEN w.net24 LIKE '%:%' THEN concat_ws(':', slice(split(w.net24, ':'), 1, 3))
                                     ELSE substring_index(w.net24, '.', 2) END) AS nets16,
                 count(DISTINCT CASE WHEN h.net24 IS NULL THEN w.net24 END) AS new_nets24,
                 concat_ws(', ', slice(array_sort(collect_set(w.user_agent)), 1, 5)) AS user_agents,
                 min(w.event_time) AS first_time
          FROM l AS w
          LEFT ANTI JOIN platform_ips AS pi ON pi.ip = w.src_ip
          LEFT JOIN hist AS h ON h.credential = w.credential AND h.net24 = w.net24
          WHERE (w.event_time >= CAST(:window_start AS TIMESTAMP) AND w.event_time < CAST(:window_end AS TIMESTAMP))
          GROUP BY w.credential
          HAVING count(DISTINCT w.net24) >= 10 OR count(DISTINCT CASE WHEN h.net24 IS NULL THEN w.net24 END) >= 3
        )
        SELECT * FROM findings
    """
    return spark.sql(query, args={"window_start": earliest, "window_end": latest}, audit=audit)

# COMMAND ----------

if __name__ == "__main__" or dbutils.widgets.get("earliest"):
    earliest, latest = get_time_range_from_widgets()
    display(token_multi_network_rotation(
        earliest=dbutils.widgets.get("earliest"),
        latest=dbutils.widgets.get("latest")
    ))
# COMMAND ----------
