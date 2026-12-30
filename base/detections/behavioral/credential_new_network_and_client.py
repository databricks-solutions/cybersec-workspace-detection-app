# Databricks notebook source
# MAGIC %run ../../../lib/common

# COMMAND ----------

# MAGIC %md
# MAGIC Generated from `lakewatch/rules/cwdf_credential_new_network_and_client.yaml` by `lakewatch/tools/build_family_assets.py`.
# MAGIC Do not edit: change the rule, then run the script. The Genie Agent function `detect_credential_new_network_and_client`
# MAGIC (`genie-agent/functions/05_attack_families.sql`) runs the same SQL.

# COMMAND ----------

# MAGIC %md
# MAGIC ```yaml
# MAGIC dscc:
# MAGIC   author: Arun Pamulapati - Databricks
# MAGIC   created: '2026-12-02T12:00:00'
# MAGIC   modified: '2026-12-02T12:00:00'
# MAGIC   uuid: 562b956b-6965-597a-b141-47a0589b5d62
# MAGIC   content_type: detection
# MAGIC   detection:
# MAGIC     name: Credential New Network And Client
# MAGIC     description: An external credential (personal access token or service principal OAuth
# MAGIC       secret) is used from a network and a client family that this credential has never used.
# MAGIC     objective: Leaked-credential replay. A successful external PAT login (tokenLogin, API_EXT_PAT_TOKEN)
# MAGIC       or a service principal OAuth or Entra authentication (mintOAuthToken, oidcTokenAuthorization,
# MAGIC       aadTokenLogin, workspace/accountInHouseOAuthClientAuthentication) arrives from a public
# MAGIC       network (an IPv4 /24, or an IPv6 /64) that is absent from that credential's history
# MAGIC       in the 30 days before, AND with a user-agent family (the product name without its version;
# MAGIC       for browser and PowerShell user agents, the browser product or powershell) that the
# MAGIC       credential has not used often in those 30 days. A family is known once the credential
# MAGIC       used it at least 5 times, or at least twice and on 5% or more of its logins; one use
# MAGIC       never makes a family known, so one stray curl call does not make curl known. A null
# MAGIC       user agent is its own family and is never known. A replayed token moves to a new host
# MAGIC       and a new tool (curl, python-requests, Python-urllib, Go-http-client) at the same time;
# MAGIC       an owner who changes network usually keeps the client, and an SDK upgrade changes the
# MAGIC       version, not the family. Requires both conditions and at least 3 days of history for
# MAGIC       the credential; logins from private addresses (IPv4 RFC 1918 and CGNAT, IPv6 fc00::/7,
# MAGIC       fe80::/10, ::1) count toward that history and toward known clients, but never make a
# MAGIC       network known. Brand-new credentials are out of scope (see the dormant and minting rules).
# MAGIC     taxonomy:
# MAGIC     - MITRE.T1078.Valid_Accounts
# MAGIC     - MITRE.T1550.Use_Alternate_Authentication_Material
# MAGIC     fidelity: high
# MAGIC     category: DETECTION
# MAGIC     benign_scenarios:
# MAGIC     - scenario: An owner who moves to a new network and starts using a new tool on the same
# MAGIC         day.
# MAGIC       allowlist_hint: principal
# MAGIC     - scenario: A CI system migrated to new runners that use a different client.
# MAGIC       allowlist_hint: principal
# MAGIC     - scenario: A service principal with no user agent that moves to new egress.
# MAGIC       allowlist_hint: principal
# MAGIC     severity: high
# MAGIC     consequence: credential_use
# MAGIC     platform:
# MAGIC     - databricks
# MAGIC dscc-tests:
# MAGIC   tests:
# MAGIC   - function: credential_new_network_and_client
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
def credential_new_network_and_client(earliest: str = None, latest: str = None):
    """cwdf_credential_new_network_and_client over [earliest, latest). History windows end before earliest, as in a Lakewatch run."""
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    earliest = earliest or (now - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    latest = latest or now.strftime("%Y-%m-%d %H:%M:%S")

    audit = spark.table("system.access.audit")

    query = r"""
        WITH auth AS (
          -- Successful external credential logins, private and public. Private rows count as history (the 3-day gate
          -- and known clients) but never as a candidate or as a known network.
          -- net24 is the network: the /24 of an IPv4 address, the /64 of an IPv6 address (its first four groups).
          SELECT coalesce(a.request_params['tokenId'], a.user_identity.email) AS credential,
                 a.user_identity.email AS actor,
                 a.action_name AS action,
                 a.event_time,
                 a.source_ip_address AS src_ip,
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
                 -- Client family, so an upgrade is not a new client: for browser-style UAs (Mozilla/...) the
                 -- PowerShell or browser product (edge, chrome, firefox, safari, opera), never the shared
                 -- 'mozilla' token; otherwise the leading product name up to its first version or '/'
                 -- (databricks-cli-0.18.0-runs-list-<id> -> databricks-cli, python-requests/2.32 -> python-requests).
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
                 a.user_agent,
                 coalesce(a.source_ip_address RLIKE
                   '^(::ffff:)?(10[.]|192[.]168[.]|172[.](1[6-9]|2[0-9]|3[01])[.]|100[.](6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])[.]|127[.])|^[fF][cCdD][0-9a-fA-F]*:|^[fF][eE][89abAB][0-9a-fA-F]*:|^::1$',
                   false) AS private_src
          FROM {audit} AS a
          WHERE a.event_time >= (CAST(:window_start AS TIMESTAMP) - INTERVAL 45990 MINUTES) AND a.event_time < CAST(:window_end AS TIMESTAMP)
            AND a.response.status_code = 200
            AND ((a.action_name = 'tokenLogin' AND a.request_params['authenticationMethod'] = 'API_EXT_PAT_TOKEN')
                 OR (a.action_name IN ('mintOAuthToken', 'oidcTokenAuthorization', 'aadTokenLogin',
                                       'workspaceInHouseOAuthClientAuthentication', 'accountInHouseOAuthClientAuthentication')
                     AND a.user_identity.email RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$'))
        ),
        candidates AS (
          SELECT credential, actor, net24, ua_family,
                 min(event_time) AS first_time, max(event_time) AS event_time, count(*) AS events,
                 max_by(src_ip, event_time) AS src_ip, max_by(user_agent, event_time) AS user_agent,
                 max_by(action, event_time) AS action
          FROM auth
          WHERE (event_time >= CAST(:window_start AS TIMESTAMP) AND event_time < CAST(:window_end AS TIMESTAMP)) AND NOT private_src AND src_ip IS NOT NULL
          GROUP BY credential, actor, net24, ua_family
        ),
        with_history AS (
          SELECT c.* FROM candidates AS c
          LEFT SEMI JOIN auth AS h
            ON h.credential = c.credential AND h.event_time < c.first_time - INTERVAL 3 DAYS
        ),
        new_network AS (
          SELECT c.* FROM with_history AS c
          LEFT ANTI JOIN auth AS h
            ON h.credential = c.credential AND h.net24 = c.net24 AND NOT h.private_src
           AND h.event_time < c.first_time AND h.event_time >= c.first_time - INTERVAL 30 DAYS
        ),
        client_seen AS (
          -- How often the credential used this client family in the 30 days before. A family is known at 5 logins, or
          -- at 2 logins that are 5% of the credential's logins; a single use never makes it known.
          SELECT c.credential, c.net24, c.ua_family, c.first_time,
                 count(h.credential) AS prior_logins,
                 count_if(h.ua_family = c.ua_family) AS family_logins
          FROM new_network AS c
          LEFT JOIN auth AS h
            ON h.credential = c.credential
           AND h.event_time < c.first_time AND h.event_time >= c.first_time - INTERVAL 30 DAYS
          GROUP BY c.credential, c.net24, c.ua_family, c.first_time
        ),
        findings AS (
          SELECT c.event_time AS event_time,
                 c.actor AS actor,
                 CASE WHEN c.actor RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$'
                      THEN 'sp' ELSE 'user' END AS actor_kind,
                 c.src_ip AS src_ip,
                 c.credential AS credential,
                 c.net24 AS net24,
                 c.ua_family AS ua_family,
                 c.user_agent AS user_agent,
                 c.action AS action,
                 c.first_time AS first_time,
                 c.events AS events,
                 s.family_logins AS family_logins,
                 s.prior_logins AS prior_logins
          FROM new_network AS c
          JOIN client_seen AS s
            ON s.credential = c.credential AND s.net24 = c.net24 AND s.ua_family = c.ua_family AND s.first_time = c.first_time
          -- A null user agent (ua_family '') is never a known client
          WHERE c.ua_family = '' OR NOT (s.family_logins >= 5 OR (s.family_logins >= 2 AND s.family_logins >= 0.05 * s.prior_logins))
        )
        SELECT * FROM findings
    """
    return spark.sql(query, args={"window_start": earliest, "window_end": latest}, audit=audit)

# COMMAND ----------

if __name__ == "__main__" or dbutils.widgets.get("earliest"):
    earliest, latest = get_time_range_from_widgets()
    display(credential_new_network_and_client(
        earliest=dbutils.widgets.get("earliest"),
        latest=dbutils.widgets.get("latest")
    ))
# COMMAND ----------
