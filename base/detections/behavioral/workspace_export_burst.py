# Databricks notebook source
# MAGIC %run ../../../lib/common

# COMMAND ----------

# MAGIC %md
# MAGIC Generated from `lakewatch/rules/cwdf_workspace_export_burst.yaml` by `lakewatch/tools/build_family_assets.py`.
# MAGIC Do not edit: change the rule, then run the script. The Genie Agent function `detect_workspace_export_burst`
# MAGIC (`genie-agent/functions/05_attack_families.sql`) runs the same SQL.

# COMMAND ----------

# MAGIC %md
# MAGIC ```yaml
# MAGIC dscc:
# MAGIC   author: Arun Pamulapati - Databricks
# MAGIC   created: '2026-12-02T12:00:00'
# MAGIC   modified: '2026-12-02T12:00:00'
# MAGIC   uuid: ba34f0dd-8dbb-59cb-92b4-0edd880cb5c1
# MAGIC   content_type: detection
# MAGIC   detection:
# MAGIC     name: Workspace Export Burst
# MAGIC     description: Workspace exports across other users' home folders, of credential-shaped
# MAGIC       files, or in bulk from a source that never exported.
# MAGIC     objective: 'Source-code and embedded-credential theft. Attackers with a stolen token pull
# MAGIC       code and configuration wholesale to look for embedded credentials; owners export their
# MAGIC       own work. Per principal and source IP in the run window, over successful workspaceExport
# MAGIC       in any format (SOURCE included), the rule reports any of: exports from at least 3 other
# MAGIC       users'' home folders (/Users/<x>/ other than service principals, or /Repos/<email>/);
# MAGIC       a credential-shaped file (.env, .databrickscfg, kubeconfig, .pgpass, .tfvars, .tfstate,
# MAGIC       .docker/config.json, .pem, .key, .p12, .pfx, .jks, id_rsa, .npmrc, .git/config, .mcp_servers.json,
# MAGIC       credentials, secrets.json/yaml/toml) exported from another user''s home by any client;
# MAGIC       or at least 20 distinct paths from a public IP (not Databricks platform egress) from
# MAGIC       a network (an IPv4 /24 or IPv6 /64) the principal has not exported from on 3 or more
# MAGIC       days in the 32 days before, with a client family it has not exported with on 3 or more
# MAGIC       days (CI on rotating runner addresses keeps its client). The home and credential-file
# MAGIC       tests count every source, but stay quiet for a routine exporter (at least 5 such days
# MAGIC       of the 14 before) from an established network, one it has exported from on 3 or more
# MAGIC       days. Browser user agents count as the browser product (edge, chrome, firefox, safari),
# MAGIC       not the shared mozilla token; a null user agent never establishes a client.'
# MAGIC     taxonomy:
# MAGIC     - MITRE.T1213.Data_from_Information_Repositories
# MAGIC     - MITRE.T1567.Exfiltration_Over_Web_Service
# MAGIC     - MITRE.T1552.Unsecured_Credentials
# MAGIC     fidelity: high
# MAGIC     category: DETECTION
# MAGIC     benign_scenarios:
# MAGIC     - scenario: An admin exporting several departing users' folders during offboarding.
# MAGIC       allowlist_hint: principal
# MAGIC     - scenario: A deploy identity reading a credential-shaped file, such as an env file, from
# MAGIC         another user's home during a rollout.
# MAGIC       allowlist_hint: principal+src_ip
# MAGIC     - scenario: A new backup job that exports many home folders on its first run.
# MAGIC       allowlist_hint: principal
# MAGIC     - scenario: A CI runner that moves to new egress with a client it has used on fewer than
# MAGIC         three days.
# MAGIC       allowlist_hint: principal
# MAGIC     severity: high
# MAGIC     consequence: data_exfiltration
# MAGIC     platform:
# MAGIC     - databricks
# MAGIC dscc-tests:
# MAGIC   tests:
# MAGIC   - function: workspace_export_burst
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
def workspace_export_burst(earliest: str = None, latest: str = None):
    """cwdf_workspace_export_burst over [earliest, latest). History windows end before earliest, as in a Lakewatch run."""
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
        e AS (
          SELECT a.user_identity.email AS actor, a.source_ip_address AS src_ip, a.user_agent, a.event_time,
                 a.request_params['notebookFullPath'] AS path,
                 -- net24 is the network: the /24 of an IPv4 address, the /64 of an IPv6 address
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
                 -- A person's home: /Users/<name> (not a service principal's application id) or /Repos/<email>
                 CASE WHEN regexp_extract(coalesce(a.request_params['notebookFullPath'], ''), '^(/Workspace)?/(Users|Repos)/([^/]+)', 2) = 'Users'
                           AND NOT lower(regexp_extract(a.request_params['notebookFullPath'], '^(/Workspace)?/Users/([^/]+)', 2))
                               RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$'
                        THEN lower(regexp_extract(a.request_params['notebookFullPath'], '^(/Workspace)?/Users/([^/]+)', 2))
                      WHEN regexp_extract(coalesce(a.request_params['notebookFullPath'], ''), '^(/Workspace)?/Repos/([^/]+@[^/]+)', 2) <> ''
                        THEN lower(regexp_extract(a.request_params['notebookFullPath'], '^(/Workspace)?/Repos/([^/]+@[^/]+)', 2))
                      ELSE '' END AS home_owner
          FROM {audit} AS a
          WHERE a.action_name = 'workspaceExport' AND a.response.status_code = 200
            AND a.event_time >= (CAST(:window_start AS TIMESTAMP) - INTERVAL 45990 MINUTES) AND a.event_time < CAST(:window_end AS TIMESTAMP)
            AND a.user_identity.email IS NOT NULL
        ),
        hist_net AS (
          -- Established networks: exported from the /24 (or IPv6 /64) on 3 or more distinct days of the 32 before (ending
          -- 2 hours ago). One earlier export from an address does not establish it.
          SELECT actor, net24 FROM e WHERE event_time < (CAST(:window_start AS TIMESTAMP) - INTERVAL 30 MINUTES)
          GROUP BY actor, net24
          HAVING count(DISTINCT to_date(event_time)) >= 3
        ),
        hist_client AS (
          -- Established client families: exported with the family on 3 or more distinct days. A null user agent (ua_family '')
          -- never establishes a client.
          SELECT actor, ua_family FROM e
          WHERE event_time < (CAST(:window_start AS TIMESTAMP) - INTERVAL 30 MINUTES) AND ua_family <> ''
          GROUP BY actor, ua_family
          HAVING count(DISTINCT to_date(event_time)) >= 3
        ),
        habit AS (
          -- Routine exporters: days in the 14 before (ending 2 hours ago) on which the principal exported 3 or more
          -- other people's homes or a credential-shaped file. A backup or scanning job does this every day.
          SELECT actor, count(*) AS habit_days FROM (
            SELECT actor, to_date(event_time) AS d,
                   count(DISTINCT CASE WHEN home_owner <> '' AND home_owner <> lower(actor) THEN home_owner END) AS homes,
                   count(DISTINCT CASE WHEN home_owner <> '' AND home_owner <> lower(actor)
                                        AND lower(path) RLIKE
                                            '((^|/)[.]env([.]|$)|[^/][.]env$|[.]databrickscfg|kubeconfig|[.]kube/config|[.]pgpass|[.]tfvars([.]json)?$|[.]docker/config[.]json|[.]mcp_servers[.]json|[.]tfstate|[.]npmrc|[.]git/config|[.](pem|key|p12|pfx|jks|keystore)$|(^|/)id_(rsa|dsa|ecdsa|ed25519)$|(^|/)credentials([.](json|ya?ml|csv|ini))?$|secrets?[.](json|ya?ml|toml))'
                                       THEN path END) AS creds
            FROM e
            WHERE event_time >= (CAST(:window_start AS TIMESTAMP) - INTERVAL 20070 MINUTES) - INTERVAL 2 HOURS
              AND event_time < (CAST(:window_start AS TIMESTAMP) - INTERVAL 30 MINUTES)
            GROUP BY actor, to_date(event_time)) AS per_day
          WHERE homes >= 3 OR creds >= 1
          GROUP BY actor
        ),
        scored AS (
          -- new_source: a public, non-platform address in a network the principal has not exported from on 3 or more days,
          -- with a client family it has not exported with on 3 or more days. CI on rotating runner IPs keeps its client,
          -- so it does not look new.
          SELECT w.actor, w.src_ip,
                 count(DISTINCT w.path) AS paths,
                 count(DISTINCT CASE WHEN w.home_owner <> '' AND w.home_owner <> lower(w.actor) THEN w.home_owner END) AS other_homes,
                 count(DISTINCT CASE WHEN w.home_owner <> '' AND w.home_owner <> lower(w.actor)
                                      AND lower(w.path) RLIKE
                                          '((^|/)[.]env([.]|$)|[^/][.]env$|[.]databrickscfg|kubeconfig|[.]kube/config|[.]pgpass|[.]tfvars([.]json)?$|[.]docker/config[.]json|[.]mcp_servers[.]json|[.]tfstate|[.]npmrc|[.]git/config|[.](pem|key|p12|pfx|jks|keystore)$|(^|/)id_(rsa|dsa|ecdsa|ed25519)$|(^|/)credentials([.](json|ya?ml|csv|ini))?$|secrets?[.](json|ya?ml|toml))'
                                     THEN w.path END) AS credential_paths,
                 max(hn.actor IS NULL AND hc.actor IS NULL AND pi.ip IS NULL AND w.src_ip IS NOT NULL
                     AND NOT w.src_ip RLIKE '^(::ffff:)?(10[.]|192[.]168[.]|172[.](1[6-9]|2[0-9]|3[01])[.]|100[.](6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])[.]|127[.])|^[fF][cCdD][0-9a-fA-F]*:|^[fF][eE][89abAB][0-9a-fA-F]*:|^::1$') AS new_source,
                 concat_ws(', ', slice(array_sort(collect_set(CASE WHEN w.home_owner <> '' AND w.home_owner <> lower(w.actor)
                                                                   THEN w.home_owner END)), 1, 10)) AS homes,
                 concat_ws(', ', slice(array_sort(collect_set(w.user_agent)), 1, 5)) AS user_agents,
                 min(w.event_time) AS first_time, max(w.event_time) AS event_time,
                 max(hn.actor IS NOT NULL) AS known_net, max(coalesce(hb.habit_days, 0)) AS habit_days
          FROM e AS w
          LEFT JOIN hist_net AS hn ON hn.actor = w.actor AND hn.net24 = w.net24
          LEFT JOIN hist_client AS hc ON hc.actor = w.actor AND hc.ua_family = w.ua_family
          LEFT JOIN platform_ips AS pi ON pi.ip = w.src_ip
          LEFT JOIN habit AS hb ON hb.actor = w.actor
          WHERE (w.event_time >= CAST(:window_start AS TIMESTAMP) AND w.event_time < CAST(:window_end AS TIMESTAMP))
          GROUP BY w.actor, w.src_ip
        ),
        findings AS (
          SELECT event_time, actor,
                 CASE WHEN actor RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$' THEN 'sp' ELSE 'user' END AS actor_kind,
                 src_ip, paths, other_homes, credential_paths, new_source, homes, user_agents, first_time
          FROM scored
          -- The homes and credential arms stay quiet for a routine exporter (5 or more such days of the last 14) from an
          -- established network (exported from it on 3 or more days); the same identity from a new place still fires.
          WHERE ((other_homes >= 3 OR credential_paths >= 1) AND NOT (habit_days >= 5 AND known_net))
             OR (paths >= 20 AND new_source)
        )
        SELECT * FROM findings
    """
    return spark.sql(query, args={"window_start": earliest, "window_end": latest}, audit=audit)

# COMMAND ----------

if __name__ == "__main__" or dbutils.widgets.get("earliest"):
    earliest, latest = get_time_range_from_widgets()
    display(workspace_export_burst(
        earliest=dbutils.widgets.get("earliest"),
        latest=dbutils.widgets.get("latest")
    ))
# COMMAND ----------
