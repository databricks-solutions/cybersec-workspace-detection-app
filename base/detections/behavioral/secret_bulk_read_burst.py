# Databricks notebook source
# MAGIC %run ../../../lib/common

# COMMAND ----------

# MAGIC %md
# MAGIC Generated from `lakewatch/rules/cwdf_secret_bulk_read_burst.yaml` by `lakewatch/tools/build_family_assets.py`.
# MAGIC Do not edit: change the rule, then run the script. The Genie Agent function `detect_secret_bulk_read_burst`
# MAGIC (`genie-agent/functions/05_attack_families.sql`) runs the same SQL.

# COMMAND ----------

# MAGIC %md
# MAGIC ```yaml
# MAGIC dscc:
# MAGIC   author: Arun Pamulapati - Databricks
# MAGIC   created: '2026-12-02T12:00:00'
# MAGIC   modified: '2026-12-02T12:00:00'
# MAGIC   uuid: 2ae602d9-ceb4-5ef7-83d2-0900058941db
# MAGIC   content_type: detection
# MAGIC   detection:
# MAGIC     name: Secret Bulk Read Burst
# MAGIC     description: A principal reads far more distinct secrets in one run than its own busiest
# MAGIC       hour of the last 30 days, after enumerating scopes, or from outside Databricks compute.
# MAGIC     objective: 'Secret harvesting, the most common collection step after a credential is stolen.
# MAGIC       Per principal, the rule counts distinct secrets read (workspace:scope:key of getSecret
# MAGIC       with status 200) in the run window and reports at least 15 when one of these holds:
# MAGIC       the count is at least 3 times the principal''s busiest hour in the 32 days before; the
# MAGIC       principal listed scopes or keys in the same window (enumerate then read), unless it
# MAGIC       lists on at least 5 of the 14 days before, every source in the window is an established
# MAGIC       network (one the principal used for secrets calls on 3 or more distinct days of the
# MAGIC       32 before; an IPv4 /24 or IPv6 /64), and it reads no more than its own busiest hour
# MAGIC       (a job that lists and reads its usual keys daily from its usual network); or a read
# MAGIC       came from a public IP that is not Databricks platform egress (REST from the actor''s
# MAGIC       host rather than a job on a cluster) and the count is above the principal''s busiest
# MAGIC       hour or that IP is new for the principal (no successful action from it in the 32 days
# MAGIC       before). Users behind a corporate proxy read from outside every day, so outside alone
# MAGIC       is not enough. In-cluster reads come from cluster egress, so look for the actor''s IP
# MAGIC       on the principal''s command or job activity.'
# MAGIC     taxonomy:
# MAGIC     - MITRE.T1552.Unsecured_Credentials
# MAGIC     - MITRE.T1555.Credentials_from_Password_Stores
# MAGIC     fidelity: high
# MAGIC     category: DETECTION
# MAGIC     benign_scenarios:
# MAGIC     - scenario: A new job that reads many secrets on its first run.
# MAGIC       allowlist_hint: principal
# MAGIC     - scenario: A secret-rotation or migration script that reads many keys in one run.
# MAGIC       allowlist_hint: principal
# MAGIC     severity: high
# MAGIC     consequence: credential_exposure
# MAGIC     platform:
# MAGIC     - databricks
# MAGIC dscc-tests:
# MAGIC   tests:
# MAGIC   - function: secret_bulk_read_burst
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
def secret_bulk_read_burst(earliest: str = None, latest: str = None):
    """cwdf_secret_bulk_read_burst over [earliest, latest). History windows end before earliest, as in a Lakewatch run."""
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
        s0 AS (
          -- Every secrets call of the principal. net24 is the network: the /24 of an IPv4 address, the /64 of an IPv6 address
          SELECT a.user_identity.email AS actor, a.event_time, a.action_name, a.workspace_id,
                 a.request_params['scope'] AS scope, a.request_params['key'] AS secret_key,
                 a.response.status_code AS status, a.source_ip_address AS src_ip,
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
                 END AS net24
          FROM {audit} AS a
          WHERE a.service_name = 'secrets'
            AND a.event_time >= (CAST(:window_start AS TIMESTAMP) - INTERVAL 45990 MINUTES) AND a.event_time < CAST(:window_end AS TIMESTAMP)
            AND a.user_identity.email IS NOT NULL
        ),
        est AS (
          -- Established networks: the principal made secrets calls from the network on 3 or more distinct days of the 32
          -- before (ending 2 hours ago). One earlier call from an address does not establish it.
          SELECT actor, net24 FROM s0
          WHERE event_time < (CAST(:window_start AS TIMESTAMP) - INTERVAL 30 MINUTES)
          GROUP BY actor, net24
          HAVING count(DISTINCT to_date(event_time)) >= 3
        ),
        s AS (
          SELECT s0.*,
                 (s0.src_ip IS NOT NULL AND NOT s0.src_ip RLIKE '^(::ffff:)?(10[.]|192[.]168[.]|172[.](1[6-9]|2[0-9]|3[01])[.]|100[.](6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])[.]|127[.])|^[fF][cCdD][0-9a-fA-F]*:|^[fF][eE][89abAB][0-9a-fA-F]*:|^::1$' AND pi.ip IS NULL) AS public_source,
                 en.actor IS NOT NULL AS established
          FROM s0
          LEFT JOIN platform_ips AS pi ON s0.src_ip = pi.ip
          LEFT JOIN est AS en ON en.actor = s0.actor AND en.net24 = s0.net24
        ),
        win AS (
          SELECT actor,
                 count_if(NOT established) AS unestablished,
                 count(DISTINCT CASE WHEN action_name = 'getSecret' AND status = 200
                                     THEN concat_ws(':', workspace_id, scope, secret_key) END) AS keys_read,
                 count(DISTINCT CASE WHEN action_name = 'getSecret' AND status = 200
                                     THEN concat_ws(':', workspace_id, scope) END) AS scopes_read,
                 count(DISTINCT workspace_id) AS workspaces,
                 count_if(action_name IN ('listScopes', 'listSecrets')) AS enum_calls,
                 max(action_name = 'getSecret' AND public_source) AS off_runtime,
                 collect_set(CASE WHEN action_name = 'getSecret' AND public_source THEN src_ip END) AS off_runtime_ips,
                 min(event_time) AS first_time, max(event_time) AS event_time,
                 max_by(src_ip, CASE WHEN public_source THEN 1 ELSE 0 END) AS src_ip,
                 -- Public addresses first, so private compute addresses never push an outside IP out of the list
                 concat_ws(', ', slice(transform(array_sort(collect_set(
                   named_struct('rank', CASE WHEN public_source THEN 0 ELSE 1 END, 'ip', src_ip))), x -> x.ip), 1, 10)) AS source_ips
          FROM s WHERE (event_time >= CAST(:window_start AS TIMESTAMP) AND event_time < CAST(:window_end AS TIMESTAMP))
          GROUP BY actor
        ),
        base AS (
          SELECT actor, max(keys) AS max_hourly FROM (
            SELECT actor, date_trunc('HOUR', event_time) AS hr,
                   count(DISTINCT concat_ws(':', workspace_id, scope, secret_key)) AS keys
            FROM s
            WHERE action_name = 'getSecret' AND status = 200
              AND event_time < (CAST(:window_start AS TIMESTAMP) - INTERVAL 30 MINUTES)
            GROUP BY actor, date_trunc('HOUR', event_time))
          GROUP BY actor
        ),
        list_habit AS (
          -- Days in the 14 before (ending 2 hours ago) on which the principal listed scopes or secrets
          SELECT actor, count(DISTINCT to_date(event_time)) AS list_days
          FROM s
          WHERE action_name IN ('listScopes', 'listSecrets')
            AND event_time >= (CAST(:window_start AS TIMESTAMP) - INTERVAL 20070 MINUTES) - INTERVAL 2 HOURS
            AND event_time < (CAST(:window_start AS TIMESTAMP) - INTERVAL 30 MINUTES)
          GROUP BY actor
        ),
        ip_hist AS (
          -- IPs each bursting principal already used (any successful action) in the 32 days before
          SELECT DISTINCT h.user_identity.email AS actor, h.source_ip_address AS src_ip
          FROM {audit} AS h
          WHERE h.event_time >= (CAST(:window_start AS TIMESTAMP) - INTERVAL 45990 MINUTES) AND h.event_time < (CAST(:window_start AS TIMESTAMP) - INTERVAL 30 MINUTES)
            AND h.response.status_code = 200
            AND h.user_identity.email IN (SELECT actor FROM win WHERE keys_read >= 15 AND off_runtime)
        ),
        off_ips AS (
          SELECT w.actor, t.ip
          FROM win AS w LATERAL VIEW explode(w.off_runtime_ips) t AS ip
          WHERE w.keys_read >= 15
        ),
        new_off_runtime AS (
          SELECT o.actor, true AS off_runtime_new_ip
          FROM off_ips AS o
          LEFT ANTI JOIN ip_hist AS h ON h.actor = o.actor AND h.src_ip = o.ip
          GROUP BY o.actor
        ),
        findings AS (
          SELECT w.event_time AS event_time,
                 w.actor AS actor,
                 CASE WHEN w.actor RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$'
                      THEN 'sp' ELSE 'user' END AS actor_kind,
                 w.src_ip AS src_ip,
                 w.keys_read AS keys_read,
                 w.scopes_read AS scopes_read,
                 w.workspaces AS workspaces,
                 w.enum_calls AS enum_calls,
                 w.off_runtime AS off_runtime,
                 coalesce(n.off_runtime_new_ip, false) AS off_runtime_new_ip,
                 coalesce(b.max_hourly, 0) AS baseline_max_hourly,
                 w.source_ips AS source_ips,
                 w.first_time AS first_time
          FROM win AS w
          LEFT JOIN base AS b ON b.actor = w.actor
          LEFT JOIN new_off_runtime AS n ON n.actor = w.actor
          LEFT JOIN list_habit AS lh ON lh.actor = w.actor
          -- A read from outside Databricks compute must still beat the principal's own busiest hour, or come from an
          -- IP the principal has not used before: users behind a corporate proxy read from outside every day.
          -- Listing in the window counts unless the principal lists on 5 or more of the last 14 days, every source in the
          -- window is an established network (see est), and it reads no more than its own busiest hour: a job that lists
          -- and reads its usual keys every day from its usual network. One listing from a new address does not qualify.
          WHERE w.keys_read >= 15
            AND (w.keys_read >= 3 * coalesce(b.max_hourly, 0)
                 OR (w.enum_calls > 0 AND (NOT (coalesce(lh.list_days, 0) >= 5 AND w.unestablished = 0)
                                           OR w.keys_read > coalesce(b.max_hourly, 0)))
                 OR (w.off_runtime AND (w.keys_read > coalesce(b.max_hourly, 0) OR coalesce(n.off_runtime_new_ip, false))))
        )
        SELECT * FROM findings
    """
    return spark.sql(query, args={"window_start": earliest, "window_end": latest}, audit=audit)

# COMMAND ----------

if __name__ == "__main__" or dbutils.widgets.get("earliest"):
    earliest, latest = get_time_range_from_widgets()
    display(secret_bulk_read_burst(
        earliest=dbutils.widgets.get("earliest"),
        latest=dbutils.widgets.get("latest")
    ))
# COMMAND ----------
