# Databricks notebook source
# MAGIC %run ../../../lib/common

# COMMAND ----------

# MAGIC %md
# MAGIC Generated from `lakewatch/rules/cwdf_secret_scope_enumeration.yaml` by `lakewatch/tools/build_family_assets.py`.
# MAGIC Do not edit: change the rule, then run the script. The Genie Agent function `detect_secret_scope_enumeration`
# MAGIC (`genie-agent/functions/05_attack_families.sql`) runs the same SQL.

# COMMAND ----------

# MAGIC %md
# MAGIC ```yaml
# MAGIC dscc:
# MAGIC   author: Arun Pamulapati - Databricks
# MAGIC   created: '2026-12-02T12:00:00'
# MAGIC   modified: '2026-12-02T12:00:00'
# MAGIC   uuid: 51e22a40-34f9-560f-b018-1852d4f47077
# MAGIC   content_type: detection
# MAGIC   detection:
# MAGIC     name: Secret Scope Enumeration
# MAGIC     description: Secret scope enumeration -- keys listed across many scopes, refusals across
# MAGIC       scopes, scopes listed in several workspaces, or a principal enumerating secrets for
# MAGIC       the first time from a public IP.
# MAGIC     objective: 'Discovery before secret theft. An attacker with a fresh credential does not
# MAGIC       know which scopes it can read, so it walks every scope and collects ACL refusals; an
# MAGIC       owner''s job reads the few keys it needs and rarely lists. Per principal and source
# MAGIC       IP in the run window the rule reports any of: keys listed (a successful listSecrets)
# MAGIC       in at least 10 distinct scopes; refusals (status other than 200 on listSecrets, getSecret
# MAGIC       or listAcls) in at least 5 distinct scopes, from a public IP that also lists scopes
# MAGIC       or keys in the window (a job on Databricks compute that is refused every run does not
# MAGIC       count); successful listScopes calls in at least 3 workspaces; or a principal with no
# MAGIC       successful listScopes or listSecrets in the 32 days before that makes a successful listing
# MAGIC       from a public IP. Refused listings are not listings. The first three stay quiet for
# MAGIC       a routine lister (listing on at least 5 of the 14 days before) from an established network:
# MAGIC       one the principal has listed from on 3 or more distinct days in the 32 days before (an
# MAGIC       IPv4 /24, or an IPv6 /64). A single earlier listing from an address does not establish
# MAGIC       it, so an attacker holding a routine lister''s credential cannot make its sweep quiet
# MAGIC       with one call. Private sources still count, so an in-cluster sweep by an identity that
# MAGIC       does not list every day fires. Fires without any successful read. Secret-inventory and
# MAGIC       security tooling are tuned in the allow-list table.'
# MAGIC     taxonomy:
# MAGIC     - MITRE.T1526.Cloud_Service_Discovery
# MAGIC     - MITRE.T1555.Credentials_from_Password_Stores
# MAGIC     fidelity: high
# MAGIC     category: DETECTION
# MAGIC     benign_scenarios:
# MAGIC     - scenario: Secret-inventory or security tooling that lists scopes and keys across many
# MAGIC         scopes.
# MAGIC       allowlist_hint: principal
# MAGIC     - scenario: A new admin exploring the scopes in a workspace they have just joined.
# MAGIC       allowlist_hint: principal
# MAGIC     severity: medium
# MAGIC     consequence: reconnaissance
# MAGIC     platform:
# MAGIC     - databricks
# MAGIC dscc-tests:
# MAGIC   tests:
# MAGIC   - function: secret_scope_enumeration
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
def secret_scope_enumeration(earliest: str = None, latest: str = None):
    """cwdf_secret_scope_enumeration over [earliest, latest). History windows end before earliest, as in a Lakewatch run."""
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    earliest = earliest or (now - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    latest = latest or now.strftime("%Y-%m-%d %H:%M:%S")

    audit = spark.table("system.access.audit")

    query = r"""
        WITH w AS (
          SELECT a.user_identity.email AS actor, a.source_ip_address AS src_ip,
                 count_if(a.action_name = 'listScopes' AND a.response.status_code = 200) AS list_scopes,
                 count(DISTINCT CASE WHEN a.action_name = 'listSecrets' AND a.response.status_code = 200
                                     THEN concat_ws(':', a.workspace_id, a.request_params['scope']) END) AS scopes_listed,
                 count_if(a.action_name IN ('listScopes', 'listSecrets') AND a.response.status_code = 200) AS listed_ok,
                 count(DISTINCT CASE WHEN a.response.status_code <> 200 AND a.action_name IN ('listSecrets', 'getSecret', 'listAcls')
                                     THEN concat_ws(':', a.workspace_id, a.request_params['scope']) END) AS scopes_refused,
                 count(DISTINCT CASE WHEN a.action_name IN ('listScopes', 'listSecrets') AND a.response.status_code = 200
                                     THEN a.workspace_id END) AS workspaces,
                 min(CASE WHEN a.action_name IN ('listScopes', 'listSecrets') AND a.response.status_code = 200
                          THEN a.event_time END) AS first_time, max(a.event_time) AS event_time
          FROM {audit} AS a
          WHERE a.service_name = 'secrets' AND a.action_name IN ('listScopes', 'listSecrets', 'getSecret', 'listAcls')
            AND (a.event_time >= CAST(:window_start AS TIMESTAMP) AND a.event_time < CAST(:window_end AS TIMESTAMP))
            AND a.user_identity.email IS NOT NULL
          GROUP BY a.user_identity.email, a.source_ip_address
        ),
        wp AS (
          SELECT w.*,
                 (w.src_ip IS NOT NULL AND NOT w.src_ip RLIKE
                   '^(::ffff:)?(10[.]|192[.]168[.]|172[.](1[6-9]|2[0-9]|3[01])[.]|100[.](6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])[.]|127[.])|^[fF][cCdD][0-9a-fA-F]*:|^[fF][eE][89abAB][0-9a-fA-F]*:|^::1$')
                   AS public_src
          FROM w
        ),
        hist_rows AS (
          SELECT h.user_identity.email AS actor, h.event_time,
                 CASE WHEN h.source_ip_address RLIKE '^::ffff:[0-9.]+$'
                        THEN regexp_extract(h.source_ip_address, '^::ffff:([0-9]+[.][0-9]+[.][0-9]+)[.]', 1)
                      WHEN h.source_ip_address LIKE '%:%'
                        THEN -- IPv6: the /64 (first four groups after expanding '::' and dropping leading zeros)
                                      concat_ws(':', slice(transform(
                                        CASE WHEN lower(h.source_ip_address) LIKE '%::%' THEN concat(
                                            CASE WHEN split(lower(h.source_ip_address), '::')[0] = '' THEN CAST(array() AS ARRAY<STRING>) ELSE split(split(lower(h.source_ip_address), '::')[0], ':') END,
                                            array_repeat('0', 8 - (CASE WHEN split(lower(h.source_ip_address), '::')[0] = '' THEN 0 ELSE size(split(split(lower(h.source_ip_address), '::')[0], ':')) END)
                                                                - (CASE WHEN split(lower(h.source_ip_address), '::')[1] = '' THEN 0 ELSE size(split(split(lower(h.source_ip_address), '::')[1], ':')) END)),
                                            CASE WHEN split(lower(h.source_ip_address), '::')[1] = '' THEN CAST(array() AS ARRAY<STRING>) ELSE split(split(lower(h.source_ip_address), '::')[1], ':') END)
                                        ELSE split(lower(h.source_ip_address), ':') END,
                                        g -> regexp_replace(g, '^0+(?=.)', '')), 1, 4))
                      ELSE coalesce(nullif(regexp_extract(h.source_ip_address, '^([0-9]+[.][0-9]+[.][0-9]+)[.]', 1), ''),
                                    h.source_ip_address)
                 END AS net24
          FROM {audit} AS h
          -- successful listings only: a refused listing builds no history (so it cannot make a first-time enumerator routine)
          WHERE h.service_name = 'secrets' AND h.action_name IN ('listScopes', 'listSecrets') AND h.response.status_code = 200
            AND h.event_time >= (CAST(:window_start AS TIMESTAMP) - INTERVAL 45990 MINUTES) AND h.event_time < (CAST(:window_start AS TIMESTAMP) - INTERVAL 30 MINUTES)
        ),
        hist AS (
          -- Listing history: list_days counts the days in the 14 before (ending 2 hours ago) with any listing
          SELECT actor,
                 count(DISTINCT CASE WHEN event_time >= (CAST(:window_start AS TIMESTAMP) - INTERVAL 20070 MINUTES) - INTERVAL 2 HOURS
                                     THEN to_date(event_time) END) AS list_days
          FROM hist_rows GROUP BY actor
        ),
        hist_net AS (
          -- Established networks: the principal listed from the /24 (or IPv6 /64) on 3 or more distinct days of the 32
          -- before. One earlier listing from an address does not establish it.
          SELECT actor, net24 FROM hist_rows
          GROUP BY actor, net24
          HAVING count(DISTINCT to_date(event_time)) >= 3),
        scored AS (
          -- Refusals count only as probing: from a public IP, in a window that also lists scopes or secrets. A job on
          -- Databricks compute that is refused every run (private addresses, no listing) does not fire.
          -- Breadth, refusals and multi-workspace stay quiet for a routine lister (listing on 5 or more of the last
          -- 14 days) on an established network (listed from on 3 or more days). Private sources still count: an
          -- in-cluster sweep by an identity that does not list every day still fires.
          SELECT wp.*, h.actor IS NULL AS first_time_enumerator,
                 NOT (coalesce(h.list_days, 0) >= 5 AND hn.actor IS NOT NULL) AS not_routine,
                 wp.scopes_listed >= 10 AS breadth_raw,
                 wp.scopes_refused >= 5 AND wp.public_src AND wp.list_scopes + wp.scopes_listed > 0 AS refusals_raw,
                 wp.list_scopes > 0 AND wp.workspaces >= 3 AS multi_workspace_raw,
                 h.actor IS NULL AND wp.listed_ok > 0 AND wp.public_src AS is_first_time
          FROM wp
          LEFT JOIN hist AS h ON h.actor = wp.actor
          LEFT JOIN hist_net AS hn
            ON hn.actor = wp.actor
           AND hn.net24 = CASE WHEN wp.src_ip RLIKE '^::ffff:[0-9.]+$'
                               THEN regexp_extract(wp.src_ip, '^::ffff:([0-9]+[.][0-9]+[.][0-9]+)[.]', 1)
                               WHEN wp.src_ip LIKE '%:%'
                               THEN -- IPv6: the /64 (first four groups after expanding '::' and dropping leading zeros)
                                             concat_ws(':', slice(transform(
                                               CASE WHEN lower(wp.src_ip) LIKE '%::%' THEN concat(
                                                   CASE WHEN split(lower(wp.src_ip), '::')[0] = '' THEN CAST(array() AS ARRAY<STRING>) ELSE split(split(lower(wp.src_ip), '::')[0], ':') END,
                                                   array_repeat('0', 8 - (CASE WHEN split(lower(wp.src_ip), '::')[0] = '' THEN 0 ELSE size(split(split(lower(wp.src_ip), '::')[0], ':')) END)
                                                                       - (CASE WHEN split(lower(wp.src_ip), '::')[1] = '' THEN 0 ELSE size(split(split(lower(wp.src_ip), '::')[1], ':')) END)),
                                                   CASE WHEN split(lower(wp.src_ip), '::')[1] = '' THEN CAST(array() AS ARRAY<STRING>) ELSE split(split(lower(wp.src_ip), '::')[1], ':') END)
                                               ELSE split(lower(wp.src_ip), ':') END,
                                               g -> regexp_replace(g, '^0+(?=.)', '')), 1, 4))
                               ELSE coalesce(nullif(regexp_extract(wp.src_ip, '^([0-9]+[.][0-9]+[.][0-9]+)[.]', 1), ''),
                                             wp.src_ip)
                          END
        ),
        flagged AS (
          SELECT s.*, s.breadth_raw AND s.not_routine AS is_breadth, s.refusals_raw AND s.not_routine AS is_refusals,
                 s.multi_workspace_raw AND s.not_routine AS is_multi_workspace
          FROM scored AS s
        ),
        findings AS (
          SELECT s.event_time AS event_time,
                 s.actor AS actor,
                 CASE WHEN s.actor RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$'
                      THEN 'sp' ELSE 'user' END AS actor_kind,
                 s.src_ip AS src_ip,
                 s.list_scopes AS list_scopes,
                 s.scopes_listed AS scopes_listed,
                 s.scopes_refused AS scopes_refused,
                 s.workspaces AS workspaces,
                 s.first_time_enumerator AS first_time_enumerator,
                 s.first_time AS first_time,
                 concat_ws(', ', filter(array(
                   CASE WHEN s.is_breadth THEN 'breadth' END,
                   CASE WHEN s.is_refusals THEN 'refusals' END,
                   CASE WHEN s.is_multi_workspace THEN 'multi_workspace' END,
                   CASE WHEN s.is_first_time THEN 'first_time' END), x -> x IS NOT NULL)) AS reasons
          FROM flagged AS s
          WHERE s.is_breadth OR s.is_refusals OR s.is_multi_workspace OR s.is_first_time
        )
        SELECT * FROM findings
    """
    return spark.sql(query, args={"window_start": earliest, "window_end": latest}, audit=audit)

# COMMAND ----------

if __name__ == "__main__" or dbutils.widgets.get("earliest"):
    earliest, latest = get_time_range_from_widgets()
    display(secret_scope_enumeration(
        earliest=dbutils.widgets.get("earliest"),
        latest=dbutils.widgets.get("latest")
    ))
# COMMAND ----------
