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
# MAGIC       IP in the run window the rule reports any of: keys listed (listSecrets) in at least
# MAGIC       10 distinct scopes; refusals (status other than 200 on listSecrets, getSecret or listAcls)
# MAGIC       in at least 5 distinct scopes, from a public IP that also lists scopes or keys in the
# MAGIC       window (a job on Databricks compute that is refused every run does not count); listScopes
# MAGIC       calls in at least 3 workspaces; or a principal with no listScopes/listSecrets in the
# MAGIC       32 days before that enumerates from a public IP. Fires without any successful read.
# MAGIC       False positives: secret-inventory and security tooling (add them to the allow-list table),
# MAGIC       a new admin exploring scopes.'
# MAGIC     taxonomy:
# MAGIC     - MITRE.T1526.Cloud_Service_Discovery
# MAGIC     - MITRE.T1555.Credentials_from_Password_Stores
# MAGIC     fidelity: high
# MAGIC     category: DETECTION
# MAGIC     false_positives: see objective
# MAGIC     severity: medium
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
                 count_if(a.action_name = 'listScopes') AS list_scopes,
                 count(DISTINCT CASE WHEN a.action_name = 'listSecrets'
                                     THEN concat_ws(':', a.workspace_id, a.request_params['scope']) END) AS scopes_listed,
                 count(DISTINCT CASE WHEN a.response.status_code <> 200
                                     THEN concat_ws(':', a.workspace_id, a.request_params['scope']) END) AS scopes_refused,
                 count(DISTINCT CASE WHEN a.action_name IN ('listScopes', 'listSecrets') THEN a.workspace_id END) AS workspaces,
                 min(a.event_time) AS first_time, max(a.event_time) AS event_time
          FROM {audit} AS a
          WHERE a.service_name = 'secrets' AND a.action_name IN ('listScopes', 'listSecrets', 'getSecret', 'listAcls')
            AND (a.event_time >= CAST(:window_start AS TIMESTAMP) AND a.event_time < CAST(:window_end AS TIMESTAMP))
            AND a.user_identity.email IS NOT NULL
          GROUP BY a.user_identity.email, a.source_ip_address
        ),
        wp AS (
          SELECT w.*,
                 (w.src_ip IS NOT NULL AND NOT w.src_ip RLIKE
                   '^(10[.]|192[.]168[.]|172[.](1[6-9]|2[0-9]|3[01])[.]|100[.](6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])[.]|127[.])')
                   AS public_src
          FROM w
        ),
        hist AS (
          SELECT DISTINCT h.user_identity.email AS actor
          FROM {audit} AS h
          WHERE h.service_name = 'secrets' AND h.action_name IN ('listScopes', 'listSecrets')
            AND h.event_time >= (CAST(:window_start AS TIMESTAMP) - INTERVAL 45990 MINUTES) AND h.event_time < (CAST(:window_start AS TIMESTAMP) - INTERVAL 30 MINUTES)
        ),
        scored AS (
          -- Refusals count only as probing: from a public IP, in a window that also lists scopes or secrets. A job on
          -- Databricks compute that is refused every run (private addresses, no listing) does not fire.
          SELECT wp.*, h.actor IS NULL AS first_time_enumerator,
                 wp.scopes_listed >= 10 AS is_breadth,
                 wp.scopes_refused >= 5 AND wp.public_src AND wp.list_scopes + wp.scopes_listed > 0 AS is_refusals,
                 wp.list_scopes > 0 AND wp.workspaces >= 3 AS is_multi_workspace,
                 h.actor IS NULL AND wp.list_scopes + wp.scopes_listed > 0 AND wp.public_src AS is_first_time
          FROM wp LEFT JOIN hist AS h ON h.actor = wp.actor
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
          FROM scored AS s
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
