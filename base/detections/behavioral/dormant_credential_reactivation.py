# Databricks notebook source
# MAGIC %run ../../../lib/common

# COMMAND ----------

# MAGIC %md
# MAGIC Generated from `lakewatch/rules/cwdf_dormant_credential_reactivation.yaml` by `lakewatch/tools/build_family_assets.py`.
# MAGIC Do not edit: change the rule, then run the script. The Genie Agent function `detect_dormant_credential_reactivation`
# MAGIC (`genie-agent/functions/05_attack_families.sql`) runs the same SQL.

# COMMAND ----------

# MAGIC %md
# MAGIC ```yaml
# MAGIC dscc:
# MAGIC   author: Arun Pamulapati - Databricks
# MAGIC   created: '2026-12-02T12:00:00'
# MAGIC   modified: '2026-12-02T12:00:00'
# MAGIC   uuid: 08805ee2-9b62-58e7-99db-242b019daf37
# MAGIC   content_type: detection
# MAGIC   detection:
# MAGIC     name: Dormant Credential Reactivation
# MAGIC     description: A PAT idle for at least 30 days, or a service principal idle for at least
# MAGIC       90 days, authenticates again from a public IP.
# MAGIC     objective: Leaked credentials are often old ones -- forgotten CI tokens, departed users,
# MAGIC       idle integration service principals -- that the owner stopped using long before an actor
# MAGIC       found them. For each external PAT (tokenId) and each service principal (OAuth tokens
# MAGIC       count as their principal) that authenticated successfully from a public IP in the run
# MAGIC       window, the rule finds its previous successful authentication in the year before and
# MAGIC       reports an idle gap of at least 30 days for a PAT or 90 days for a service principal,
# MAGIC       and whether the IP was seen for that credential before. A credential never used before
# MAGIC       is out of scope (see cwdf_anomalous_credential_minting).
# MAGIC     taxonomy:
# MAGIC     - MITRE.T1078.Valid_Accounts
# MAGIC     fidelity: medium
# MAGIC     category: DETECTION
# MAGIC     benign_scenarios:
# MAGIC     - scenario: A seasonal or quarterly job that runs again after a long idle period.
# MAGIC       allowlist_hint: principal
# MAGIC     - scenario: An integration that was switched off and later switched back on, reusing its
# MAGIC         existing credential.
# MAGIC       allowlist_hint: principal
# MAGIC     severity: high
# MAGIC     consequence: credential_use
# MAGIC     platform:
# MAGIC     - databricks
# MAGIC dscc-tests:
# MAGIC   tests:
# MAGIC   - function: dormant_credential_reactivation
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
def dormant_credential_reactivation(earliest: str = None, latest: str = None):
    """cwdf_dormant_credential_reactivation over [earliest, latest). History windows end before earliest, as in a Lakewatch run."""
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    earliest = earliest or (now - timedelta(days=7)).strftime("%Y-%m-%d %H:%M:%S")
    latest = latest or now.strftime("%Y-%m-%d %H:%M:%S")

    audit = spark.table("system.access.audit")

    query = r"""
        WITH auth AS (
          SELECT CASE WHEN a.request_params['authenticationMethod'] = 'API_EXT_PAT_TOKEN' THEN a.request_params['tokenId']
                      ELSE a.user_identity.email END AS credential,
                 CASE WHEN a.request_params['authenticationMethod'] = 'API_EXT_PAT_TOKEN' THEN 'pat' ELSE 'sp' END AS credential_type,
                 a.user_identity.email AS actor, a.event_time, a.source_ip_address AS src_ip, a.user_agent
          FROM {audit} AS a
          WHERE a.response.status_code = 200
            AND a.event_time >= (CAST(:window_start AS TIMESTAMP) - INTERVAL 8759 HOURS) AND a.event_time < CAST(:window_end AS TIMESTAMP)
            AND ((a.action_name = 'tokenLogin' AND a.request_params['authenticationMethod'] = 'API_EXT_PAT_TOKEN')
                 OR (a.action_name IN ('mintOAuthToken', 'oidcTokenAuthorization', 'workspaceInHouseOAuthClientAuthentication',
                                       'accountInHouseOAuthClientAuthentication', 'aadTokenLogin')
                     AND a.user_identity.email RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$'))
        ),
        current_use AS (
          SELECT credential, credential_type, max(actor) AS actor, min(event_time) AS reactivated_at,
                 max(event_time) AS event_time,
                 min_by(src_ip, event_time) AS src_ip, min_by(user_agent, event_time) AS user_agent
          FROM auth
          WHERE (event_time >= CAST(:window_start AS TIMESTAMP) AND event_time < CAST(:window_end AS TIMESTAMP)) AND src_ip IS NOT NULL AND NOT src_ip RLIKE '^(10[.]|192[.]168[.]|172[.](1[6-9]|2[0-9]|3[01])[.]|100[.](6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])[.]|127[.])'
          GROUP BY credential, credential_type
        ),
        previous AS (
          SELECT h.credential, max(h.event_time) AS previous_use
          FROM auth AS h JOIN current_use AS c ON c.credential = h.credential AND h.event_time < c.reactivated_at
          GROUP BY h.credential
        ),
        ip_seen AS (
          SELECT DISTINCT h.credential, h.src_ip
          FROM auth AS h JOIN current_use AS c ON c.credential = h.credential AND h.event_time < c.reactivated_at
        ),
        findings AS (
          SELECT c.event_time AS event_time, c.actor AS actor,
                 CASE WHEN c.actor RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$' THEN 'sp' ELSE 'user' END AS actor_kind,
                 c.src_ip AS src_ip, c.credential AS credential, c.credential_type AS credential_type,
                 c.user_agent AS user_agent, c.reactivated_at AS reactivated_at, p.previous_use AS previous_use,
                 datediff(c.reactivated_at, p.previous_use) AS idle_days,
                 s.src_ip IS NOT NULL AS ip_seen_before
          FROM current_use AS c
          JOIN previous AS p ON p.credential = c.credential
          LEFT JOIN ip_seen AS s ON s.credential = c.credential AND s.src_ip = c.src_ip
          WHERE datediff(c.reactivated_at, p.previous_use) >= CASE WHEN c.credential_type = 'pat' THEN 30 ELSE 90 END
        )
        SELECT * FROM findings
    """
    return spark.sql(query, args={"window_start": earliest, "window_end": latest}, audit=audit)

# COMMAND ----------

if __name__ == "__main__" or dbutils.widgets.get("earliest"):
    earliest, latest = get_time_range_from_widgets()
    display(dormant_credential_reactivation(
        earliest=dbutils.widgets.get("earliest"),
        latest=dbutils.widgets.get("latest")
    ))
# COMMAND ----------
