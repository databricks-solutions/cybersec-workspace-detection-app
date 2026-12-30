# Databricks notebook source
# MAGIC %run ../../../lib/common

# COMMAND ----------

# MAGIC %md
# MAGIC Generated from `lakewatch/rules/cwdf_suspicious_client_user_agent.yaml` by `lakewatch/tools/build_family_assets.py`.
# MAGIC Do not edit: change the rule, then run the script. The Genie Agent function `detect_suspicious_client_user_agent`
# MAGIC (`genie-agent/functions/05_attack_families.sql`) runs the same SQL.

# COMMAND ----------

# MAGIC %md
# MAGIC ```yaml
# MAGIC dscc:
# MAGIC   author: Arun Pamulapati - Databricks
# MAGIC   created: '2026-12-02T12:00:00'
# MAGIC   modified: '2026-12-02T12:00:00'
# MAGIC   uuid: 12ef5493-b94a-584d-9b5f-765332ae6c81
# MAGIC   content_type: detection
# MAGIC   detection:
# MAGIC     name: Suspicious Client User Agent
# MAGIC     description: A client user agent that does not belong on the credential -- a browser on
# MAGIC       a PAT login, or a known offensive tool.
# MAGIC     objective: 'PATs are used by people and tools, not browsers, so a browser string on a
# MAGIC       PAT login is a spoof or a human holding a token. In the run window the rule reports:
# MAGIC       a known offensive or scanning tool user agent (trufflehog, gitleaks, nuclei, sqlmap,
# MAGIC       kali, nmap, masscan, zgrab, a self-labelled recon/probe string); and a browser user
# MAGIC       agent on at least 5 external PAT logins. Client-credentials mints and service principal
# MAGIC       logins are not judged by user agent here: curl and browser-like strings on them are
# MAGIC       common in ordinary tooling and are not reported (cwdf_credential_new_network_and_client
# MAGIC       covers a machine client that is new for its principal).'
# MAGIC     taxonomy:
# MAGIC     - MITRE.T1550.Use_Alternate_Authentication_Material
# MAGIC     - MITRE.T1595.Active_Scanning
# MAGIC     fidelity: high
# MAGIC     category: DETECTION
# MAGIC     benign_scenarios:
# MAGIC     - scenario: A BI or ETL connector, or a script, that sends a browser user agent on a personal
# MAGIC         access token.
# MAGIC       allowlist_hint: principal
# MAGIC     - scenario: A sanctioned security scan that identifies itself with a known scanner user
# MAGIC         agent.
# MAGIC       allowlist_hint: src_ip
# MAGIC     severity: high
# MAGIC     consequence: credential_use
# MAGIC     platform:
# MAGIC     - databricks
# MAGIC dscc-tests:
# MAGIC   tests:
# MAGIC   - function: suspicious_client_user_agent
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
def suspicious_client_user_agent(earliest: str = None, latest: str = None):
    """cwdf_suspicious_client_user_agent over [earliest, latest). History windows end before earliest, as in a Lakewatch run."""
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    earliest = earliest or (now - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    latest = latest or now.strftime("%Y-%m-%d %H:%M:%S")

    audit = spark.table("system.access.audit")

    query = r"""
        WITH t AS (
          SELECT a.user_identity.email AS actor, a.source_ip_address AS src_ip, a.user_agent, a.event_time, a.workspace_id,
                 CASE WHEN lower(coalesce(a.user_agent, '')) RLIKE
                           '(trufflehog|gitleaks|nuclei|sqlmap|kali|nmap|masscan|zgrab|\\brecon\\b|\\bprobe\\b)'
                        THEN 'offensive_tool'
                      WHEN a.action_name = 'tokenLogin' AND a.request_params['authenticationMethod'] = 'API_EXT_PAT_TOKEN'
                           AND lower(coalesce(a.user_agent, '')) LIKE 'mozilla/%' THEN 'browser_ua_on_pat' END AS reason
          FROM {audit} AS a
          WHERE (a.event_time >= CAST(:window_start AS TIMESTAMP) AND a.event_time < CAST(:window_end AS TIMESTAMP))
            AND a.service_name IN ('accounts', 'oauth2', 'workspace')
            AND (a.response.status_code = 200 OR lower(coalesce(a.user_agent, '')) RLIKE
                 '(trufflehog|gitleaks|nuclei|sqlmap|kali|nmap|masscan|zgrab|\\brecon\\b|\\bprobe\\b)')
        ),
        -- One row per actor, address, client string and reason
        per_ip AS (
          SELECT actor, src_ip, user_agent, reason, max(event_time) AS event_time, min(event_time) AS first_time,
                 count(*) AS events, count(DISTINCT workspace_id) AS workspaces
          FROM t
          WHERE reason IS NOT NULL
          GROUP BY actor, src_ip, user_agent, reason
        ),
        -- A browser client string counts its PAT logins across all addresses: rotating addresses do not split the five
        browser_total AS (
          SELECT actor, user_agent, sum(events) AS events_all
          FROM per_ip
          WHERE reason = 'browser_ua_on_pat'
          GROUP BY actor, user_agent
        ),
        findings AS (
          SELECT p.event_time, p.actor,
                 CASE WHEN p.actor RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$' THEN 'sp' ELSE 'user' END AS actor_kind,
                 p.src_ip, p.user_agent, p.reason, p.first_time,
                 CASE WHEN p.reason = 'browser_ua_on_pat' THEN b.events_all ELSE p.events END AS events, p.workspaces
          FROM per_ip AS p
          LEFT JOIN browser_total AS b ON b.actor = p.actor AND b.user_agent = p.user_agent
          WHERE p.reason <> 'browser_ua_on_pat' OR b.events_all >= 5
        )
        SELECT * FROM findings
    """
    return spark.sql(query, args={"window_start": earliest, "window_end": latest}, audit=audit)

# COMMAND ----------

if __name__ == "__main__" or dbutils.widgets.get("earliest"):
    earliest, latest = get_time_range_from_widgets()
    display(suspicious_client_user_agent(
        earliest=dbutils.widgets.get("earliest"),
        latest=dbutils.widgets.get("latest")
    ))
# COMMAND ----------
