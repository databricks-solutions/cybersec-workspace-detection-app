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
# MAGIC       a PAT or service principal token login, a browser or curl on an OAuth client-credentials
# MAGIC       mint, or a known offensive tool.
# MAGIC     objective: 'Machine credentials used by the wrong client. Browsers do not perform client_credentials
# MAGIC       grants or carry PATs, so a browser string there is a spoof or a human holding a machine
# MAGIC       secret; real M2M workloads use an SDK or a script. In the run window the rule reports:
# MAGIC       a known offensive or scanning tool user agent (trufflehog, gitleaks, nuclei, sqlmap,
# MAGIC       kali, nmap, masscan, zgrab, a self-labelled recon/probe string); mintOAuthToken with
# MAGIC       grant_type client_credentials from a browser or curl (scripts on python-requests or
# MAGIC       urllib are common for M2M and are covered by cwdf_credential_new_network_and_client
# MAGIC       when the client is new for the principal); and a browser user agent on at least 5 external
# MAGIC       PAT logins, or on a service principal token login. False positives: a BI/ETL connector
# MAGIC       or script that copies a browser user agent; the customer''s own red team or sanctioned
# MAGIC       scans.'
# MAGIC     taxonomy:
# MAGIC     - MITRE.T1550.Use_Alternate_Authentication_Material
# MAGIC     - MITRE.T1595.Active_Scanning
# MAGIC     fidelity: high
# MAGIC     category: DETECTION
# MAGIC     false_positives: see objective
# MAGIC     severity: medium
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
                      WHEN a.action_name = 'mintOAuthToken' AND a.request_params['grant_type'] = 'client_credentials'
                           AND a.user_agent RLIKE '(?i)^(Mozilla/|curl/)'
                        THEN 'non_sdk_m2m_mint'
                      WHEN a.action_name = 'tokenLogin' AND a.request_params['authenticationMethod'] = 'API_EXT_PAT_TOKEN'
                           AND a.user_agent LIKE 'Mozilla/%' THEN 'browser_ua_on_pat'
                      WHEN a.action_name IN ('tokenLogin', 'aadTokenLogin', 'oidcTokenAuthorization')
                           AND a.user_identity.email RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$' AND a.user_agent LIKE 'Mozilla/%'
                        THEN 'browser_ua_on_sp' END AS reason
          FROM {audit} AS a
          WHERE (a.event_time >= CAST(:window_start AS TIMESTAMP) AND a.event_time < CAST(:window_end AS TIMESTAMP))
            AND a.service_name IN ('accounts', 'oauth2', 'workspace')
            AND (a.response.status_code = 200 OR lower(coalesce(a.user_agent, '')) RLIKE
                 '(trufflehog|gitleaks|nuclei|sqlmap|kali|nmap|masscan|zgrab|\\brecon\\b|\\bprobe\\b)')
        ),
        findings AS (
          SELECT max(event_time) AS event_time, actor,
                 CASE WHEN actor RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$' THEN 'sp' ELSE 'user' END AS actor_kind,
                 src_ip, user_agent, reason, min(event_time) AS first_time, count(*) AS events,
                 count(DISTINCT workspace_id) AS workspaces
          FROM t
          WHERE reason IS NOT NULL
          GROUP BY actor, src_ip, user_agent, reason
          HAVING reason <> 'browser_ua_on_pat' OR count(*) >= 5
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
