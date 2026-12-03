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
# MAGIC     objective: 'Leaked-credential replay. A successful external PAT login (tokenLogin, API_EXT_PAT_TOKEN)
# MAGIC       or a service principal OAuth authentication (mintOAuthToken, oidcTokenAuthorization,
# MAGIC       workspace/accountInHouseOAuthClientAuthentication) arrives from a public /24 AND with
# MAGIC       a user-agent family (the product token before ''/'') that are both absent from that
# MAGIC       credential''s own history in the 32 days before. A replayed token moves to a new host
# MAGIC       and a new tool (curl, python-requests, Python-urllib, Go-http-client) at the same time;
# MAGIC       an owner who changes network usually keeps the client, and an SDK upgrade changes the
# MAGIC       version, not the family. Requires both conditions and at least 3 days of history for
# MAGIC       the credential. Brand-new credentials are out of scope (see the dormant and minting
# MAGIC       rules). False positives: an owner who moves to a new network and a new tool on the same
# MAGIC       day; a CI system migrated to new runners with a different client.'
# MAGIC     taxonomy:
# MAGIC     - MITRE.T1078.Valid_Accounts
# MAGIC     - MITRE.T1550.Use_Alternate_Authentication_Material
# MAGIC     fidelity: high
# MAGIC     category: DETECTION
# MAGIC     false_positives: see objective
# MAGIC     severity: high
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
          SELECT coalesce(a.request_params['tokenId'], a.user_identity.email) AS credential,
                 a.user_identity.email AS actor,
                 a.action_name AS action,
                 a.event_time,
                 a.source_ip_address AS src_ip,
                 coalesce(nullif(regexp_extract(a.source_ip_address, '^([0-9]+[.][0-9]+[.][0-9]+)[.]', 1), ''),
                          a.source_ip_address) AS net24,
                 lower(regexp_extract(coalesce(a.user_agent, ''), '^([A-Za-z][A-Za-z0-9._-]*)', 1)) AS ua_family,
                 a.user_agent
          FROM {audit} AS a
          WHERE a.event_time >= (CAST(:window_start AS TIMESTAMP) - INTERVAL 45990 MINUTES) AND a.event_time < CAST(:window_end AS TIMESTAMP)
            AND a.response.status_code = 200
            AND ((a.action_name = 'tokenLogin' AND a.request_params['authenticationMethod'] = 'API_EXT_PAT_TOKEN')
                 OR (a.action_name IN ('mintOAuthToken', 'oidcTokenAuthorization',
                                       'workspaceInHouseOAuthClientAuthentication', 'accountInHouseOAuthClientAuthentication')
                     AND a.user_identity.email RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$'))
            AND NOT a.source_ip_address RLIKE
                '^(10[.]|192[.]168[.]|172[.](1[6-9]|2[0-9]|3[01])[.]|100[.](6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])[.]|127[.])'
        ),
        candidates AS (
          SELECT credential, actor, net24, ua_family,
                 min(event_time) AS first_time, max(event_time) AS event_time, count(*) AS events,
                 max_by(src_ip, event_time) AS src_ip, max_by(user_agent, event_time) AS user_agent,
                 max_by(action, event_time) AS action
          FROM auth
          WHERE (event_time >= CAST(:window_start AS TIMESTAMP) AND event_time < CAST(:window_end AS TIMESTAMP))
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
            ON h.credential = c.credential AND h.net24 = c.net24
           AND h.event_time < c.first_time AND h.event_time >= c.first_time - INTERVAL 30 DAYS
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
                 c.events AS events
          FROM new_network AS c
          LEFT ANTI JOIN auth AS h
            ON h.credential = c.credential AND h.ua_family = c.ua_family
           AND h.event_time < c.first_time AND h.event_time >= c.first_time - INTERVAL 30 DAYS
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
