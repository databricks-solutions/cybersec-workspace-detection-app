# Databricks notebook source
# MAGIC %run ../../../lib/common

# COMMAND ----------

# MAGIC %md
# MAGIC Generated from `lakewatch/rules/cwdf_anomalous_credential_minting.yaml` by `lakewatch/tools/build_family_assets.py`.
# MAGIC Do not edit: change the rule, then run the script. The Genie Agent function `detect_anomalous_credential_minting`
# MAGIC (`genie-agent/functions/05_attack_families.sql`) runs the same SQL.

# COMMAND ----------

# MAGIC %md
# MAGIC ```yaml
# MAGIC dscc:
# MAGIC   author: Arun Pamulapati - Databricks
# MAGIC   created: '2026-12-02T12:00:00'
# MAGIC   modified: '2026-12-02T12:00:00'
# MAGIC   uuid: 19b61528-9eb8-55af-829c-cfd4e55aa78d
# MAGIC   content_type: detection
# MAGIC   detection:
# MAGIC     name: Anomalous Credential Minting
# MAGIC     description: A credential is minted anomalously -- a PAT or service principal secret from
# MAGIC       a creator IP new for the creator, a service principal minting its own PAT from a script
# MAGIC       (reported only with another reason and only when the token lasts at least a day), a
# MAGIC       token with no or very long expiry (reported only with another reason), or a PAT first
# MAGIC       used from a different IP new to the account within 72 hours of being minted. The known
# MAGIC       gap is that a service principal minting its own sub-day token with a script is not reported,
# MAGIC       even from a new network, because the minter sets the lifetime.
# MAGIC     objective: 'Persistence and session-to-token pivots. In the run window the rule reports:
# MAGIC       generateDbToken or servicePrincipalCredentials create from an IP the creator did not
# MAGIC       use in the 32 days before (any accounts event from that IP counts as use); a service
# MAGIC       principal minting its own PAT from a script, reported only when the token lasts at least
# MAGIC       1 day and the mint has another reason (for example a new IP); a PAT with no expiry or
# MAGIC       a lifetime above 90 days, reported only when the mint has another reason (for example
# MAGIC       a new IP); and an external PAT whose use in the window comes from an IP with no sign-in
# MAGIC       in the account in the 32 days before, when that PAT was minted from a different IP in
# MAGIC       the 72 hours before the use (tokenHash of generateDbToken equals tokenId of tokenLogin).
# MAGIC       Not reported: a lone long-or-no-expiry mint is no longer reported on its own, and a
# MAGIC       lone service principal self-mint script is not reported on its own. Known gap: a service
# MAGIC       principal minting its own sub-day token with a script is not reported, even from a new
# MAGIC       network, because the minter sets the lifetime. Identities that mint tokens by design,
# MAGIC       such as Terraform or CI, are tuned in the allow-list table.'
# MAGIC     taxonomy:
# MAGIC     - MITRE.T1098.Account_Manipulation
# MAGIC     - MITRE.T1550.Use_Alternate_Authentication_Material
# MAGIC     fidelity: high
# MAGIC     category: DETECTION
# MAGIC     benign_scenarios:
# MAGIC     - scenario: A user who mints a token in the browser and pastes it into CI or a SaaS connector.
# MAGIC       allowlist_hint: principal
# MAGIC     - scenario: A creator who mints a token from a hotel or airport network while travelling.
# MAGIC       allowlist_hint: principal
# MAGIC     - scenario: A Terraform or CI identity that mints tokens as part of provisioning.
# MAGIC       allowlist_hint: principal
# MAGIC     severity: high
# MAGIC     consequence: credential_exposure
# MAGIC     platform:
# MAGIC     - databricks
# MAGIC dscc-tests:
# MAGIC   tests:
# MAGIC   - function: anomalous_credential_minting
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
def anomalous_credential_minting(earliest: str = None, latest: str = None):
    """cwdf_anomalous_credential_minting over [earliest, latest). History windows end before earliest, as in a Lakewatch run."""
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    earliest = earliest or (now - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    latest = latest or now.strftime("%Y-%m-%d %H:%M:%S")

    audit = spark.table("system.access.audit")

    query = r"""
        WITH mint AS (
          SELECT a.event_time, a.user_identity.email AS creator, a.source_ip_address AS src_ip, a.user_agent, a.action_name,
                 coalesce(a.request_params['tokenHash'], a.request_params['service_principal']) AS minted,
                 CASE WHEN a.action_name <> 'generateDbToken' THEN NULL
                      WHEN coalesce(CAST(a.request_params['tokenExpirationTime'] AS BIGINT), 0) <= 0 THEN 99999.0
                      ELSE round((CAST(a.request_params['tokenExpirationTime'] AS BIGINT) / 1000 - unix_timestamp(a.event_time)) / 86400, 2)
                 END AS lifetime_days
          FROM {audit} AS a
          WHERE a.response.status_code = 200
            AND a.event_time >= (CAST(:window_start AS TIMESTAMP) - INTERVAL 5670 MINUTES) AND a.event_time < CAST(:window_end AS TIMESTAMP)
            AND ((a.service_name = 'accounts' AND a.action_name = 'generateDbToken')
                 OR (a.service_name = 'servicePrincipalCredentials' AND a.action_name = 'create'))
        ),
        signins AS (
          SELECT s.user_identity.email AS who, s.source_ip_address AS ip, s.event_time
          FROM {audit} AS s
          WHERE s.service_name = 'accounts'
            AND s.event_time >= (CAST(:window_start AS TIMESTAMP) - INTERVAL 45990 MINUTES) AND s.event_time < (CAST(:window_start AS TIMESTAMP) - INTERVAL 30 MINUTES)
        ),
        window_mints AS (
          SELECT m.*, si.who IS NULL AS creator_ip_new
          FROM mint AS m
          LEFT JOIN (SELECT DISTINCT who, ip FROM signins) AS si ON si.who = m.creator AND si.ip = m.src_ip
          WHERE (m.event_time >= CAST(:window_start AS TIMESTAMP) AND m.event_time < CAST(:window_end AS TIMESTAMP))
        ),
        mint_findings AS (
          SELECT event_time, creator AS actor, src_ip, user_agent, action_name AS action, lifetime_days,
                 creator_ip_new, CAST(NULL AS STRING) AS used_from,
                 concat_ws(', ', filter(array(
                   CASE WHEN lifetime_days > 90 THEN 'long_or_no_expiry' END,
                   CASE WHEN creator_ip_new THEN 'creator_ip_new' END,
                   CASE WHEN action_name = 'generateDbToken' AND creator RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$'
                        THEN 'sp_self_mint_script' END), x -> x IS NOT NULL)) AS reasons
          FROM window_mints
        ),
        uses AS (
          SELECT u.request_params['tokenId'] AS tok, u.source_ip_address AS ip, u.user_identity.email AS who,
                 min(u.event_time) AS first_use, count(*) AS logins, max_by(u.user_agent, u.event_time) AS user_agent
          FROM {audit} AS u
          WHERE u.action_name = 'tokenLogin' AND u.request_params['authenticationMethod'] = 'API_EXT_PAT_TOKEN'
            AND u.response.status_code = 200 AND (u.event_time >= CAST(:window_start AS TIMESTAMP) AND u.event_time < CAST(:window_end AS TIMESTAMP))
          GROUP BY 1, 2, 3
        ),
        use_findings AS (
          SELECT u.first_use AS event_time, u.who AS actor, u.ip AS src_ip, u.user_agent, 'tokenLogin' AS action,
                 m.lifetime_days, CAST(NULL AS BOOLEAN) AS creator_ip_new, m.src_ip AS used_from,
                 'minted_then_used_from_new_ip' AS reasons
          FROM uses AS u
          JOIN mint AS m ON m.minted = u.tok AND m.action_name = 'generateDbToken'
           AND m.src_ip <> u.ip AND u.first_use BETWEEN m.event_time AND m.event_time + INTERVAL 72 HOURS
          LEFT ANTI JOIN (SELECT DISTINCT ip FROM signins) AS known ON known.ip = u.ip
        ),
        findings AS (
          SELECT event_time, actor,
                 CASE WHEN actor RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$' THEN 'sp' ELSE 'user' END AS actor_kind,
                 src_ip, user_agent, action, lifetime_days, creator_ip_new, used_from, reasons
          FROM (SELECT * FROM mint_findings UNION ALL SELECT * FROM use_findings)
          WHERE reasons <> ''
            AND NOT (reasons LIKE '%sp_self_mint_script%' AND coalesce(lifetime_days, 1e9) < 1)
            AND reasons <> 'long_or_no_expiry'
            AND reasons <> 'sp_self_mint_script'
        )
        SELECT * FROM findings
    """
    return spark.sql(query, args={"window_start": earliest, "window_end": latest}, audit=audit)

# COMMAND ----------

if __name__ == "__main__" or dbutils.widgets.get("earliest"):
    earliest, latest = get_time_range_from_widgets()
    display(anomalous_credential_minting(
        earliest=dbutils.widgets.get("earliest"),
        latest=dbutils.widgets.get("latest")
    ))
# COMMAND ----------
