# Databricks notebook source
# MAGIC %run ../../../lib/common

# COMMAND ----------

# MAGIC %md
# MAGIC Generated from `lakewatch/rules/cwdf_credential_pivot_same_source.yaml` by `lakewatch/tools/build_family_assets.py`.
# MAGIC Do not edit: change the rule, then run the script. The Genie Agent function `detect_credential_pivot_same_source`
# MAGIC (`genie-agent/functions/05_attack_families.sql`) runs the same SQL.

# COMMAND ----------

# MAGIC %md
# MAGIC ```yaml
# MAGIC dscc:
# MAGIC   author: Arun Pamulapati - Databricks
# MAGIC   created: '2026-12-02T12:00:00'
# MAGIC   modified: '2026-12-02T12:00:00'
# MAGIC   uuid: 57b345c5-7abb-5c3c-937d-137a32690a86
# MAGIC   content_type: detection
# MAGIC   detection:
# MAGIC     name: Credential Pivot Same Source
# MAGIC     description: A credential is first used from the IP that just harvested secrets or credential
# MAGIC       files, or the IP that used a revoked token switches to another credential (or the revoked
# MAGIC       token still works).
# MAGIC     objective: 'Links stolen-credential use to the harvest and checks containment. In the
# MAGIC       run window the rule reports: the first authentication (in 32 days) of a principal''s
# MAGIC       credential from a public IP where, in the 15 minutes before, a different principal read
# MAGIC       a secret or exported a credential-shaped file; and, after a revokeDbToken, an authentication
# MAGIC       from an IP that had used the revoked token, where the credential is the revoked token
# MAGIC       itself, or a different credential that had not authenticated from that IP before the
# MAGIC       revocation. The after-revoke arm skips shared NAT and egress: an IP that 5 or more principals
# MAGIC       (other than the revoked token''s own owner) had authenticated from at least 7 days before
# MAGIC       the revocation is not reported there, so a user behind a corporate NAT is not flagged.
# MAGIC       Principals who only started using the IP shortly before the revocation do not make it
# MAGIC       shared. Platform egress IPs are excluded everywhere (every job of a workspace shares
# MAGIC       them). False positives: a CI host that reads a secret and then authenticates as the
# MAGIC       service principal whose secret it holds; pipelines rotating between two tokens; a new
# MAGIC       hire''s first login from a small shared office IP after a revocation.'
# MAGIC     taxonomy:
# MAGIC     - MITRE.T1550.Use_Alternate_Authentication_Material
# MAGIC     - MITRE.T1552.Unsecured_Credentials
# MAGIC     fidelity: high
# MAGIC     category: DETECTION
# MAGIC     false_positives: see objective
# MAGIC     severity: high
# MAGIC     platform:
# MAGIC     - databricks
# MAGIC dscc-tests:
# MAGIC   tests:
# MAGIC   - function: credential_pivot_same_source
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
def credential_pivot_same_source(earliest: str = None, latest: str = None):
    """cwdf_credential_pivot_same_source over [earliest, latest). History windows end before earliest, as in a Lakewatch run."""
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
        auth AS (
          SELECT a.source_ip_address AS src_ip, a.user_identity.email AS actor, a.event_time,
                 CASE WHEN a.request_params['authenticationMethod'] = 'API_OIDC_TOKEN' THEN a.user_identity.email
                      ELSE coalesce(a.request_params['tokenId'], a.user_identity.email) END AS credential
          FROM {audit} AS a
          WHERE a.response.status_code = 200
            AND a.event_time >= (CAST(:window_start AS TIMESTAMP) - INTERVAL 45990 MINUTES) AND a.event_time < CAST(:window_end AS TIMESTAMP)
            AND a.action_name IN ('tokenLogin', 'mintOAuthToken', 'oidcTokenAuthorization', 'aadTokenLogin')
            AND coalesce(a.request_params['authenticationMethod'], '') <> 'API_INT_PAT_TOKEN'
            AND a.source_ip_address IS NOT NULL AND NOT a.source_ip_address RLIKE '^(10[.]|192[.]168[.]|172[.](1[6-9]|2[0-9]|3[01])[.]|100[.](6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])[.]|127[.])'
        ),
        firsts AS (
          SELECT f.* FROM (SELECT src_ip, actor, credential, min(event_time) AS first_use FROM auth
                           WHERE (event_time >= CAST(:window_start AS TIMESTAMP) AND event_time < CAST(:window_end AS TIMESTAMP)) GROUP BY src_ip, actor, credential) AS f
          LEFT ANTI JOIN auth AS h ON h.credential = f.credential AND h.src_ip = f.src_ip AND h.event_time < f.first_use
          LEFT ANTI JOIN platform_ips AS pi ON pi.ip = f.src_ip
        ),
        trig AS (
          SELECT t.source_ip_address AS src_ip, t.user_identity.email AS trigger_actor, t.event_time AS t, t.action_name AS how,
                 coalesce(t.request_params['tokenId'], t.request_params['tokenHash']) AS revoked
          FROM {audit} AS t
          WHERE t.event_time >= (CAST(:window_start AS TIMESTAMP) - INTERVAL 2790 MINUTES) AND t.event_time < CAST(:window_end AS TIMESTAMP)
            AND ((t.action_name = 'getSecret' AND t.response.status_code = 200) OR t.action_name = 'revokeDbToken'
                 OR (t.action_name = 'workspaceExport'
                     AND lower(coalesce(t.request_params['notebookFullPath'], '')) RLIKE
                         '([.]env([.]|$)|[.]pem$|[.]key$|credential|secrets?[.])'))
        ),
        harvest AS (
          SELECT f.first_use AS event_time, f.actor, f.src_ip, f.credential, t.how AS trigger_action,
                 t.trigger_actor, t.t AS trigger_time
          FROM firsts AS f
          JOIN trig AS t ON t.src_ip = f.src_ip AND t.how <> 'revokeDbToken' AND t.trigger_actor <> f.actor
           AND t.t BETWEEN f.first_use - INTERVAL 15 MINUTES AND f.first_use
        ),
        -- Shared NAT or egress, judged at each revocation: 5 or more principals other than the revoked token's owner
        -- had authenticated from the IP at least 7 days before the revocation. Principals that began using the IP just
        -- before the revocation do not count, so an attacker seeding 5 credentials from its own IP is not exempt.
        shared_at_revoke AS (
          SELECT t.t AS revoke_t, t.revoked AS revoked, s.src_ip AS src_ip, count(DISTINCT s.actor) AS principals
          FROM trig AS t
          JOIN auth AS s ON s.event_time < t.t - INTERVAL 7 DAYS
          LEFT ANTI JOIN (SELECT DISTINCT credential, actor FROM auth) AS o ON o.credential = t.revoked AND o.actor = s.actor
          WHERE t.how = 'revokeDbToken'
          GROUP BY t.t, t.revoked, s.src_ip
        ),
        after_revoke AS (
          SELECT min(a.event_time) AS event_time, a.actor, a.src_ip, a.credential, 'after_revokeDbToken' AS trigger_action,
                 t.trigger_actor, t.t AS trigger_time
          FROM trig AS t
          JOIN auth AS u ON t.how = 'revokeDbToken' AND u.credential = t.revoked AND u.event_time < t.t
          JOIN auth AS a ON a.src_ip = u.src_ip AND a.event_time > t.t + INTERVAL 30 SECONDS
          LEFT ANTI JOIN platform_ips AS pi ON pi.ip = a.src_ip
          LEFT JOIN shared_at_revoke AS sh ON sh.revoke_t = t.t AND sh.revoked = t.revoked AND sh.src_ip = a.src_ip
          WHERE (a.event_time >= CAST(:window_start AS TIMESTAMP) AND a.event_time < CAST(:window_end AS TIMESTAMP))
            -- The revoked token still working is always a finding. Any other credential is one only when it has never
            -- authenticated from this IP before the revocation (a user behind a NAT who has always logged in from it
            -- is not), and the IP is not shared by 5 or more principals as of the revocation.
            AND (a.credential = t.revoked
                 OR (NOT EXISTS (SELECT 1 FROM auth AS pre
                                 WHERE pre.src_ip = a.src_ip AND pre.credential = a.credential AND pre.event_time < t.t)
                     AND (sh.principals IS NULL OR sh.principals < 5)))
          GROUP BY a.actor, a.src_ip, a.credential, t.trigger_actor, t.t
        ),
        findings AS (
          SELECT event_time, actor,
                 CASE WHEN actor RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$' THEN 'sp' ELSE 'user' END AS actor_kind,
                 src_ip, credential, trigger_action, trigger_actor, trigger_time
          FROM (SELECT * FROM harvest UNION ALL SELECT * FROM after_revoke)
        )
        SELECT * FROM findings
    """
    return spark.sql(query, args={"window_start": earliest, "window_end": latest}, audit=audit)

# COMMAND ----------

if __name__ == "__main__" or dbutils.widgets.get("earliest"):
    earliest, latest = get_time_range_from_widgets()
    display(credential_pivot_same_source(
        earliest=dbutils.widgets.get("earliest"),
        latest=dbutils.widgets.get("latest")
    ))
# COMMAND ----------
