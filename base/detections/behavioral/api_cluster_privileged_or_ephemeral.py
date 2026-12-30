# Databricks notebook source
# MAGIC %run ../../../lib/common

# COMMAND ----------

# MAGIC %md
# MAGIC Generated from `lakewatch/rules/cwdf_api_cluster_privileged_or_ephemeral.yaml` by `lakewatch/tools/build_family_assets.py`.
# MAGIC Do not edit: change the rule, then run the script. The Genie Agent function `detect_api_cluster_privileged_or_ephemeral`
# MAGIC (`genie-agent/functions/05_attack_families.sql`) runs the same SQL.

# COMMAND ----------

# MAGIC %md
# MAGIC ```yaml
# MAGIC dscc:
# MAGIC   author: Arun Pamulapati - Databricks
# MAGIC   created: '2026-12-02T12:00:00'
# MAGIC   modified: '2026-12-02T12:00:00'
# MAGIC   uuid: 7bef1352-d388-5443-96c0-8148527d9708
# MAGIC   content_type: detection
# MAGIC   detection:
# MAGIC     name: API Cluster Privileged Or Ephemeral
# MAGIC     description: A cluster created or edited over the API with privilege-bearing configuration
# MAGIC       -- instance profiles, no isolation created by a service principal or from a public address,
# MAGIC       literal storage keys -- or created and permanently deleted within the hour.
# MAGIC     objective: Actors create their own compute to reach the cloud role behind an instance
# MAGIC       profile (then the metadata service), to escape Unity Catalog isolation, or to run a
# MAGIC       tool briefly and erase it. Per principal and source IP in the run window, over clusters
# MAGIC       create/edit by any client (Databricks' own services, a service principal creating clusters
# MAGIC       from a private source with the platform user agent, are excluded; a user agent alone
# MAGIC       never excludes), the rule reports at least 3 distinct instance profiles, a cluster with
# MAGIC       data_security_mode NONE when its creator is a service principal or its source address
# MAGIC       is not private (a human's no-isolation cluster from a private address is routine and
# MAGIC       is not reported; a create with no source address is reported, since the address cannot
# MAGIC       be judged private), a storage credential in spark_conf given as a literal value (fs.azure.account.key.*,
# MAGIC       fs.azure.sas.*, fs.azure.account.oauth2.client.secret*, fs.s3a.secret.key, fs.s3a.access.key,
# MAGIC       the Google service-account private key; each key is judged on its own, so a secret-scope
# MAGIC       reference on another key does not hide it), or a cluster permanently deleted within
# MAGIC       60 minutes of its creation. Job clusters are not created this way and drop out by design.
# MAGIC       Instance profiles are AWS; Azure and GCP equivalents are not covered. Platform automation
# MAGIC       that creates clusters is tuned in the allow-list table.
# MAGIC     taxonomy:
# MAGIC     - MITRE.T1078.Valid_Accounts
# MAGIC     - MITRE.T1578.Modify_Cloud_Compute_Infrastructure
# MAGIC     fidelity: medium
# MAGIC     category: DETECTION
# MAGIC     benign_scenarios:
# MAGIC     - scenario: Terraform or platform automation that creates clusters as part of provisioning.
# MAGIC       allowlist_hint: principal
# MAGIC     - scenario: A service principal that creates no-isolation clusters routinely on a workspace
# MAGIC         that still allows them.
# MAGIC       allowlist_hint: principal
# MAGIC     - scenario: A user on a public address who creates no-isolation clusters routinely on
# MAGIC         a workspace that still allows them.
# MAGIC       allowlist_hint: principal+src_ip
# MAGIC     severity: high
# MAGIC     consequence: code_execution
# MAGIC     platform:
# MAGIC     - databricks
# MAGIC dscc-tests:
# MAGIC   tests:
# MAGIC   - function: api_cluster_privileged_or_ephemeral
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
def api_cluster_privileged_or_ephemeral(earliest: str = None, latest: str = None):
    """cwdf_api_cluster_privileged_or_ephemeral over [earliest, latest). History windows end before earliest, as in a Lakewatch run."""
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    earliest = earliest or (now - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    latest = latest or now.strftime("%Y-%m-%d %H:%M:%S")

    audit = spark.table("system.access.audit")

    query = r"""
        WITH c AS (
          SELECT a.user_identity.email AS actor, a.source_ip_address AS src_ip, a.user_agent, a.event_time,
                 coalesce(get_json_object(a.response.result, '$.cluster_id'), a.request_params['cluster_id']) AS cluster_id,
                 get_json_object(a.request_params['aws_attributes'], '$.instance_profile_arn') AS instance_profile,
                 a.request_params['data_security_mode'] AS dsm,
                 -- per key: a storage credential whose own value is not a secret reference (a {{{{secrets/...}}}} value on
                 -- another key does not hide it). spark_conf is a JSON object string on create and edit; when it does not
                 -- parse, the same key names are matched in the raw text.
                 coalesce(
                   exists(map_entries(from_json(a.request_params['spark_conf'], 'MAP<STRING, STRING>')), kv ->
                          kv.key RLIKE '(?i)(^|[.])(fs[.]azure[.]account[.]key|fs[.]azure[.]sas[.]|fs[.]azure[.]account[.]oauth2[.]client[.]secret|fs[.]s3a[.](secret|access)[.]key|fs[.]gs[.]auth[.]service[.]account[.]private[.]key)'
                          AND NOT coalesce(kv.value, '') LIKE '{{{{secrets/%'),
                   coalesce(a.request_params['spark_conf'], '') RLIKE
                     '(?i)(fs[.]azure[.]account[.]key|fs[.]azure[.]sas[.]|fs[.]azure[.]account[.]oauth2[.]client[.]secret|fs[.]s3a[.]secret[.]key|fs[.]s3a[.]access[.]key|fs[.]gs[.]auth[.]service[.]account[.]private[.]key)[^"]*"\\s*:\\s*"(?!\\{{\\{{secrets/)'
                 ) AS literal_key
          FROM {audit} AS a
          WHERE a.service_name = 'clusters' AND a.action_name IN ('create', 'edit') AND a.response.status_code = 200
            AND (a.event_time >= CAST(:window_start AS TIMESTAMP) AND a.event_time < CAST(:window_end AS TIMESTAMP))
            -- Databricks services (armeria) create clusters from inside the platform. The user agent is set by the
            -- caller, so it excludes a row only when the source is private AND the actor is a service principal (an
            -- application ID). A user who sets the armeria user agent from inside a cluster is not excluded.
            AND NOT (coalesce(a.user_agent, '') RLIKE '(?i)armeria'
                     AND coalesce(a.source_ip_address, '') RLIKE '^(10[.]|192[.]168[.]|172[.](1[6-9]|2[0-9]|3[01])[.]|100[.](6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])[.]|127[.])'
                     AND coalesce(a.user_identity.email, '') RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$')
        ),
        d AS (
          SELECT x.request_params['cluster_id'] AS cluster_id, min(x.event_time) AS deleted_at
          FROM {audit} AS x
          WHERE x.service_name = 'clusters' AND x.action_name = 'permanentDelete' AND (x.event_time >= CAST(:window_start AS TIMESTAMP) AND x.event_time < CAST(:window_end AS TIMESTAMP))
          GROUP BY 1
        ),
        findings AS (
          SELECT max(c.event_time) AS event_time, c.actor AS actor,
                 CASE WHEN c.actor RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$' THEN 'sp' ELSE 'user' END AS actor_kind,
                 c.src_ip AS src_ip, max_by(c.user_agent, c.event_time) AS user_agent,
                 count(*) AS creates,
                 count(DISTINCT c.instance_profile) AS instance_profiles,
                 count_if(c.dsm = 'NONE') AS no_isolation,
                 count_if(c.literal_key) AS literal_keys,
                 count_if(d.deleted_at <= c.event_time + INTERVAL 60 MINUTES) AS short_lived,
                 concat_ws(', ', slice(array_sort(collect_set(c.cluster_id)), 1, 5)) AS clusters
          FROM c LEFT JOIN d ON d.cluster_id = c.cluster_id
          GROUP BY c.actor, c.src_ip
          HAVING count(DISTINCT c.instance_profile) >= 3
              OR (count_if(c.dsm = 'NONE') > 0 AND (c.actor RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$' OR c.src_ip IS NULL OR c.src_ip NOT RLIKE '^(::ffff:)?(10[.]|192[.]168[.]|172[.](1[6-9]|2[0-9]|3[01])[.]|100[.](6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])[.]|127[.])|^[fF][cCdD][0-9a-fA-F]*:|^[fF][eE][89abAB][0-9a-fA-F]*:|^::1$'))
              OR count_if(c.literal_key) > 0
              OR count_if(d.deleted_at <= c.event_time + INTERVAL 60 MINUTES) > 0
        )
        SELECT * FROM findings
    """
    return spark.sql(query, args={"window_start": earliest, "window_end": latest}, audit=audit)

# COMMAND ----------

if __name__ == "__main__" or dbutils.widgets.get("earliest"):
    earliest, latest = get_time_range_from_widgets()
    display(api_cluster_privileged_or_ephemeral(
        earliest=dbutils.widgets.get("earliest"),
        latest=dbutils.widgets.get("latest")
    ))
# COMMAND ----------
