# Databricks notebook source
# MAGIC %run ../../../lib/common

# COMMAND ----------

# MAGIC %md
# MAGIC Generated from `lakewatch/rules/cwdf_compute_serving_resource_abuse.yaml` by `lakewatch/tools/build_family_assets.py`.
# MAGIC Do not edit: change the rule, then run the script. The Genie Agent function `detect_compute_serving_resource_abuse`
# MAGIC (`genie-agent/functions/05_attack_families.sql`) runs the same SQL.

# COMMAND ----------

# MAGIC %md
# MAGIC ```yaml
# MAGIC dscc:
# MAGIC   author: Arun Pamulapati - Databricks
# MAGIC   created: '2026-12-02T12:00:00'
# MAGIC   modified: '2026-12-02T12:00:00'
# MAGIC   uuid: c392e5a3-dcfb-513f-a975-a971b7a351c7
# MAGIC   content_type: detection
# MAGIC   detection:
# MAGIC     name: Compute Serving Resource Abuse
# MAGIC     description: Compute or model-serving resource abuse -- a principal's first GPU cluster
# MAGIC       or GPU serving endpoint, or a model-serving requester far above its own daily median
# MAGIC       or fanning out over many endpoints.
# MAGIC     objective: 'Stolen credentials are monetised by cryptomining and by reselling model access.
# MAGIC       Daily, the rule reports a principal with no GPU compute in the 32 days before that creates
# MAGIC       a GPU cluster (gpu runtimes, Standard_N*, g4-6, p3-5, a2/g2 node types) or a GPU serving
# MAGIC       endpoint; and, from system.serving.endpoint_usage, a requester with at least 1000 requests
# MAGIC       in the day and 10 times its daily median of the 32 days before, or a requester with
# MAGIC       no history that calls at least 5 distinct served entities. False positives: an ML team
# MAGIC       starting GPU work; a new GenAI app or batch job.'
# MAGIC     taxonomy:
# MAGIC     - MITRE.T1496.Resource_Hijacking
# MAGIC     fidelity: medium
# MAGIC     category: DETECTION
# MAGIC     false_positives: see objective
# MAGIC     severity: medium
# MAGIC     platform:
# MAGIC     - databricks
# MAGIC dscc-tests:
# MAGIC   tests:
# MAGIC   - function: compute_serving_resource_abuse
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
# MAGIC     - table: system.serving.endpoint_usage
# MAGIC       path: None
# MAGIC ```

# COMMAND ----------

@detect(output=Output.asDataFrame)
def compute_serving_resource_abuse(earliest: str = None, latest: str = None):
    """cwdf_compute_serving_resource_abuse over [earliest, latest). History windows end before earliest, as in a Lakewatch run."""
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    earliest = earliest or (now - timedelta(days=7)).strftime("%Y-%m-%d %H:%M:%S")
    latest = latest or now.strftime("%Y-%m-%d %H:%M:%S")

    audit = spark.table("system.access.audit")
    endpoint_usage = spark.table("system.serving.endpoint_usage")

    query = r"""
        WITH gpu AS (
          SELECT a.user_identity.email AS actor, a.event_time, a.source_ip_address AS src_ip, a.action_name
          FROM {audit} AS a
          WHERE a.event_time >= (CAST(:window_start AS TIMESTAMP) - INTERVAL 743 HOURS) AND a.event_time < CAST(:window_end AS TIMESTAMP)
            AND a.response.status_code = 200
            AND ((a.service_name = 'clusters' AND a.action_name = 'create'
                  AND (coalesce(a.request_params['spark_version'], '') LIKE '%gpu%'
                       OR coalesce(a.request_params['node_type_id'], '') RLIKE '^(Standard_N[CDV]|g[4-6]|p[3-5]|a2-|g2-)'))
                 OR (a.service_name = 'serverlessRealTimeInference' AND a.action_name = 'createServingEndpoint'
                     AND coalesce(a.request_params['config'], '') RLIKE 'workload_type[^A-Z]*(GPU|MULTIGPU)'))
        ),
        first_gpu AS (
          SELECT g.actor, max(g.event_time) AS event_time, max(g.src_ip) AS src_ip, 'first_gpu_compute' AS kind,
                 count(*) AS events, CAST(NULL AS BIGINT) AS endpoints
          FROM gpu AS g
          LEFT ANTI JOIN (SELECT DISTINCT actor FROM gpu WHERE event_time < (CAST(:window_start AS TIMESTAMP) - INTERVAL 1 HOURS)) AS p
            ON p.actor = g.actor
          WHERE (g.event_time >= CAST(:window_start AS TIMESTAMP) AND g.event_time < CAST(:window_end AS TIMESTAMP))
          GROUP BY g.actor
        ),
        use AS (
          SELECT requester AS actor, to_date(request_time) AS day, count(*) AS reqs,
                 count(DISTINCT served_entity_id) AS endpoints, max(request_time) AS last_time
          FROM {endpoint_usage}
          WHERE request_time >= (CAST(:window_start AS TIMESTAMP) - INTERVAL 743 HOURS) AND request_time < CAST(:window_end AS TIMESTAMP)
          GROUP BY requester, to_date(request_time)
        ),
        med AS (
          SELECT actor, percentile(reqs, 0.5) AS med_reqs FROM use
          WHERE day < to_date((CAST(:window_start AS TIMESTAMP) - INTERVAL 1 HOURS)) GROUP BY actor
        ),
        serving AS (
          SELECT u.actor, u.last_time AS event_time, CAST(NULL AS STRING) AS src_ip, 'serving_spike_or_fanout' AS kind,
                 u.reqs AS events, u.endpoints AS endpoints
          FROM use AS u LEFT JOIN med AS m ON m.actor = u.actor
          WHERE (u.last_time >= CAST(:window_start AS TIMESTAMP) AND u.last_time < CAST(:window_end AS TIMESTAMP))
            AND (u.reqs >= greatest(1000, 10 * coalesce(m.med_reqs, 0))
                 OR (m.actor IS NULL AND u.endpoints >= 5))
        ),
        findings AS (
          SELECT event_time, actor,
                 CASE WHEN actor RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$' THEN 'sp' ELSE 'user' END AS actor_kind,
                 src_ip, kind, events, endpoints
          FROM (SELECT * FROM first_gpu UNION ALL SELECT * FROM serving)
        )
        SELECT * FROM findings
    """
    return spark.sql(query, args={"window_start": earliest, "window_end": latest}, audit=audit, endpoint_usage=endpoint_usage)

# COMMAND ----------

if __name__ == "__main__" or dbutils.widgets.get("earliest"):
    earliest, latest = get_time_range_from_widgets()
    display(compute_serving_resource_abuse(
        earliest=dbutils.widgets.get("earliest"),
        latest=dbutils.widgets.get("latest")
    ))
# COMMAND ----------
