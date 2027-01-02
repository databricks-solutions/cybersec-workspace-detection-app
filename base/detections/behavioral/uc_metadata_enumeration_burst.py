# Databricks notebook source
# MAGIC %run ../../../lib/common

# COMMAND ----------

# MAGIC %md
# MAGIC Generated from `lakewatch/rules/cwdf_uc_metadata_enumeration_burst.yaml` by `lakewatch/tools/build_family_assets.py`.
# MAGIC Do not edit: change the rule, then run the script. The Genie Agent function `detect_uc_metadata_enumeration_burst`
# MAGIC (`genie-agent/functions/05_attack_families.sql`) runs the same SQL.

# COMMAND ----------

# MAGIC %md
# MAGIC ```yaml
# MAGIC dscc:
# MAGIC   author: Arun Pamulapati - Databricks
# MAGIC   created: '2026-12-02T12:00:00'
# MAGIC   modified: '2026-12-02T12:00:00'
# MAGIC   uuid: 54d2cc44-b79c-5216-80d7-f8280c4bbcc8
# MAGIC   content_type: detection
# MAGIC   detection:
# MAGIC     name: UC Metadata Enumeration Burst
# MAGIC     description: Unity Catalog metadata enumeration far above the principal's own baseline
# MAGIC       -- list and get calls, schema breadth, or credential listings across workspaces.
# MAGIC     objective: 'Mapping what exists before bulk reads. Per principal and 15-minute bucket
# MAGIC       in the run window, over Unity Catalog listCatalogs, listSchemas, listTables, listTableSummaries,
# MAGIC       getTable, getInformationSchema, listStorageCredentials and listExternalLocations, the
# MAGIC       rule reports: more calls than both 200 and 10 times the principal''s 99th-percentile
# MAGIC       bucket of the 32 days before; at least 100 distinct catalog.schema (from listTables,
# MAGIC       listTableSummaries and getTable''s full_name_arg; listSchemas adds to the call volume
# MAGIC       only, since it names a catalog and no schema; Databricks-internal temporary-table catalogs
# MAGIC       are not counted) when the principal never touched more than 20 in a bucket before; or
# MAGIC       storage credential / external location listings in at least 3 workspaces. Unity Catalog
# MAGIC       account-level rows carry workspace_id ''0'', so the workspace is read from request_params.workspace_id,
# MAGIC       and ''0'' is never counted as a workspace. The volume and breadth arms need at least
# MAGIC       7 days of history for the principal (a new principal''s first run maps everything; new
# MAGIC       identities are covered by cwdf_identity_provisioning_anomaly). Keyed on the principal
# MAGIC       only: UC rows from warehouses and clusters carry compute IPs. False positives: a new
# MAGIC       crawler, catalog-sync or BI tool on its first runs.'
# MAGIC     taxonomy:
# MAGIC     - MITRE.T1526.Cloud_Service_Discovery
# MAGIC     - MITRE.T1619.Cloud_Storage_Object_Discovery
# MAGIC     fidelity: medium
# MAGIC     category: DETECTION
# MAGIC     false_positives: see objective
# MAGIC     severity: medium
# MAGIC     platform:
# MAGIC     - databricks
# MAGIC dscc-tests:
# MAGIC   tests:
# MAGIC   - function: uc_metadata_enumeration_burst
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
def uc_metadata_enumeration_burst(earliest: str = None, latest: str = None):
    """cwdf_uc_metadata_enumeration_burst over [earliest, latest). History windows end before earliest, as in a Lakewatch run."""
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    earliest = earliest or (now - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    latest = latest or now.strftime("%Y-%m-%d %H:%M:%S")

    audit = spark.table("system.access.audit")

    query = r"""
        WITH uc AS (
          -- Account-level rows carry workspace_id '0'; the real workspace is in request_params. getTable has no
          -- catalog_name / schema_name: its table is in full_name_arg (catalog.schema.table). Databricks-internal
          -- temporary-table catalogs (__databricks...) are not customer schemas and do not count toward breadth.
          -- listSchemas carries catalog_name only: it is a listing of catalogs' schemas, so it has no schema_key and
          -- does not count toward schema breadth (its calls still count toward volume).
          SELECT a.user_identity.email AS actor, a.event_time, a.action_name,
                 coalesce(nullif(CAST(a.request_params['workspace_id'] AS STRING), '0'),
                          nullif(CAST(a.workspace_id AS STRING), '0')) AS ws,
                 a.source_ip_address,
                 CASE WHEN a.action_name = 'listSchemas'
                        OR startswith(coalesce(a.request_params['catalog_name'], split(a.request_params['full_name_arg'], '[.]')[0], ''), '__databricks')
                      THEN NULL
                      ELSE nullif(concat_ws('.',
                                            coalesce(a.request_params['catalog_name'], split(a.request_params['full_name_arg'], '[.]')[0]),
                                            coalesce(a.request_params['schema_name'], split(a.request_params['full_name_arg'], '[.]')[1])), '')
                 END AS schema_key
          FROM {audit} AS a
          WHERE a.service_name = 'unityCatalog'
            AND a.action_name IN ('listCatalogs', 'listSchemas', 'listTables', 'listTableSummaries', 'getTable',
                                  'getInformationSchema', 'listStorageCredentials', 'listExternalLocations')
            AND a.user_identity.email IS NOT NULL AND a.user_identity.email <> 'System-User'
            AND a.event_time >= (CAST(:window_start AS TIMESTAMP) - INTERVAL 45990 MINUTES) AND a.event_time < CAST(:window_end AS TIMESTAMP)
        ),
        buckets AS (
          SELECT actor, window(event_time, '15 minutes').start AS bucket,
                 count(*) AS calls,
                 count(DISTINCT schema_key) AS schemas,
                 count(DISTINCT ws) AS workspaces,
                 count_if(action_name IN ('listStorageCredentials', 'listExternalLocations')) AS cred_listings,
                 count(DISTINCT CASE WHEN action_name IN ('listStorageCredentials', 'listExternalLocations')
                                     THEN ws END) AS cred_workspaces,
                 concat_ws(', ', slice(array_sort(collect_set(source_ip_address)), 1, 5)) AS source_ips,
                 max(event_time) AS last_time
          FROM uc GROUP BY actor, window(event_time, '15 minutes').start
        ),
        base AS (
          SELECT actor, percentile(calls, 0.99) AS p99_calls, max(schemas) AS max_schemas,
                 min(bucket) < (CAST(:window_start AS TIMESTAMP) - INTERVAL 9990 MINUTES) AS has_history
          FROM buckets WHERE bucket < (CAST(:window_start AS TIMESTAMP) - INTERVAL 30 MINUTES) GROUP BY actor
        ),
        findings AS (
          SELECT b.last_time AS event_time, b.actor AS actor,
                 CASE WHEN b.actor RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$' THEN 'sp' ELSE 'user' END AS actor_kind,
                 b.source_ips AS src_ip,
                 b.bucket AS bucket, b.calls AS calls, b.schemas AS schemas, b.workspaces AS workspaces,
                 b.cred_listings AS cred_listings,
                 round(coalesce(x.p99_calls, 0), 1) AS baseline_p99_calls,
                 coalesce(x.max_schemas, 0) AS baseline_max_schemas
          FROM buckets AS b LEFT JOIN base AS x ON x.actor = b.actor
          WHERE (b.last_time >= CAST(:window_start AS TIMESTAMP) AND b.last_time < CAST(:window_end AS TIMESTAMP))
            AND ((coalesce(x.has_history, false) AND b.calls > greatest(200, 10 * x.p99_calls))
                 OR (coalesce(x.has_history, false) AND b.schemas >= 100 AND x.max_schemas < 20)
                 OR b.cred_workspaces >= 3)
        )
        SELECT * FROM findings
    """
    return spark.sql(query, args={"window_start": earliest, "window_end": latest}, audit=audit)

# COMMAND ----------

if __name__ == "__main__" or dbutils.widgets.get("earliest"):
    earliest, latest = get_time_range_from_widgets()
    display(uc_metadata_enumeration_burst(
        earliest=dbutils.widgets.get("earliest"),
        latest=dbutils.widgets.get("latest")
    ))
# COMMAND ----------
