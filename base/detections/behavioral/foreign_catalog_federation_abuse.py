# Databricks notebook source
# MAGIC %run ../../../lib/common

# COMMAND ----------

# MAGIC %md
# MAGIC Generated from `lakewatch/rules/cwdf_foreign_catalog_federation_abuse.yaml` by `lakewatch/tools/build_family_assets.py`.
# MAGIC Do not edit: change the rule, then run the script. The Genie Agent function `detect_foreign_catalog_federation_abuse`
# MAGIC (`genie-agent/functions/05_attack_families.sql`) runs the same SQL.

# COMMAND ----------

# MAGIC %md
# MAGIC ```yaml
# MAGIC dscc:
# MAGIC   author: Arun Pamulapati - Databricks
# MAGIC   created: '2026-12-02T12:00:00'
# MAGIC   modified: '2026-12-02T12:00:00'
# MAGIC   uuid: 5794cf80-fa7a-580a-82cc-e942deba0264
# MAGIC   content_type: detection
# MAGIC   detection:
# MAGIC     name: Foreign Catalog Federation Abuse
# MAGIC     description: Lakehouse Federation abuse -- a foreign catalog created and deleted within
# MAGIC       minutes, a first-time foreign catalog creator, or federated queries against the provider's
# MAGIC       credential and user metadata.
# MAGIC     objective: 'Federation connections hold credentials to external systems; an actor uses
# MAGIC       them to reach data and identity outside Databricks. In the run window the rule reports:
# MAGIC       a foreign catalog (createCatalog with a connection_name) deleted within 15 minutes of
# MAGIC       creation by the same principal (vend the connection''s credentials, clean up); a foreign
# MAGIC       catalog created by a principal with no createCatalog in the 32 days before; and query-history
# MAGIC       statements that read provider metadata views (ACCOUNT_USAGE SECRETS, CREDENTIALS, USERS,
# MAGIC       QUERY_HISTORY, GRANTS_TO_USERS). False positives: Terraform test runs; data platform
# MAGIC       teams auditing the provider through federation.'
# MAGIC     taxonomy:
# MAGIC     - MITRE.T1021.Remote_Services
# MAGIC     - MITRE.T1087.Account_Discovery
# MAGIC     fidelity: high
# MAGIC     category: DETECTION
# MAGIC     false_positives: see objective
# MAGIC     severity: high
# MAGIC     platform:
# MAGIC     - databricks
# MAGIC dscc-tests:
# MAGIC   tests:
# MAGIC   - function: foreign_catalog_federation_abuse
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
# MAGIC     - table: system.query.history
# MAGIC       path: None
# MAGIC ```

# COMMAND ----------

@detect(output=Output.asDataFrame)
def foreign_catalog_federation_abuse(earliest: str = None, latest: str = None):
    """cwdf_foreign_catalog_federation_abuse over [earliest, latest). History windows end before earliest, as in a Lakewatch run."""
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    earliest = earliest or (now - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    latest = latest or now.strftime("%Y-%m-%d %H:%M:%S")

    audit = spark.table("system.access.audit")
    query_history = spark.table("system.query.history")

    query = r"""
        WITH c AS (
          SELECT a.user_identity.email AS actor, a.source_ip_address AS src_ip, a.user_agent, a.event_time AS created,
                 a.request_params['name'] AS catalog, a.request_params['connection_name'] AS connection
          FROM {audit} AS a
          WHERE a.service_name = 'unityCatalog' AND a.action_name = 'createCatalog' AND a.response.status_code = 200
            AND a.request_params['connection_name'] IS NOT NULL
            AND (a.event_time >= CAST(:window_start AS TIMESTAMP) AND a.event_time < CAST(:window_end AS TIMESTAMP))
        ),
        d AS (
          SELECT x.user_identity.email AS actor, coalesce(x.request_params['name_arg'], x.request_params['name']) AS catalog,
                 min(x.event_time) AS deleted
          FROM {audit} AS x
          WHERE x.service_name = 'unityCatalog' AND x.action_name = 'deleteCatalog' AND (x.event_time >= CAST(:window_start AS TIMESTAMP) AND x.event_time < CAST(:window_end AS TIMESTAMP))
          GROUP BY 1, 2
        ),
        prior AS (
          SELECT DISTINCT y.user_identity.email AS actor
          FROM {audit} AS y
          WHERE y.service_name = 'unityCatalog' AND y.action_name = 'createCatalog'
            AND y.event_time >= (CAST(:window_start AS TIMESTAMP) - INTERVAL 45990 MINUTES) AND y.event_time < (CAST(:window_start AS TIMESTAMP) - INTERVAL 30 MINUTES)
        ),
        churn AS (
          SELECT coalesce(d.deleted, c.created) AS event_time, c.actor, c.src_ip, c.catalog, c.connection,
                 round((unix_timestamp(d.deleted) - unix_timestamp(c.created)) / 60, 1) AS lifetime_minutes,
                 p.actor IS NULL AS first_catalog_create,
                 CASE WHEN d.deleted <= c.created + INTERVAL 15 MINUTES THEN 'create_delete_churn' ELSE 'first_foreign_catalog' END AS kind
          FROM c
          LEFT JOIN d ON d.actor = c.actor AND d.catalog = c.catalog AND d.deleted >= c.created
          LEFT JOIN prior AS p ON p.actor = c.actor
          WHERE d.deleted <= c.created + INTERVAL 15 MINUTES OR p.actor IS NULL
        ),
        provider_meta AS (
          SELECT max(q.start_time) AS event_time, q.executed_by AS actor, CAST(NULL AS STRING) AS src_ip,
                 CAST(NULL AS STRING) AS catalog, CAST(NULL AS STRING) AS connection,
                 CAST(NULL AS DOUBLE) AS lifetime_minutes, CAST(NULL AS BOOLEAN) AS first_catalog_create,
                 'provider_metadata_query' AS kind
          FROM {query_history} AS q
          WHERE (q.start_time >= CAST(:window_start AS TIMESTAMP) AND q.start_time < CAST(:window_end AS TIMESTAMP))
            AND upper(coalesce(q.statement_text, '')) RLIKE 'ACCOUNT_USAGE[.](SECRETS|CREDENTIALS|USERS|QUERY_HISTORY|GRANTS_TO_USERS)'
            -- the rule runner's own text is not a provider-metadata read; the marker counts only for the run-as principal
            AND NOT (q.executed_by = current_user() AND upper(coalesce(q.statement_text, '')) LIKE '%PROVIDER_METADATA_QUERY%')
          GROUP BY q.executed_by
        ),
        findings AS (
          SELECT event_time, actor,
                 CASE WHEN actor RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$' THEN 'sp' ELSE 'user' END AS actor_kind,
                 src_ip, kind, catalog, connection, lifetime_minutes, first_catalog_create
          FROM (SELECT * FROM churn UNION ALL SELECT * FROM provider_meta)
        )
        SELECT * FROM findings
    """
    return spark.sql(query, args={"window_start": earliest, "window_end": latest}, audit=audit, query_history=query_history)

# COMMAND ----------

if __name__ == "__main__" or dbutils.widgets.get("earliest"):
    earliest, latest = get_time_range_from_widgets()
    display(foreign_catalog_federation_abuse(
        earliest=dbutils.widgets.get("earliest"),
        latest=dbutils.widgets.get("latest")
    ))
# COMMAND ----------
