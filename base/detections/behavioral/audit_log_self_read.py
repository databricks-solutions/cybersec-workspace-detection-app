# Databricks notebook source
# MAGIC %run ../../../lib/common

# COMMAND ----------

# MAGIC %md
# MAGIC Generated from `lakewatch/rules/cwdf_audit_log_self_read.yaml` by `lakewatch/tools/build_family_assets.py`.
# MAGIC Do not edit: change the rule, then run the script. The Genie Agent function `detect_audit_log_self_read`
# MAGIC (`genie-agent/functions/05_attack_families.sql`) runs the same SQL.

# COMMAND ----------

# MAGIC %md
# MAGIC ```yaml
# MAGIC dscc:
# MAGIC   author: Arun Pamulapati - Databricks
# MAGIC   created: '2026-12-02T12:00:00'
# MAGIC   modified: '2026-12-02T12:00:00'
# MAGIC   uuid: 98ce2219-df30-576b-bfa5-98af73c622da
# MAGIC   content_type: detection
# MAGIC   detection:
# MAGIC     name: Audit Log Self Read
# MAGIC     description: A principal with no read of the audit log in the 90 days before starts reading
# MAGIC       system.access.audit.
# MAGIC     objective: 'An actor holding a credential checks what the customer can see. Daily, from
# MAGIC       system.access.table_lineage, the rule reports a principal that read system.access.audit
# MAGIC       in the run window and had no such read in the 90 days before. Reading system tables
# MAGIC       is common, so add security and platform staff and the Lakewatch run-as principal to
# MAGIC       the allow-list table; pair a hit with other alerts on the same principal (escalate when
# MAGIC       another alert fires within 24 hours). Reads of an exported audit table or volume through
# MAGIC       read_files() are not in lineage. False positives: new security staff, SIEM onboarding,
# MAGIC       new dashboards.'
# MAGIC     taxonomy:
# MAGIC     - MITRE.T1518.Software_Discovery
# MAGIC     fidelity: medium
# MAGIC     category: DETECTION
# MAGIC     false_positives: see objective
# MAGIC     severity: low
# MAGIC     platform:
# MAGIC     - databricks
# MAGIC dscc-tests:
# MAGIC   tests:
# MAGIC   - function: audit_log_self_read
# MAGIC     input:
# MAGIC       earliest: '2026-11-01'
# MAGIC       latest: '2026-11-02'
# MAGIC     expect:
# MAGIC       count: '>=0'
# MAGIC       schema: []
# MAGIC       data: null
# MAGIC     mocked_inputs:
# MAGIC     - table: system.access.table_lineage
# MAGIC       path: None
# MAGIC ```

# COMMAND ----------

@detect(output=Output.asDataFrame)
def audit_log_self_read(earliest: str = None, latest: str = None):
    """cwdf_audit_log_self_read over [earliest, latest). History windows end before earliest, as in a Lakewatch run."""
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    earliest = earliest or (now - timedelta(days=7)).strftime("%Y-%m-%d %H:%M:%S")
    latest = latest or now.strftime("%Y-%m-%d %H:%M:%S")

    table_lineage = spark.table("system.access.table_lineage")

    query = r"""
        WITH reads AS (
          SELECT l.created_by AS actor, l.source_table_full_name AS table_read, l.event_time
          FROM {table_lineage} AS l
          WHERE l.source_table_full_name = 'system.access.audit'
            AND l.event_time >= (CAST(:window_start AS TIMESTAMP) - INTERVAL 2183 HOURS) AND l.event_time < CAST(:window_end AS TIMESTAMP)
            AND l.created_by IS NOT NULL
        ),
        findings AS (
          SELECT max(r.event_time) AS event_time, r.actor AS actor,
                 CASE WHEN r.actor RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$' THEN 'sp' ELSE 'user' END AS actor_kind,
                 r.table_read AS table_read, min(r.event_time) AS first_read, count(*) AS reads
          FROM reads AS r
          LEFT ANTI JOIN (SELECT DISTINCT actor FROM reads WHERE event_time < (CAST(:window_start AS TIMESTAMP) - INTERVAL 1 HOURS)) AS p
            ON p.actor = r.actor
          WHERE (r.event_time >= CAST(:window_start AS TIMESTAMP) AND r.event_time < CAST(:window_end AS TIMESTAMP))
          GROUP BY r.actor, r.table_read
        )
        SELECT * FROM findings
    """
    return spark.sql(query, args={"window_start": earliest, "window_end": latest}, table_lineage=table_lineage)

# COMMAND ----------

if __name__ == "__main__" or dbutils.widgets.get("earliest"):
    earliest, latest = get_time_range_from_widgets()
    display(audit_log_self_read(
        earliest=dbutils.widgets.get("earliest"),
        latest=dbutils.widgets.get("latest")
    ))
# COMMAND ----------
