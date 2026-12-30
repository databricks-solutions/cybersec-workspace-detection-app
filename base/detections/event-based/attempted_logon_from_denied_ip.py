# Databricks notebook source
# MAGIC %run ../../../lib/common

# COMMAND ----------

# MAGIC %md
# MAGIC ```yaml
# MAGIC dscc:
# MAGIC   author: derek.king
# MAGIC   created: '2025-06-17T11:57:56'
# MAGIC   modified: '2025-06-17T11:57:56'
# MAGIC   uuid: 5e7e72b8-5174-447f-970d-3ba5772ca8e9
# MAGIC   content_type: detection
# MAGIC   detection:
# MAGIC     name: Attempted Logon From Denied Ip
# MAGIC     description: Detects blocked login attempts from IP addresses denied by workspace
# MAGIC       access control policies.
# MAGIC     fidelity: high
# MAGIC     category: POLICY
# MAGIC     objective: Identify logon attempts from explicitly denied IPs that bypass known
# MAGIC       service agents and telemetry paths, which may indicate unauthorized scanning
# MAGIC       activity, policy testing, or brute-force attempts from untrusted networks.
# MAGIC     benign_scenarios:
# MAGIC     - scenario: A user retrying a login from a network that an administrator has just removed from the allowed list.
# MAGIC       allowlist_hint: src_ip
# MAGIC     - scenario: A service principal's scheduled pipeline run that still originates from a network that was denied in the access list.
# MAGIC       allowlist_hint: principal+src_ip
# MAGIC     severity: medium
# MAGIC     consequence: access_attempt
# MAGIC     taxonomy:
# MAGIC     - none
# MAGIC     platform:
# MAGIC     - databricks
# MAGIC   version: 1.0.0
# MAGIC dscc-tests:
# MAGIC   tests:
# MAGIC   - function: attempted_logon_from_denied_ip
# MAGIC     input:
# MAGIC       earliest: '2025-03-13'
# MAGIC       latest: '2025-03-14'
# MAGIC       ignore_tokens: true
# MAGIC     expect:
# MAGIC       count: '>0'
# MAGIC       schema: []
# MAGIC       data: null
# MAGIC     mocked_inputs:
# MAGIC     - table: system.access.audit
# MAGIC       path: None
# MAGIC     required_columns:
# MAGIC     - action_name
# MAGIC     - audit_level
# MAGIC     - event_time
# MAGIC     - request_params.path
# MAGIC     - response.status_code
# MAGIC     - service_name
# MAGIC     - source_ip_address
# MAGIC     - user_agent
# MAGIC     - user_identity.email
# MAGIC     - workspace_id
# MAGIC ```

# COMMAND ----------

@detect(output=Output.asDataFrame)
def attempted_logon_from_denied_ip(earliest:str = None, latest: str = None, ignore_tokens: bool = False):
    from pyspark.sql.functions import (col, current_date, date_sub, to_date, current_timestamp, 
                                       expr, unix_timestamp, round, from_unixtime, when, to_timestamp)

    earliest = earliest or current_timestamp() - expr("INTERVAL 24 hours")
    latest = latest or current_timestamp()

    # Private: RFC 1918, CGNAT, loopback and link-local, IPv4-mapped (::ffff:) forms of those, and IPv6 unique-local,
    # link-local and loopback.
    private_ip_regex = (r'^(::ffff:)?(10[.]|192[.]168[.]|172[.](1[6-9]|2[0-9]|3[01])[.]|100[.](6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])[.]|127[.]|169[.]254[.])'
                        r'|^[fF][cCdD][0-9a-fA-F]*:|^[fF][eE][89abAB][0-9a-fA-F]*:|^::1$')

    # Databricks-internal service clients only (case-sensitive). A bare "databricks"
    # pattern also dropped databricks-cli, databricks-sdk-*, the Terraform provider and
    # SAT -- exactly the clients a stolen token or SP secret is used with. A user agent is
    # set by the caller, so it excludes a row only from a private source: a stolen token
    # replayed from a public IP with a runtime user agent is still reported.
    known_user_agents = [
        "Databricks-Service/driver",
        "Databricks-Runtime",
        "Delta-Sharing-SparkStructuredStreaming",
        "RawDBHttpClient",
        "mlflow-python",
        "obsSDK-scala/1.0.0",
        "wsfs/",
        "feature-store"
    ]
    known_ua_regex = "|".join(known_user_agents)

    excluded_paths = [
        "telemetry",
        "delta-commit",
        "health"
    ]
    excluded_paths_regex = "|".join(excluded_paths)

    df = spark.table("system.access.audit")

    # ignore_tokens=True drops every service principal (UUID identity). Off by default:
    # an SP credential refused by an IP access list is as interesting as a user's.
    if ignore_tokens:
        uuid_pattern = r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'
        df = df.filter(~F.coalesce(col("user_identity.email"), F.lit("")).rlike(uuid_pattern))

    df_filtered = df.filter(
        (col("service_name") == "accounts") &
        (col("action_name").isin("IpAccessDenied")) &
        (~(F.coalesce(F.col("user_agent"), F.lit("")).rlike(known_ua_regex)
           & col("source_ip_address").rlike(private_ip_regex))) &
        (~F.coalesce(col("request_params.path"), F.lit("")).rlike(excluded_paths_regex)) &
        (col("event_time") >= earliest) & (col("event_time") <= latest)
    ).select(
        to_timestamp(col("event_time")).alias("EVENT_DATE"),
        col("action_name").alias("ACTION"),
        when(col("response.status_code") == 200, "Success").otherwise("Failure").alias("STATUS"),
        col("user_identity.email").alias("SRC_USER"),
        col("request_params.path").alias("PATH"),
        col("workspace_id").alias("WORKSPACE_ID"),
        col("source_ip_address").alias("SRC_IP"),
        col("response.status_code").alias("RESPONSE_CODE"),
        col("user_agent").alias("USER_AGENT"),
        col("audit_level").alias("AUDIT_LEVEL")
    )
    
    return df_filtered

# COMMAND ----------

if __name__ == "__main__" or dbutils.widgets.get("earliest"):
    earliest, latest = get_time_range_from_widgets()
    display(attempted_logon_from_denied_ip(
        earliest=dbutils.widgets.get("earliest"),
        latest=dbutils.widgets.get("latest")
    ))
