# Databricks notebook source
# MAGIC %run ../../../lib/common

# COMMAND ----------

# MAGIC %md
# MAGIC ```yaml
# MAGIC dscc:
# MAGIC   author: derek.king
# MAGIC   created: '2025-06-17T12:14:26'
# MAGIC   modified: '2025-06-17T12:14:26'
# MAGIC   uuid: 53e42333-ee45-4772-83b2-74699c581748
# MAGIC   content_type: detection
# MAGIC   detection:
# MAGIC     name: Session Hijacking Session Count
# MAGIC     description: Detects user sessions reused across multiple public IPs or devices
# MAGIC       within a short timeframe.
# MAGIC     fidelity: medium
# MAGIC     category: DETECTION
# MAGIC     objective: Identify suspicious reuse of authenticated sessions by tracking access
# MAGIC       patterns that involve multiple distinct public IP addresses or user agents within
# MAGIC       a 24-hour period, indicating potential session hijacking or credential sharing.
# MAGIC       JSESSION_ID needed for reliable tracking is redacted in the Databricks audit logs.
# MAGIC     benign_scenarios:
# MAGIC     - scenario: A user who works from a laptop and a phone on the same day.
# MAGIC       allowlist_hint: principal
# MAGIC     - scenario: A user who connects from a corporate VPN exit and a home network in one day.
# MAGIC       allowlist_hint: principal
# MAGIC     severity: high
# MAGIC     consequence: credential_use
# MAGIC     taxonomy:
# MAGIC     - none
# MAGIC     platform:
# MAGIC     - databricks
# MAGIC   version: 1.0.0
# MAGIC dscc-tests:
# MAGIC   tests:
# MAGIC   - function: session_hijack_session_count
# MAGIC     input:
# MAGIC       earliest: '2020-01-01'
# MAGIC       latest: '2025-02-25'
# MAGIC     expect:
# MAGIC       count: '>0'
# MAGIC       schema: []
# MAGIC       data: null
# MAGIC     mocked_inputs: []
# MAGIC     required_columns: []
# MAGIC ```

# COMMAND ----------

# MAGIC %md
# MAGIC ### Session ID Reuse Across Different Public IPs or User Agents
# MAGIC Detects session tokens being reused across different public IP addresses or devices.
# MAGIC

# COMMAND ----------

@detect(output=Output.asDataFrame)
def session_hijack_session_count(earliest: str=None, latest: str = None):
    from pyspark.sql import functions as F
    earliest = earliest or F.current_timestamp() - F.expr("INTERVAL 24 hours")
    latest = latest or F.current_timestamp()

    # Private: RFC 1918, CGNAT / Databricks-internal (100.64.0.0/10), loopback and link-local, IPv4-mapped (::ffff:)
    # forms of those, and IPv6 unique-local (fc00::/7), link-local (fe80::/10) and loopback (::1).
    private_ip_regex = (r'^(::ffff:)?(10[.]|192[.]168[.]|172[.](1[6-9]|2[0-9]|3[01])[.]|100[.](6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])[.]|127[.]|169[.]254[.])'
                        r'|^[fF][cCdD][0-9a-fA-F]*:|^[fF][eE][89abAB][0-9a-fA-F]*:|^::1$')
    # A flow's source address may carry a port (IPv4 a.b.c.d:port); platform_ips is keyed without it, so both sides strip it.
    port_strip_re = r'^([0-9]+[.][0-9]+[.][0-9]+[.][0-9]+):[0-9]+$'

    # Databricks-internal service clients only. A bare "databricks" used to be in this list; it
    # matched databricks-cli and the databricks-sdk-* clients (case-sensitive), so an actor's own
    # SDK/CLI traffic was dropped. Keep SDK, CLI and connector clients.
    # A user agent is set by the caller. It excludes a row only from a private source (a cluster or in-VPC
    # client that sets its own UA). From a public source it never excludes: a stolen PAT replayed with a
    # spoofed runtime UA is still reported. Platform egress is excluded by the anti-join on platform_ips.
    known_user_agents = [
        "Databricks-Service/driver",
        "Databricks-Runtime",
        "Delta-Sharing-SparkStructuredStreaming",
        "RawDBHttpClient",
        "wsfs/",
        "mlflow-python",
        "feature-store"
    ]
    known_ua_regex = "|".join(known_user_agents)

    # Platform egress: IPs Databricks itself authenticates from. An IP is platform egress when it carries a
    # cluster-internal PAT or in-house OAuth token, or the in-house OAuth client action (Apps, serverless),
    # from a private address. From a public address it must be SHARED: on one day at least 2 principals
    # authenticate from it, and either the address carries a cluster-internal token or one of those principals
    # makes the in-house OAuth client action at least 200 times that day. An attacker replaying one stolen OAuth
    # or service-principal token from their own public IP is one principal, so that IP stays in scope however
    # often it calls. A user's laptop calling a Databricks App logs the same action from its own IP, far less
    # often (at most 60 a day on the reference workspace). Looks back 2 days before the window so a short window
    # still sees a full day of service traffic.
    from pyspark.sql import functions as _F
    _ip = _F.regexp_replace(_F.col("source_ip_address"), port_strip_re, '$1')
    _internal = _F.col("request_params.authenticationMethod").isin("API_INT_PAT_TOKEN", "API_INHOUSE_OAUTH_TOKEN")
    _inhouse = _F.col("action_name").isin("workspaceInHouseOAuthClientAuthentication",
                                           "accountInHouseOAuthClientAuthentication")
    _platform_principal_days = (spark.table("system.access.audit")
        .filter((_F.col("event_time") >= _F.lit(earliest).cast("timestamp") - _F.expr("INTERVAL 2 DAYS"))
                & (_F.col("event_time") <= latest) & (_internal | _inhouse))
        .groupBy(_ip.alias("_ip"), _F.col("user_identity.email").alias("_principal"), _F.to_date("event_time").alias("_day"))
        .agg(_F.sum(_internal.cast("int")).alias("_internal"), _F.sum(_inhouse.cast("int")).alias("_inhouse")))
    _platform_days = (_platform_principal_days
        .groupBy("_ip", "_day")
        .agg(_F.count("_principal").alias("_principals"),
             _F.sum("_internal").alias("_internal_day"),
             _F.sum("_inhouse").alias("_inhouse_day"),
             _F.max("_inhouse").alias("_inhouse_peak"))
        .withColumn("_shared", (_F.col("_principals") >= 2)
                    & ((_F.col("_internal_day") > 0) | (_F.col("_inhouse_peak") >= 200))))
    platform_ips = (_platform_days
        .groupBy("_ip")
        .agg(_F.sum("_internal_day").alias("_internal"), _F.sum("_inhouse_day").alias("_inhouse"),
             _F.max(_F.col("_shared").cast("int")).alias("_shared"))
        .filter((_F.col("_ip").rlike(private_ip_regex) & ((_F.col("_internal") > 0) | (_F.col("_inhouse") > 0)))
                | (_F.col("_shared") == 1))
        .select(_F.col("_ip").alias("platform_ip")))

    # Load audit logs within the time range. A credential is a browser session (session_id) or,
    # for token and OAuth logins, which carry no session_id, the token (request_params.tokenId)
    # or OAuth client (request_params.client_id).
    df_sessions = spark.table("system.access.audit") \
        .filter((F.col("event_time") >= earliest) & (F.col("event_time") <= latest)) \
        .withColumn("credential", F.coalesce(F.col("session_id"), F.col("request_params.tokenId"),
                                             F.col("request_params.client_id"))) \
        .filter(F.col("credential").isNotNull()) \
        .withColumn("credential_type", F.when(F.col("session_id").isNotNull(), F.lit("session")).otherwise(F.lit("token"))) \
        .filter(~F.col("source_ip_address").rlike(private_ip_regex)) \
        .filter(~(F.coalesce(F.col("user_agent"), F.lit("")).rlike(known_ua_regex)
                  & F.col("source_ip_address").rlike(private_ip_regex))) \
        .select("event_time", "session_id", "credential", "credential_type", "user_identity.email",
                "source_ip_address", "user_agent", "audit_level") \
        .join(platform_ips, F.regexp_replace(F.col("source_ip_address"), port_strip_re, "$1") == F.col("platform_ip"), "left_anti")

    # Group by credential and user, count distinct IPs and user agents. (Grouping by
    # source_ip_address, as this rule used to, made ip_count always 1.)
    df_session_stats = df_sessions.groupBy("credential", "credential_type", "email") \
        .agg(
            F.max("audit_level").alias("audit_level"),
            F.countDistinct("source_ip_address").alias("ip_count"),
            F.countDistinct("user_agent").alias("agent_count"),
            F.collect_set("source_ip_address").alias("source_ip_address_list"),
            F.collect_set("user_agent").alias("user_agent_list"),
            F.min("event_time").alias("first_seen"),
            F.max("event_time").alias("last_seen")
        )

    df_session_stats = df_session_stats.withColumn(
        "session_duration_hours",
        ((F.unix_timestamp("last_seen") - F.unix_timestamp("first_seen")) / 3600).cast("float")
    )

    # Filter for credentials used across multiple public IPs or devices **AND** within the first 24 hours.
    # A browser session counts on a new IP or a new user agent. A token counts only on a new IP:
    # one token used by two clients (CLI and a script) is normal; replay arrives from another network.
    df_hijacked_sessions = df_session_stats.filter(
        ((F.col("ip_count") > 1) |
         ((F.col("credential_type") == "session") & (F.col("agent_count") > 1))) &
        (F.col("session_duration_hours") <= 24)  # Only consider sessions within the first 24 hours
    )

    return df_hijacked_sessions

# COMMAND ----------

if __name__ == "__main__" or dbutils.widgets.get("earliest"):
    earliest, latest = get_time_range_from_widgets()
    display(session_hijack_session_count(
        earliest=dbutils.widgets.get("earliest"),
        latest=dbutils.widgets.get("latest")
    ))
