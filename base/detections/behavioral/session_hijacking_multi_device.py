# Databricks notebook source
# MAGIC %run ../../../lib/common

# COMMAND ----------

# MAGIC %md
# MAGIC ```yaml
# MAGIC dscc:
# MAGIC   author: derek.king
# MAGIC   created: '2025-06-17T12:05:00'
# MAGIC   modified: '2025-06-17T12:05:00'
# MAGIC   uuid: bd7b94f0-40fa-42c5-b7a0-ef6b72e96ee6
# MAGIC   content_type: detection
# MAGIC   detection:
# MAGIC     name: Session Hijacking Multi Device
# MAGIC     description: Detects rapid user session reuse across different IP addresses or
# MAGIC       user agents
# MAGIC     fidelity: medium
# MAGIC     category: DETECTION
# MAGIC     objective: Identify potential session hijacking by flagging a login that comes from
# MAGIC       a different IP or device within 600 seconds (threshold_secs) of the previous login
# MAGIC       for the same session or token, which may indicate credential theft, account
# MAGIC       compromise, or abuse of persistent sessions. A token replayed hours apart from a
# MAGIC       second network is not flagged by this rule. Databricks redacts the JSESSION_ID field.
# MAGIC     benign_scenarios:
# MAGIC     - scenario: A user whose browser moves between a corporate VPN and a home network during one session.
# MAGIC       allowlist_hint: principal
# MAGIC     - scenario: A shared automation token used by several runners that log in within minutes.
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
# MAGIC   - function: session_hijack_multi_session_multi_device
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

@detect(output=Output.asDataFrame)
def session_hijack_multi_session_multi_device(earliest: str, latest: str = None, threshold_secs: int = 600):
    from pyspark.sql import functions as F
    from pyspark.sql.window import Window

    earliest = earliest or F.current_timestamp() - F.expr("INTERVAL 24 hours")
    latest = latest or F.current_timestamp()
    
    # Private: RFC 1918, CGNAT / Databricks-internal (100.64.0.0/10), loopback and link-local, IPv4-mapped (::ffff:)
    # forms of those, and IPv6 unique-local (fc00::/7), link-local (fe80::/10) and loopback (::1).
    private_ip_regex = (r'^(::ffff:)?(10[.]|192[.]168[.]|172[.](1[6-9]|2[0-9]|3[01])[.]|100[.](6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])[.]|127[.]|169[.]254[.])'
                        r'|^[fF][cCdD][0-9a-fA-F]*:|^[fF][eE][89abAB][0-9a-fA-F]*:|^::1$')
    # A flow's source address may carry a port (IPv4 a.b.c.d:port); platform_ips is keyed without it, so both sides strip it.
    port_strip_re = r'^([0-9]+[.][0-9]+[.][0-9]+[.][0-9]+):[0-9]+$'
    # A user agent is set by the caller. It excludes a row only from a private source (a cluster or in-VPC
    # client that sets its own UA). From a public source it never excludes: a stolen PAT replayed with a
    # spoofed runtime UA is still reported. Platform egress is excluded by the anti-join on platform_ips.
    known_user_agents = [
        "Databricks-Service/driver",
        "Databricks-Runtime",
        "Delta-Sharing-SparkStructuredStreaming"
    ]
    known_ua_regex = "|".join(known_user_agents)

    # Interactive and token logins, including Entra (aad*) and OAuth (oidc*, mintOAuthToken).
    login_actions = ["login", "tokenLogin", "samlLogin", "jwtLogin", "aadTokenLogin", "oidcTokenAuthorization",
                     "aadBrowserLogin", "oidcBrowserLogin", "mintOAuthToken"]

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

    # Load audit logs within the time range. Token and OAuth login rows carry no session_id, so
    # requiring one (as this rule used to) hid PAT and OAuth replay entirely; the credential is
    # identified by request_params.tokenId (PAT / OAuth token) or client_id (OAuth M2M mint).
    df = spark.table("system.access.audit") \
        .filter((F.col("event_time") >= earliest) & (F.col("event_time") <= latest)) \
        .filter(F.col("service_name") == "accounts") \
        .filter(F.col("action_name").isin(login_actions)) \
        .filter(~F.col("source_ip_address").rlike(private_ip_regex)) \
        .filter(~(F.coalesce(F.col("user_agent"), F.lit("")).rlike(known_ua_regex)
                  & F.col("source_ip_address").rlike(private_ip_regex))) \
        .withColumn("token_credential", F.coalesce(F.col("request_params.tokenId"), F.col("request_params.client_id"))) \
        .withColumn("credential_type", F.when(F.col("token_credential").isNotNull(), F.lit("token")).otherwise(F.lit("user"))) \
        .withColumn("credential", F.coalesce(F.col("token_credential"), F.col("user_identity.email"))) \
        .filter(F.col("credential").isNotNull()) \
        .select("event_time", "user_identity.email", "session_id", "credential", "credential_type",
                "source_ip_address", "user_agent", "audit_level") \
        .join(platform_ips, F.regexp_replace(F.col("source_ip_address"), port_strip_re, "$1") == F.col("platform_ip"), "left_anti")

    # Define window partitioning by credential (the token, or the user for interactive logins)
    window_spec = Window.partitionBy("credential").orderBy("event_time")

    # Add previous login information
    df = df.withColumn("previous_ip", F.lag("source_ip_address").over(window_spec)) \
          .withColumn("previous_agent", F.lag("user_agent").over(window_spec)) \
          .withColumn("previous_time", F.lag("event_time").over(window_spec))

    # Calculate time difference in seconds
    df = df.withColumn("time_diff_seconds", F.unix_timestamp("event_time") - F.unix_timestamp("previous_time"))


    # Determine the reason for flagging (IP change, user agent change, or both)
    df = df.withColumn(
        "trigger_reason",
        F.when((F.col("previous_ip") != F.col("source_ip_address")) & (F.col("previous_agent") != F.col("user_agent")), "Different IP & User-Agent")
        .when(F.col("previous_ip") != F.col("source_ip_address"), "Different IP")
        .when(F.col("previous_agent") != F.col("user_agent"), "Different User-Agent")
        .otherwise(None)
    )

    # Filter for different IPs or user agents within the suspicious time threshold. For a token,
    # only an IP change counts: one token used by two clients (CLI and a script) from the same
    # host is normal, while replay of a stolen token arrives from another network.
    df_suspicious = df.filter(
        (F.col("previous_ip").isNotNull()) &
        (F.col("trigger_reason").isNotNull()) &  # Ensure there is a valid trigger reason
        (F.col("time_diff_seconds") < threshold_secs) &
        ((F.col("credential_type") == "user") | (F.col("previous_ip") != F.col("source_ip_address")))
    )

    return df_suspicious

# COMMAND ----------

if __name__ == "__main__" or dbutils.widgets.get("earliest"):
    earliest, latest = get_time_range_from_widgets()
    display(session_hijack_multi_session_multi_device(
        earliest=dbutils.widgets.get("earliest"),
        latest=dbutils.widgets.get("latest")
    ))
