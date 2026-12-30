# Databricks notebook source
# MAGIC %run ../../../lib/common

# COMMAND ----------

# MAGIC %md
# MAGIC ```yaml
# MAGIC dscc:
# MAGIC   author: David Veuve - Databricks
# MAGIC   created: '2025-07-24T12:00:00'
# MAGIC   modified: '2025-07-24T12:00:00'
# MAGIC   uuid: b6500154-4635-43e4-b1fd-a2b59791a4bc
# MAGIC   content_type: detection
# MAGIC   detection:
# MAGIC     name: Encoded Command Execution in SQL or Notebook Commands
# MAGIC     description: Detects SQL statements or notebook commands that use encoding/decoding
# MAGIC       functions (UNHEX, xxd, base64) to obfuscate and execute arbitrary commands.
# MAGIC       Attackers embed hex- or base64-encoded payloads inside SQL or shell expressions
# MAGIC       to evade content-based controls. It does not see encoding or decoding done
# MAGIC       through a variable or across cells, where no single statement or command holds the payload.
# MAGIC     objective: 'Identify SQL or notebook commands that contain encoded payloads
# MAGIC       decoded at runtime — a classic command-injection obfuscation technique.
# MAGIC       Encoded commands are used to
# MAGIC       hide curl exfiltration, reverse shells, and credential harvesting from
# MAGIC       plain-text keyword detections. Maps to MITRE ATT&CK TA0005 - Defense Evasion
# MAGIC       - T1027 - Obfuscated Files or Information, and TA0002 - Execution
# MAGIC       - T1059 - Command and Scripting Interpreter. Review STATEMENT_TEXT for context
# MAGIC       before escalating.'
# MAGIC     taxonomy:
# MAGIC       - MITRE.TA0005.Defense_Evasion
# MAGIC       - MITRE.T1027.Obfuscated_Files_or_Information
# MAGIC       - MITRE.TA0002.Execution
# MAGIC       - MITRE.T1059.Command_and_Scripting_Interpreter
# MAGIC     fidelity: medium
# MAGIC     category: DETECTION
# MAGIC     benign_scenarios:
# MAGIC     - scenario: A data engineer who uses UNHEX to decode binary columns in a processing job.
# MAGIC       allowlist_hint: principal
# MAGIC     - scenario: A developer testing encoding functions in a notebook or SQL editor.
# MAGIC       allowlist_hint: principal
# MAGIC     - scenario: A data migration script that writes hex literals into SQL statements.
# MAGIC       allowlist_hint: principal
# MAGIC     severity: high
# MAGIC     consequence: code_execution
# MAGIC     platform:
# MAGIC     - databricks
# MAGIC dscc-tests:
# MAGIC   tests:
# MAGIC   - function: encoded_command_execution
# MAGIC     input:
# MAGIC       earliest: '2025-01-01'
# MAGIC       latest: '2025-02-25'
# MAGIC       target_user: null
# MAGIC     expect:
# MAGIC       count: '>0'
# MAGIC       schema: []
# MAGIC       data: null
# MAGIC     mocked_inputs:
# MAGIC     - table: system.query.history
# MAGIC       path: None
# MAGIC     - table: system.access.audit
# MAGIC       path: None
# MAGIC     required_columns:
# MAGIC     - START_TIME
# MAGIC     - SRC_USER
# MAGIC     - STATEMENT_TEXT
# MAGIC     - STATEMENT_ID
# MAGIC     - ENCODING_TECHNIQUE
# MAGIC     - SOURCE
# MAGIC ```

# COMMAND ----------

@detect(output=Output.asDataFrame)
def encoded_command_execution(earliest: str = None, latest: str = None, target_user: str = None):
    from pyspark.sql.functions import (col, current_timestamp, current_user, expr, to_timestamp,
                                       upper, lower, lit, when, coalesce)

    earliest = earliest or current_timestamp() - expr("INTERVAL 7 days")
    latest = latest or current_timestamp()

    # Any UNHEX( call: a hex literal (UNHEX('6375726c...')), a computed argument (UNHEX(CONCAT(...))) or a column or
    # variable. The detection's own SQL also contains UNHEX(; that self-match is excluded by the marker below, for the
    # identity running this function (current_user()) only: an attacker's command with the marker in a comment is
    # still a finding.
    unhex_call = r"""(?i)UNHEX\s*\("""
    # Commands that carry this detection's own text (its output column names) are its own runs when the invoking
    # identity (current_user()) wrote them.
    self_marker = "encoding_technique"

    # --- Source 1: SQL query history ---
    # Covers SQL cells, DBSQL warehouses, and SQL-via-API
    qh = spark.table("system.query.history")

    qh_filtered = qh.filter(
        (col("start_time").between(earliest, latest)) &
        ~((col("executed_by") == current_user()) & lower(col("statement_text")).contains(self_marker)) &
        (
            # UNHEX( call used to decode a payload inside SQL
            col("statement_text").rlike(unhex_call) |
            # xxd reverse-decode: hex bytes piped through xxd -r -p and executed
            (col("statement_text").contains("xxd") & col("statement_text").contains("-r")) |
            # base64 decode piped to a shell. Match -d / --decode on a word boundary so
            # trivial evasions like `base64 -d|bash` and `base64 -d<<<...` are still caught.
            (col("statement_text").contains("base64") &
             col("statement_text").rlike(r"(--decode|-d)\b")) |
            # printf hex decode: printf "%s" "<hex>" piped to a shell. Require the pipe-to-shell
            # (or xxd) that makes the payload *executable* — printf + a bare hex run co-occurs
            # innocently (stripped UUIDs, SHA hashes, statement ids) and is a large FP source.
            (col("statement_text").contains("printf") &
             col("statement_text").rlike(r"[0-9a-fA-F]{20,}") &
             (col("statement_text").contains("xxd") |
              col("statement_text").rlike(r"\|\s*(ba)?sh\b"))) |
            # secret() value encoded so result redaction does not apply
            upper(col("statement_text")).rlike(r"(BASE64|HEX|ENCODE|REVERSE)\s*\(\s*SECRET\s*\(")
        )
    )

    if target_user:
        qh_filtered = qh_filtered.filter(col("executed_as") == target_user)

    qh_result = qh_filtered.select(
        to_timestamp(col("start_time")).alias("START_TIME"),
        col("executed_as").alias("SRC_USER"),
        col("statement_text").alias("STATEMENT_TEXT"),
        col("statement_id").alias("STATEMENT_ID"),
        # First-match label for triage, NOT an exhaustive list: a statement that uses
        # more than one technique (e.g. both UNHEX( and base64) reports only the first
        # branch that matches, in the order below.
        when(upper(col("statement_text")).rlike(r"(BASE64|HEX|ENCODE|REVERSE)\s*\(\s*SECRET\s*\("),
             lit("secret encode (redaction bypass)"))
        .when(col("statement_text").rlike(unhex_call), lit("UNHEX"))
        .when(col("statement_text").contains("xxd") & col("statement_text").contains("-r"), lit("xxd decode"))
        .when(col("statement_text").contains("base64"), lit("base64 decode"))
        .when(col("statement_text").contains("printf"), lit("printf hex"))
        .otherwise(lit("encoded payload")).alias("ENCODING_TECHNIQUE"),
        lit("query_history").alias("SOURCE")
    )

    # --- Source 2: Audit log notebook/command events ---
    # Covers Python/Scala/R cells that embed shell commands via dbutils.fs or subprocess
    audit = spark.table("system.access.audit")

    # Command executions arrive under service_name "notebook", "jobs", and (via
    # submitCommand) as one-off submissions. On real workspaces "jobs" dwarfs "notebook"
    # by ~500x, and a scheduled job task is exactly where an encoded payload would live
    # (it also buys the attacker persistence and a schedule), so all three are in scope.
    # Command Execution API 1.2 calls arrive as data-plane-router / commandExecute with
    # the text in request_params.command (verbose audit logging on) -- a remote-execution
    # path that needs no notebook at all.
    cmd = coalesce(col("request_params.commandText"), col("request_params.command"))

    # Secret redaction bypass: notebook output redacts secret values, so an actor encodes
    # them first. Two shapes: an encoder applied directly to dbutils.secrets.get(...), or a
    # command that lists scopes/keys, reads them and encodes (bulk dump).
    secret_encode_direct = (
        r"(b(16|32|64|85)encode|a85encode|hexlify|codecs\.encode)\s*\(\s*dbutils\.secrets\.get(Bytes)?\("
        r"|dbutils\.secrets\.get(Bytes)?\([^)]*\)\s*(\.encode\([^)]*\))?\s*\.(hex|encode)\("
        r"|\.join\(\s*(list\()?\s*dbutils\.secrets\.get\("
        r"|for\s+\w+\s+in\s+dbutils\.secrets\.get\("
    )
    encoder = r"(b(16|32|64|85)encode|a85encode|hexlify|codecs\.encode|\.hex\(\))"
    secret_encode = (
        cmd.rlike(secret_encode_direct) |
        (cmd.contains("dbutils.secrets.list") & cmd.contains("dbutils.secrets.get") & cmd.rlike(encoder))
    )

    audit_filtered = audit.filter(
        (col("event_time").between(earliest, latest)) &
        (
            (col("service_name").isin("notebook", "jobs") &
             col("action_name").isin("runCommand", "submitCommand")) |
            ((col("service_name") == "data-plane-router") & (col("action_name") == "commandExecute"))
        ) &
        # The generated rule notebook and runtime library that the Lakewatch runner logs as its own runs. The audit
        # text is cut at 10,000 characters, so the marker is often cut off; their start and banner are not.
        ~((coalesce(col("user_identity.email"), lit("")) == current_user())
          & (lower(coalesce(cmd, lit(""))).contains(self_marker)
             | (coalesce(cmd, lit("")).startswith("# Databricks notebook source")
                & cmd.contains("Lakewatch V2 batch SQL rule notebook"))
             | coalesce(cmd, lit("")).rlike(r"^import json\s+import math\s+import re\s+import secrets\s+import threading"))) &
        (
            cmd.rlike(unhex_call) |
            (cmd.contains("xxd") & cmd.contains("-r")) |
            # base64 decode on a word boundary — catches `base64 -d|bash`, `base64 -d<<<...`
            (cmd.contains("base64") & cmd.rlike(r"(--decode|-d)\b")) |
            # printf hex decode piped to a shell (or xxd). Require the executable pipe to
            # avoid firing on printf + a bare hex run, which co-occurs innocently.
            (cmd.contains("printf") & cmd.rlike(r"[0-9a-fA-F]{20,}") &
             (cmd.contains("xxd") | cmd.rlike(r"\|\s*(ba)?sh\b"))) |
            secret_encode
        )
    )

    if target_user:
        audit_filtered = audit_filtered.filter(col("user_identity.email") == target_user)

    audit_result = audit_filtered.select(
        to_timestamp(col("event_time")).alias("START_TIME"),
        col("user_identity.email").alias("SRC_USER"),
        cmd.alias("STATEMENT_TEXT"),
        coalesce(col("request_params.commandId"), col("request_params.context_id")).alias("STATEMENT_ID"),
        # First-match label for triage, NOT exhaustive — see note on the query-history branch.
        when(secret_encode, lit("secret encode (redaction bypass)"))
        .when(cmd.rlike(unhex_call), lit("UNHEX"))
        .when(cmd.contains("xxd") & cmd.contains("-r"), lit("xxd decode"))
        .when(cmd.contains("base64"), lit("base64 decode"))
        .when(cmd.contains("printf"), lit("printf hex"))
        .otherwise(lit("encoded payload")).alias("ENCODING_TECHNIQUE"),
        when(col("action_name") == "commandExecute", lit("audit_log:command_execution_api"))
        .otherwise(lit("audit_log")).alias("SOURCE")
    )

    return qh_result.union(audit_result).orderBy(col("START_TIME").desc())

# COMMAND ----------

if __name__ == "__main__" or dbutils.widgets.get("earliest"):
    earliest, latest = get_time_range_from_widgets()
    display(encoded_command_execution(
        earliest=dbutils.widgets.get("earliest"),
        latest=dbutils.widgets.get("latest")
    ))
# COMMAND ----------
