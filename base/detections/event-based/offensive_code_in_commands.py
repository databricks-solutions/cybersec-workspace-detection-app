# Databricks notebook source
# MAGIC %run ../../../lib/common

# COMMAND ----------

# MAGIC %md
# MAGIC Generated from `lakewatch/rules/cwdf_offensive_code_in_commands.yaml` by `lakewatch/tools/build_family_assets.py`.
# MAGIC Do not edit: change the rule, then run the script. The Genie Agent function `detect_offensive_code_in_commands`
# MAGIC (`genie-agent/functions/05_attack_families.sql`) runs the same SQL.

# COMMAND ----------

# MAGIC %md
# MAGIC ```yaml
# MAGIC dscc:
# MAGIC   author: Arun Pamulapati - Databricks
# MAGIC   created: '2026-12-02T12:00:00'
# MAGIC   modified: '2026-12-02T12:00:00'
# MAGIC   uuid: 1302e26b-8d68-56d2-b44b-48dd90be4927
# MAGIC   content_type: detection
# MAGIC   detection:
# MAGIC     name: Offensive Code In Commands
# MAGIC     description: A submitted command or Python UDF definition steals cloud instance-metadata
# MAGIC       credentials, spawns a shell or socket, or encodes secrets to get past output redaction.
# MAGIC     objective: 'Offensive code on customer compute. The rule reads the text of Command Execution
# MAGIC       API calls (commandExecute, request_params.command), notebook and job commands (runCommand/submitCommand
# MAGIC       commandText, verbose audit logging only) and Unity Catalog Python UDF definitions (createFunction/updateFunction
# MAGIC       routine_definition), and reports code that reaches the instance metadata service for
# MAGIC       role credentials (169.254.169.254 .../security-credentials, metadata.google.internal,
# MAGIC       /metadata/identity/oauth2/token), opens a reverse-shell style socket or shell, or encodes
# MAGIC       a secret value (an encoder applied to dbutils.secrets.get, or a list-read-encode dump
# MAGIC       of scopes) to get past output redaction. Only a hash of the code is returned. False
# MAGIC       positives: platform engineering notebooks that test instance roles; a connectivity check
# MAGIC       with socket.connect (any socket.connect counts). subprocess on its own is not flagged.'
# MAGIC     taxonomy:
# MAGIC     - MITRE.T1552.Unsecured_Credentials
# MAGIC     - MITRE.T1059.Command_and_Scripting_Interpreter
# MAGIC     fidelity: high
# MAGIC     category: DETECTION
# MAGIC     false_positives: see objective
# MAGIC     severity: high
# MAGIC     platform:
# MAGIC     - databricks
# MAGIC dscc-tests:
# MAGIC   tests:
# MAGIC   - function: offensive_code_in_commands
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
def offensive_code_in_commands(earliest: str = None, latest: str = None):
    """cwdf_offensive_code_in_commands over [earliest, latest). History windows end before earliest, as in a Lakewatch run."""
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    earliest = earliest or (now - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    latest = latest or now.strftime("%Y-%m-%d %H:%M:%S")

    audit = spark.table("system.access.audit")

    query = r"""
        WITH c AS (
          SELECT a.event_time, CAST(a.workspace_id AS STRING) AS workspace_id, a.user_identity.email AS actor,
                 a.source_ip_address AS src_ip, a.service_name, a.action_name AS action,
                 coalesce(a.request_params['command'], a.request_params['commandText'],
                          get_json_object(a.request_params['function_info'], '$.routine_definition')) AS code
          FROM {audit} AS a
          WHERE (a.event_time >= CAST(:window_start AS TIMESTAMP) AND a.event_time < CAST(:window_end AS TIMESTAMP))
            AND (a.action_name IN ('commandExecute', 'runCommand', 'submitCommand')
                 OR (a.service_name = 'unityCatalog' AND a.action_name IN ('createFunction', 'updateFunction')))
        ),
        classified AS (
          SELECT *,
                 CASE WHEN code RLIKE '169[.]254[.]169[.]254|metadata[.]google[.]internal|latest/meta-data'
                           AND code RLIKE '(?i)security-credentials|identity/oauth2/token|service-accounts/.*/token'
                        THEN 'imds_credential'
                      WHEN code RLIKE '(?i)socket[.]connect|/dev/tcp/|nc\\s+-e|bash\\s+-i\\s*>|pty[.]spawn'
                        THEN 'reverse_shell'
                      -- an encoder applied to the secret itself, or a list-read-encode dump of scopes (a bare
                      -- co-occurrence of secrets.get and an encoder in one cell is common in normal jobs)
                      WHEN code RLIKE '(b(16|32|64|85)encode|a85encode|hexlify|codecs[.]encode)\\s*[(]\\s*dbutils[.]secrets[.]get(Bytes)?[(]|dbutils[.]secrets[.]get(Bytes)?[(][^)]*[)]\\s*([.]encode[(][^)]*[)])?\\s*[.](hex|encode)[(]|[.]join[(]\\s*(list[(])?\\s*dbutils[.]secrets[.]get[(]|for\\s+\\w+\\s+in\\s+dbutils[.]secrets[.]get[(]'
                           OR (code LIKE '%dbutils.secrets.list%' AND code LIKE '%dbutils.secrets.get%'
                               AND code RLIKE '(b(16|32|64|85)encode|a85encode|hexlify|codecs[.]encode|[.]hex[(][)])')
                        THEN 'secret_redaction_bypass'
                 END AS technique
          FROM c
          WHERE code IS NOT NULL
            -- The Lakewatch rule runner's own detection code (this rule, encoded_command_execution) is not
            -- offensive code. The marker counts only for the rules' run-as principal, so a comment can't hide code.
            AND NOT (coalesce(actor, '') = current_user()
                     AND (lower(code) LIKE '%secret_redaction_bypass%' OR lower(code) LIKE '%encoding_technique%'))
        ),
        findings AS (
          SELECT event_time, actor,
                 CASE WHEN actor RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$' THEN 'sp' ELSE 'user' END AS actor_kind,
                 src_ip, workspace_id, service_name, action, technique, sha2(code, 256) AS code_hash
          FROM classified
          WHERE technique IS NOT NULL
        )
        SELECT * FROM findings
    """
    return spark.sql(query, args={"window_start": earliest, "window_end": latest}, audit=audit)

# COMMAND ----------

if __name__ == "__main__" or dbutils.widgets.get("earliest"):
    earliest, latest = get_time_range_from_widgets()
    display(offensive_code_in_commands(
        earliest=dbutils.widgets.get("earliest"),
        latest=dbutils.widgets.get("latest")
    ))
# COMMAND ----------
