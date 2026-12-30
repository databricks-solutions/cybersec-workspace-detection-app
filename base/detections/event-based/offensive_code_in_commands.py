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
# MAGIC       /metadata/identity/oauth2/token), opens a reverse-shell style socket (a socket connected
# MAGIC       to an address together with a shell, subprocess or file-descriptor redirect in the same
# MAGIC       code), or encodes a secret value to get past output redaction: an encoder (base64, base32,
# MAGIC       base16, base85, hex) applied to dbutils.secrets.get, directly or through the variable
# MAGIC       it was read into, or the secret split into characters, or a list-read-encode dump of
# MAGIC       scopes. Plain .encode(''utf-8'') on a secret (HMAC signing, request auth) is not an
# MAGIC       encoder and is not flagged. Only a hash of the code is returned. Subprocess on its own,
# MAGIC       and a socket connect on its own (a connectivity check), are not flagged. The rule runner''s
# MAGIC       own runs (its generated notebook and runtime library, logged as commandText) are not
# MAGIC       reported; the same text from any other identity is.'
# MAGIC     taxonomy:
# MAGIC     - MITRE.T1552.Unsecured_Credentials
# MAGIC     - MITRE.T1059.Command_and_Scripting_Interpreter
# MAGIC     fidelity: high
# MAGIC     category: DETECTION
# MAGIC     benign_scenarios:
# MAGIC     - scenario: A platform engineering notebook that tests whether instance roles can reach
# MAGIC         the metadata service.
# MAGIC       allowlist_hint: principal
# MAGIC     - scenario: A diagnostic script that opens a socket and also runs a subprocess.
# MAGIC       allowlist_hint: principal
# MAGIC     - scenario: A client integration that base64-encodes a bare secret to build a basic-auth
# MAGIC         header.
# MAGIC       allowlist_hint: principal
# MAGIC     severity: high
# MAGIC     consequence: code_execution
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
                      -- a socket that connects to an address, in the same code as a shell, subprocess or file-descriptor
                      -- redirect (a socket connect on its own is a connectivity check), or a literal reverse-shell idiom
                      WHEN code RLIKE '(?i)/dev/tcp/|nc\\s+-e|bash\\s+-i\\s*>|pty[.]spawn'
                           OR (code RLIKE '(?i)\\bsocket[.]socket\\b|\\bsocket[.]create_connection\\b|\\bsocket[.]connect\\b|\\bconnect\\s*[(]\\s*[(]'
                               AND code RLIKE '(?i)\\bsubprocess\\b|\\bPopen\\b|\\bos[.](dup2|system|exec[a-z]*)\\b|/bin/(ba|z|da|k)?sh\\b')
                        THEN 'reverse_shell'
                      -- an encoder (base64, base32, base16, base85, hex) applied to the secret, directly or through the
                      -- variable it was read into; splitting the secret into characters (join, list, for-in) is the same.
                      -- Plain .encode('utf-8') (HMAC, request auth) is not an encoder. A list-read-encode dump of scopes
                      -- is kept (a bare co-occurrence of secrets.get and an encoder in one cell is common in normal jobs).
                      WHEN code RLIKE '(?:b(?:16|32|64|85)encode|a85encode|hexlify|codecs[.]encode)\\s*[(]\\s*dbutils[.]secrets[.]get(?:Bytes)?[(][^)]*[)](?:\\s*[.]encode[(][^)]*[)])?|dbutils[.]secrets[.]get(?:Bytes)?[(][^)]*[)](?:\\s*[.]encode[(][^)]*[)])?\\s*[.]hex[(]|[.]join[(]\\s*(?:list[(]|reversed[(]|sorted[(])?\\s*dbutils[.]secrets[.]get(?:Bytes)?[(]|\\blist[(]\\s*dbutils[.]secrets[.]get(?:Bytes)?[(]|for\\s+\\w+\\s+in\\s+dbutils[.]secrets[.]get(?:Bytes)?[(]'
                           OR code RLIKE '(?s)(\\w+)\\s*=\\s*dbutils[.]secrets[.]get(?:Bytes)?[(].*(?:(?:b(?:16|32|64|85)encode|a85encode|hexlify|codecs[.]encode|\\blist)\\s*[(]|[.]join[(]\\s*(?:list[(]|reversed[(]|sorted[(])?)\\s*(?:\\w+[.])*\\1\\b'
                           OR code RLIKE '(?s)(\\w+)\\s*=\\s*dbutils[.]secrets[.]get(?:Bytes)?[(].*for\\s+\\w+\\s+in\\s+(?:\\w+[.])*\\1\\s*[:)\\]]'
                           OR code RLIKE '(?s)(\\w+)\\s*=\\s*dbutils[.]secrets[.]get(?:Bytes)?[(].*(?:\\w+[.])*\\1\\b(?:\\s*[.]encode[(][^)]*[)])?\\s*[.]hex[(]'
                           OR (code LIKE '%dbutils.secrets.list%' AND code LIKE '%dbutils.secrets.get%'
                               AND code RLIKE '(b(16|32|64|85)encode|a85encode|hexlify|codecs[.]encode|[.]hex[(][)])')
                        THEN 'secret_redaction_bypass'
                 END AS technique
          FROM c
          WHERE code IS NOT NULL
            -- The Lakewatch rule runner's own runs are not offensive code: each hourly run logs a runCommand whose
            -- commandText is the generated rule notebook (banner) or the runtime library. The audit text is cut at
            -- 10,000 characters, so the rule text (and its self-skip markers) is often cut off; the runner's own
            -- runs are recognised by their start and banner instead. Scoped to the run-as principal, so a comment
            -- or the same text from anyone else still counts.
            AND NOT (coalesce(actor, '') = current_user()
                     AND (lower(code) LIKE '%secret_redaction_bypass%' OR lower(code) LIKE '%encoding_technique%'
                          OR (startswith(code, '# Databricks notebook source')
                              AND code LIKE '%Lakewatch V2 batch SQL rule notebook%')
                          OR code RLIKE '^import json\\s+import math\\s+import re\\s+import secrets\\s+import threading'))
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
