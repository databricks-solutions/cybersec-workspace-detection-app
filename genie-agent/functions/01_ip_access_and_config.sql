-- =============================================================================
-- Genie Agent Trusted Assets -- IP access lists + security configuration
-- =============================================================================
-- Ported from:
--   base/detections/event-based/configuration_changes_high_priority.py
--   base/detections/event-based/configuration_changes_account_level.py
--   base/detections/event-based/attempted_logon_from_denied_ip.py
--   base/detections/event-based/ingress_control_weakened.py
--
-- WHY SQL FUNCTIONS AND NOT THE NOTEBOOKS. A Genie Agent chooses between Trusted
-- Assets -- "parameterized example queries and SQL functions whose exact logic
-- has been verified" -- and cannot call a PySpark @detect function. The notebooks
-- stay as-is for scheduled/batch alerting; these are the interactive
-- investigation surface over the same logic. Keep both in step.
--
-- Every COMMENT ends with a "Use for:" list of real analyst phrasings. That text
-- is not decoration -- it is what Genie matches a question against.
--
-- ALL request_params KEYS BELOW WERE VERIFIED AGAINST LIVE AUDIT DATA
-- (a live workspace, 90-day window). Do not "tidy" them to the names
-- the REST API documentation uses -- the audit log does NOT use those names, and
-- a wrong key yields NULL rather than an error. See the note on
-- detect_ip_access_list_changes for the one that matters most.
--
--   createIpAccessList / updateIpAccessList / deleteIpAccessList
--                                   -> ipAccessListId, userId          (2 keys only)
--   accountIpAclsValidationFailed   -> sourceIpAddress, user
--   IpAccessDenied                  -> path, userId, user
--   workspaceConfEdit               -> workspaceConfKeys, workspaceConfValues
--   setSetting                      -> settingName, settingTypeName,
--                                      settingKeyName, settingValueForAudit,
--                                      settingKeyTypeName
--
-- INSTALL: use genie-agent/deploy/install.py, which qualifies and runs everything.
-- If pasting by hand, find-and-replace the placeholders FIRST:
--     ${CATALOG} -> your UC catalog     ${SCHEMA} -> security_detections
--
-- Do NOT rely on a leading `USE CATALOG` instead. A bare `CREATE FUNCTION x`
-- lands in whatever catalog the session defaults to -- often hive_metastore --
-- and a function there cannot reference the Unity Catalog table
-- system.access.audit. It fails with UC_COMMAND_NOT_SUPPORTED, which does not
-- mention the session catalog, so the cause is not obvious from the error.
-- =============================================================================

-- -----------------------------------------------------------------------------
-- IP access list changes.
--
-- READ THIS BEFORE PROMISING A CUSTOMER A "CONFIG DIFF".
--
-- The audit log does NOT record the CIDR values for these events. Verified over
-- all 54 IP-ACL mutations in a live 90-day window: request_params contains
-- EXACTLY TWO keys -- ipAccessListId and userId -- and response.result is NULL
-- on every row. There is no ipAddresses, no ip_addresses, no label, no
-- list_type, and no before/after payload anywhere in the event.
--
-- So a before/after CIDR diff CANNOT be reconstructed from system.access.audit.
-- An earlier draft of this function did LAG(request_params['ip_addresses']) and
-- would have returned NULL for every value -- a function that looks like it
-- works and silently answers nothing, which during an investigation reads as
-- "no changes were made". That is the single most dangerous outcome here, which
-- is why this is called out at the top rather than buried.
--
-- WHAT YOU CAN ANSWER: which list changed (id), who changed it, when, from what
-- IP, with which client, and whether it succeeded. That is a CHANGELOG, and it
-- is enough to scope an incident and to identify the actor.
--
-- TO GET THE ACTUAL CIDRs you need the current state from the REST API
-- (GET /api/2.0/ip-access-lists, or account-level
-- /api/2.0/accounts/{id}/ip-access-lists) correlated to these ids. Point-in-time
-- historical values are not recoverable from audit data at all -- if a customer
-- needs them, capture list state on a schedule going forward.
--
-- SCOPE: filter on service_name, NOT audit_level. Verified live -- every IP-ACL
-- mutation is service_name='accounts' with audit_level='WORKSPACE_LEVEL', even
-- though IP ACLs also exist at account scope. Filtering
-- audit_level='ACCOUNT_LEVEL' here returns zero rows.
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ${CATALOG}.${SCHEMA}.detect_ip_access_list_changes(
  start_time TIMESTAMP COMMENT 'Start of the search window (inclusive)',
  end_time   TIMESTAMP COMMENT 'End of the search window (inclusive)'
)
RETURNS TABLE (
  event_time       TIMESTAMP COMMENT 'When the change was made (UTC)',
  action           STRING    COMMENT 'createIpAccessList / updateIpAccessList / deleteIpAccessList',
  status           STRING    COMMENT 'Success or Failure',
  actor            STRING    COMMENT 'Email of the identity that made the change',
  source_ip        STRING    COMMENT 'IP the change request came FROM',
  user_agent       STRING    COMMENT 'Client used (browser, terraform, CLI, SDK)',
  workspace_id     STRING    COMMENT 'Workspace whose list was changed',
  ip_access_list_id STRING   COMMENT 'Id of the list changed. Resolve to CIDRs via the REST API; the audit log does not carry them',
  change_seq       INT       COMMENT 'Nth change to this list in the window, oldest = 1',
  severity         STRING    COMMENT 'Triage hint: deletions rank above modifications',
  request_params   MAP<STRING, STRING> COMMENT 'Raw payload (only ipAccessListId + userId exist)'
)
COMMENT 'IP access list creations, updates and deletions: which list, who, when, from where, with what client. MITRE T1484 Domain or Tenant Policy Modification. IMPORTANT: the audit log does NOT contain the CIDR/IP values for these events, so a before/after IP diff cannot be produced from audit data -- report the changelog and resolve ip_access_list_id against the IP Access Lists REST API for current CIDRs. Use for: who changed the IP allow list, IP access list history, was our allow list modified, who deleted an IP access list, IP allowlist changelog, network access control changes, allow list audit trail.'
RETURN
  SELECT
    a.event_time,
    a.action_name,
    CASE WHEN a.response.status_code = 200 THEN 'Success' ELSE 'Failure' END,
    a.user_identity.email,
    a.source_ip_address,
    a.user_agent,
    CAST(a.workspace_id AS STRING),
    a.request_params['ipAccessListId'],
    CAST(ROW_NUMBER() OVER (
      PARTITION BY a.request_params['ipAccessListId'] ORDER BY a.event_time
    ) AS INT),
    CASE
      WHEN a.action_name = 'deleteIpAccessList' THEN 'HIGH - IP access list deleted'
      ELSE 'MEDIUM - IP access list modified'
    END,
    a.request_params
  FROM system.access.audit AS a
  WHERE a.service_name = 'accounts'
    AND a.action_name IN ('createIpAccessList', 'updateIpAccessList', 'deleteIpAccessList')
    AND a.event_time BETWEEN start_time AND end_time;

-- -----------------------------------------------------------------------------
-- Account-level IP ACL validation failures.
--
-- Covered by NO notebook in base/detections/. Found while investigating live
-- data, where it was the highest-volume IP-ACL action by an order of magnitude
-- (447 events vs 54 successful mutations in the same 90 days).
--
-- Unlike the mutation events, this one DOES carry the offending IP, in
-- request_params['sourceIpAddress'] -- distinct from the top-level
-- source_ip_address column, which is where the REQUEST came from. Both are
-- returned because they answer different questions.
--
-- Benign cause: a client connecting from an IP outside the configured account
-- ACL. Adversarial cause: probing from many IPs to find one that passes. Volume
-- and IP spread separate the two.
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ${CATALOG}.${SCHEMA}.detect_ip_acl_validation_failures(
  start_time TIMESTAMP COMMENT 'Start of the search window (inclusive)',
  end_time   TIMESTAMP COMMENT 'End of the search window (inclusive)'
)
RETURNS TABLE (
  event_time      TIMESTAMP COMMENT 'When validation failed (UTC)',
  audit_level     STRING    COMMENT 'ACCOUNT_LEVEL for these events',
  actor           STRING    COMMENT 'Identity whose access was rejected',
  rejected_ip     STRING    COMMENT 'The IP that failed the account ACL check',
  request_ip      STRING    COMMENT 'Top-level source_ip_address of the request',
  user_agent      STRING    COMMENT 'Client used',
  attempts        BIGINT    COMMENT 'Failures for this identity+IP pair in the window'
)
COMMENT 'Account-level IP ACL validation failures (accountIpAclsValidationFailed), aggregated per identity and rejected IP. Carries the offending IP, unlike the ACL mutation events. Many distinct IPs from one identity can indicate probing for an allowed range; a single repeated IP is usually a user outside the corporate network. Use for: failed IP access list checks, rejected IP addresses, who was blocked by the account IP ACL, IP ACL validation errors, accountIpAclsValidationFailed, access blocked by IP policy.'
RETURN
  SELECT
    MAX(a.event_time),
    MAX(a.audit_level),
    COALESCE(a.user_identity.email, a.request_params['user']),
    a.request_params['sourceIpAddress'],
    MAX(a.source_ip_address),
    MAX(a.user_agent),
    COUNT(*)
  FROM system.access.audit AS a
  WHERE a.action_name = 'accountIpAclsValidationFailed'
    AND a.event_time BETWEEN start_time AND end_time
  GROUP BY COALESCE(a.user_identity.email, a.request_params['user']),
           a.request_params['sourceIpAddress'];

-- -----------------------------------------------------------------------------
-- High-priority security configuration changes.
-- Port of configuration_changes_high_priority.py -- same event families, same
-- severity ladder. workspaceConfEdit's keys (workspaceConfKeys /
-- workspaceConfValues) were verified live and match the notebook.
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ${CATALOG}.${SCHEMA}.detect_config_changes_high_priority(
  start_time TIMESTAMP COMMENT 'Start of the search window (inclusive)',
  end_time   TIMESTAMP COMMENT 'End of the search window (inclusive)'
)
RETURNS TABLE (
  event_time     TIMESTAMP COMMENT 'When the change was made (UTC)',
  action         STRING    COMMENT 'Audit action name',
  status         STRING    COMMENT 'Success or Failure',
  actor          STRING    COMMENT 'Identity that made the change',
  config_change  STRING    COMMENT 'Which setting changed, and to what',
  severity       STRING    COMMENT 'CRITICAL / HIGH / MEDIUM triage hint',
  audit_level    STRING    COMMENT 'ACCOUNT_LEVEL or WORKSPACE_LEVEL',
  source_ip      STRING    COMMENT 'IP the change came from',
  user_agent     STRING    COMMENT 'Client used',
  request_params MAP<STRING, STRING> COMMENT 'Raw payload, for evidence'
)
COMMENT 'Security-weakening configuration changes: verbose audit logging disabled, IP access lists turned off or modified, Databricks employee access window changes and maximum token lifetime changes. A single workspaceConfEdit can change several settings at once (comma-joined keys and values in matching positions); every setting in the request is examined, so a security setting bundled with another change is still caught. MITRE T1484, T1562. Audit logging disabled and IP access lists disabled rank CRITICAL: the first blinds every other detection, the second removes the network control for the whole workspace. Use for: what security settings changed, show me configuration changes, did anyone disable audit logging, were IP access lists turned off, security posture changes, config changelog, who changed workspace settings, evasion activity, verbose audit logging.'
RETURN
  SELECT
    a.event_time,
    a.action_name,
    CASE WHEN a.response.status_code = 200 THEN 'Success' ELSE 'Failure' END,
    a.user_identity.email,
    CASE
      WHEN a.action_name = 'workspaceConfEdit' THEN concat_ws(', ', transform(
        filter(transform(split(COALESCE(a.request_params['workspaceConfKeys'], ''), ','), (k, i) -> named_struct('key', trim(k), 'value', CASE WHEN size(split(COALESCE(a.request_params['workspaceConfKeys'], ''), ',')) = size(split(COALESCE(a.request_params['workspaceConfValues'], ''), ',')) THEN trim(try_element_at(split(COALESCE(a.request_params['workspaceConfValues'], ''), ','), i + 1)) END)), c -> c.key IN ('enableVerboseAuditLogs', 'enableIpAccessLists', 'customerApprovedWSLoginExpirationTime', 'maxTokenLifetimeDays')),
        c -> concat(c.key, ': ', coalesce(c.value, 'N/A'))))
      WHEN a.action_name IN ('createIpAccessList', 'updateIpAccessList', 'deleteIpAccessList')
        THEN CONCAT('IP Access List ', a.action_name, ' (id ',
                    COALESCE(a.request_params['ipAccessListId'], 'unknown'), ')')
      ELSE 'Unknown Configuration'
    END,
    CASE
      WHEN a.action_name = 'workspaceConfEdit'
       AND (exists(transform(split(COALESCE(a.request_params['workspaceConfKeys'], ''), ','), (k, i) -> named_struct('key', trim(k), 'value', CASE WHEN size(split(COALESCE(a.request_params['workspaceConfKeys'], ''), ',')) = size(split(COALESCE(a.request_params['workspaceConfValues'], ''), ',')) THEN trim(try_element_at(split(COALESCE(a.request_params['workspaceConfValues'], ''), ','), i + 1)) END)), c -> c.key IN ('enableVerboseAuditLogs', 'enableIpAccessLists') AND lower(c.value) = 'false')
           -- Counts differ (a value holds a comma): the pairing is unknown, so a standalone false counts as disabled
           OR (size(split(COALESCE(a.request_params['workspaceConfKeys'], ''), ',')) <> size(split(COALESCE(a.request_params['workspaceConfValues'], ''), ','))
               AND exists(split(COALESCE(a.request_params['workspaceConfKeys'], ''), ','), k -> trim(k) IN ('enableVerboseAuditLogs', 'enableIpAccessLists'))
               AND lower(COALESCE(a.request_params['workspaceConfValues'], '')) RLIKE '(^|,) *false *(,|$)'))
        THEN 'CRITICAL - Audit Logging or IP Access Lists Disabled'
      WHEN a.action_name = 'deleteIpAccessList' THEN 'HIGH - IP Access List Deleted'
      WHEN a.action_name IN ('createIpAccessList', 'updateIpAccessList')
        THEN 'MEDIUM - IP Access List Modified'
      WHEN a.action_name = 'workspaceConfEdit'
       AND exists(transform(split(COALESCE(a.request_params['workspaceConfKeys'], ''), ','), (k, i) -> named_struct('key', trim(k), 'value', CASE WHEN size(split(COALESCE(a.request_params['workspaceConfKeys'], ''), ',')) = size(split(COALESCE(a.request_params['workspaceConfValues'], ''), ',')) THEN trim(try_element_at(split(COALESCE(a.request_params['workspaceConfValues'], ''), ','), i + 1)) END)), c -> c.key = 'customerApprovedWSLoginExpirationTime')
        THEN 'MEDIUM - Change to Databricks Employee Access Config'
      WHEN a.action_name = 'workspaceConfEdit'
       AND exists(transform(split(COALESCE(a.request_params['workspaceConfKeys'], ''), ','), (k, i) -> named_struct('key', trim(k), 'value', CASE WHEN size(split(COALESCE(a.request_params['workspaceConfKeys'], ''), ',')) = size(split(COALESCE(a.request_params['workspaceConfValues'], ''), ',')) THEN trim(try_element_at(split(COALESCE(a.request_params['workspaceConfValues'], ''), ','), i + 1)) END)), c -> c.key = 'maxTokenLifetimeDays')
        THEN 'MEDIUM - Maximum Token Lifetime Changed'
      ELSE 'MEDIUM - Configuration Change'
    END,
    a.audit_level,
    a.source_ip_address,
    a.user_agent,
    a.request_params
  FROM system.access.audit AS a
  WHERE a.event_time BETWEEN start_time AND end_time
    AND (
      a.action_name IN ('createIpAccessList', 'updateIpAccessList', 'deleteIpAccessList')
      OR (a.action_name = 'workspaceConfEdit'
          AND exists(transform(split(COALESCE(a.request_params['workspaceConfKeys'], ''), ','), (k, i) -> named_struct('key', trim(k), 'value', CASE WHEN size(split(COALESCE(a.request_params['workspaceConfKeys'], ''), ',')) = size(split(COALESCE(a.request_params['workspaceConfValues'], ''), ',')) THEN trim(try_element_at(split(COALESCE(a.request_params['workspaceConfValues'], ''), ','), i + 1)) END)), c -> c.key IN ('enableVerboseAuditLogs', 'enableIpAccessLists', 'customerApprovedWSLoginExpirationTime', 'maxTokenLifetimeDays')))
    );

-- -----------------------------------------------------------------------------
-- Account-level settings changes (setSetting and deleteSetting).
--
-- Port of configuration_changes_account_level.py. That notebook selects
-- request_params wholesale; the real keys are settingName, settingTypeName,
-- settingKeyName, settingValueForAudit and settingKeyTypeName (verified live),
-- so they are projected as named columns here -- Genie renders a named column
-- far better than a caller having to know a map key.
--
-- settingValueForAudit is the platform's own audit-safe rendering of the new
-- value. It is the closest thing to a "new value" that audit data provides for
-- settings, and unlike the IP-ACL events it IS populated.
--
-- audit_level='ACCOUNT_LEVEL' is a deliberate filter here and the ONE place it
-- is correct: setSetting is genuinely emitted at both scopes (verified: 8
-- ACCOUNT_LEVEL vs 25 WORKSPACE_LEVEL in 90 days) and this function is the
-- account-scope one.
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ${CATALOG}.${SCHEMA}.detect_config_changes_account_level(
  start_time TIMESTAMP COMMENT 'Start of the search window (inclusive)',
  end_time   TIMESTAMP COMMENT 'End of the search window (inclusive)'
)
RETURNS TABLE (
  event_time     TIMESTAMP COMMENT 'When the change was made (UTC)',
  service_name   STRING    COMMENT 'Emitting service',
  action         STRING    COMMENT 'setSetting or deleteSetting',
  severity       STRING    COMMENT 'High for account IP access list / network policy settings, else Informational',
  setting_name   STRING    COMMENT 'Which setting was changed',
  setting_key    STRING    COMMENT 'Key within that setting',
  new_value      STRING    COMMENT 'Audit-safe rendering of the new value',
  setting_type   STRING    COMMENT 'Setting type name',
  actor          STRING    COMMENT 'Identity that made the change',
  source_ip      STRING    COMMENT 'IP the change came from',
  user_agent     STRING    COMMENT 'Client used',
  request_params MAP<STRING, STRING> COMMENT 'Raw payload, for evidence'
)
COMMENT 'Account-level setting changes and deletions (setSetting and deleteSetting at ACCOUNT_LEVEL), including the audit-safe new value. These apply across every workspace in the account, so blast radius is account-wide. severity is High for account IP access list and network policy settings (acct_ip_acl_rule, acct_ip_acl_enable, network_policy, network_policy_binding): deleting or loosening them removes network controls everywhere. Use for: account level configuration changes, account settings modified or deleted, what changed at the account level, setSetting, deleteSetting, account IP access list rule deleted, network policy changed, account-wide config changes, who changed an account setting.'
RETURN
  SELECT
    a.event_time,
    a.service_name,
    a.action_name,
    CASE WHEN a.request_params['settingTypeName'] IN ('acct_ip_acl_rule', 'acct_ip_acl_enable', 'network_policy', 'network_policy_binding') THEN 'High' ELSE 'Informational' END,
    a.request_params['settingName'],
    a.request_params['settingKeyName'],
    a.request_params['settingValueForAudit'],
    a.request_params['settingTypeName'],
    a.user_identity.email,
    a.source_ip_address,
    a.user_agent,
    a.request_params
  FROM system.access.audit AS a
  WHERE a.audit_level = 'ACCOUNT_LEVEL'
    AND a.action_name IN ('setSetting', 'deleteSetting')
    AND a.event_time BETWEEN start_time AND end_time;

-- -----------------------------------------------------------------------------
-- Login attempts blocked by an IP access list.
-- Port of attempted_logon_from_denied_ip.py.
--
-- request_params carries path, userId and user (verified live) -- 'path' is the
-- endpoint that was blocked, which is useful triage: an API path versus a login
-- page distinguishes automation from a person.
--
-- Investigative pairing: if an allow list was WIDENED, denials against it should
-- DROP at that timestamp. Run either side of a detect_ip_access_list_changes hit
-- to confirm when a change actually took effect -- and since the audit log has no
-- CIDR values, this is one of the few ways to see the EFFECT of the change.
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ${CATALOG}.${SCHEMA}.detect_denied_ip_logon_attempts(
  start_time TIMESTAMP COMMENT 'Start of the search window (inclusive)',
  end_time   TIMESTAMP COMMENT 'End of the search window (inclusive)'
)
RETURNS TABLE (
  last_seen    TIMESTAMP COMMENT 'Most recent denial for this identity+IP (UTC)',
  first_seen   TIMESTAMP COMMENT 'First denial for this identity+IP (UTC)',
  actor        STRING    COMMENT 'Identity that was blocked',
  source_ip    STRING    COMMENT 'Blocked source IP',
  attempts     BIGINT    COMMENT 'Denials for this identity+IP in the window',
  paths        STRING    COMMENT 'Distinct endpoints that were blocked',
  user_agent   STRING    COMMENT 'Client used',
  workspace_id STRING    COMMENT 'Workspace that rejected the attempt'
)
COMMENT 'Login and API attempts rejected by IP access lists (IpAccessDenied), aggregated per identity and source IP with the blocked endpoints. Use for: blocked login attempts, denied IP addresses, who was blocked by the allow list, access denied events, attempts from unauthorized IPs, brute force from blocked IPs, IpAccessDenied.'
RETURN
  SELECT
    MAX(a.event_time),
    MIN(a.event_time),
    COALESCE(a.user_identity.email, a.request_params['user']),
    a.source_ip_address,
    COUNT(*),
    CONCAT_WS(', ', COLLECT_SET(a.request_params['path'])),
    MAX(a.user_agent),
    CAST(MAX(a.workspace_id) AS STRING)
  FROM system.access.audit AS a
  WHERE a.action_name = 'IpAccessDenied'
    AND a.event_time BETWEEN start_time AND end_time
  GROUP BY COALESCE(a.user_identity.email, a.request_params['user']),
           a.source_ip_address;

-- -----------------------------------------------------------------------------
-- Front-end ingress protection weakened.
-- Port of ingress_control_weakened.py.
--
-- The audit log records THAT a context-based ingress (network) policy or an IP
-- access list changed, never its rules: updateNetworkPolicy carries the policy
-- (id and settings, no CIDRs), and the IP access list events carry ipAccessListId
-- and userId only. A policy opened to 0.0.0.0/0 looks like any other update. So
-- this function reports three things:
--   1. a control removed or switched off: deleteNetworkPolicy,
--      updateWorkspaceNetworkOption to default-policy, deleteIpAccessList,
--      acct_ip_acl_enable set to false, enableIpAccessLists set to false, or a
--      legacy ingress setting deleted (always reported)
--   2. any other change that can open access (policy created or updated,
--      workspace rebound, IP access list created or updated) by a principal with
--      no ingress change before it (90-day history), or from a public IP the
--      principal had not used before (30-day history)
--   3. the EFFECT of a change: a source that system.access.inbound_network DENIED
--      in the 7 days before a change in the same account and that, within 24 hours
--      after it, succeeds against the same workspace (same identity when the denial
--      names one) with no further denial, or turns into DRY_RUN_DENIAL
--      (enforcement moved to dry run)
-- Arm 3 needs SELECT on system.access.inbound_network. Switching a control ON
-- (acct_ip_acl_enable true, enableIpAccessLists true) is never reported.
--
-- Investigative pairing: resolve the policy id against the network policies API
-- (Account console > Security > Networking) to see its CURRENT rules, and run
-- detect_ip_access_list_changes and detect_denied_ip_logon_attempts either side
-- of a hit.
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ${CATALOG}.${SCHEMA}.detect_ingress_control_weakened(
  start_time TIMESTAMP COMMENT 'Start of the search window (inclusive)',
  end_time   TIMESTAMP COMMENT 'End of the search window (inclusive)'
)
RETURNS TABLE (
  event_time       TIMESTAMP COMMENT 'The change (arms 1 and 2) or the latest request after it (arm 3)',
  actor            STRING    COMMENT 'Identity that made the change',
  actor_kind       STRING    COMMENT 'sp (service principal application id) or user',
  source_ip        STRING    COMMENT 'IP the change came from',
  user_agent       STRING    COMMENT 'Client used for the change',
  workspace_id     STRING    COMMENT 'Workspace of the change, or of the requests after it (arm 3)',
  action           STRING    COMMENT 'Audit action of the change',
  change_kind      STRING    COMMENT 'What changed, for example network_policy_deleted or account_ip_access_list_disabled',
  target           STRING    COMMENT 'Network policy id, IP access list id, setting name or workspace binding',
  reason           STRING    COMMENT 'control_removed_or_disabled, first_ingress_change_by_principal, ingress_change_from_new_ip, denied_source_now_allowed or enforcement_moved_to_dry_run',
  denied_source_ip STRING    COMMENT 'Arm 3: the source the policy was denying before the change',
  change_time      TIMESTAMP COMMENT 'When the change was made',
  prior_denials    BIGINT    COMMENT 'Arm 3: denials of denied_source_ip in the 7 days before the change',
  requests_after   BIGINT    COMMENT 'Arm 3: successful requests, or dry-run denials, from it after the change'
)
COMMENT 'Front-end ingress protection weakened: a context-based ingress (network) policy deleted, a workspace rebound to the default policy, an account or workspace IP access list deleted or switched off, an ingress control changed by a principal or from a public IP with no such history, or a source the policy was denying that gets in (or moves to dry-run denials) right after a change. The audit log does not record policy rules or CIDRs, so check the current policy for an allow rule covering all IP ranges. Needs system.access.inbound_network for the denied-source arm. MITRE T1562.007, T1098. Use for: who disabled context-based ingress, was CBI turned off, network policy deleted, network policy opened to all IPs, 0.0.0.0/0 added, IP access list disabled, ingress policy weakened, front-end network protection removed, who changed the network policy, did a blocked IP get in after a policy change, enforcement switched to dry run.'
RETURN
  WITH ingress AS (
    SELECT a.event_time AS event_time, a.account_id AS account_id, CAST(a.workspace_id AS STRING) AS workspace_id,
           a.user_identity.email AS actor, a.source_ip_address AS src_ip, a.user_agent AS user_agent,
           a.action_name AS action,
           CASE
             WHEN a.action_name = 'deleteNetworkPolicy' THEN 'network_policy_deleted'
             WHEN a.action_name = 'updateWorkspaceNetworkOption'
                  AND get_json_object(a.request_params['workspace_network_option'], '$.network_policy_id') = 'default-policy'
               THEN 'workspace_rebound_to_default_policy'
             WHEN a.action_name = 'updateWorkspaceNetworkOption' THEN 'workspace_rebound'
             WHEN a.action_name = 'updateNetworkPolicy' THEN 'network_policy_updated'
             WHEN a.action_name = 'createNetworkPolicy' THEN 'network_policy_created'
             WHEN a.action_name = 'setSetting' AND a.request_params['settingTypeName'] = 'acct_ip_acl_enable'
               THEN CASE WHEN lower(trim(coalesce(a.request_params['settingValueForAudit'], ''))) = 'false'
                         THEN 'account_ip_access_list_disabled' ELSE 'account_ip_access_list_enabled' END
             WHEN a.action_name = 'deleteSetting' THEN 'legacy_ingress_setting_deleted'
             WHEN a.action_name = 'setSetting' THEN 'legacy_ingress_setting_changed'
             WHEN a.action_name = 'deleteIpAccessList' THEN 'ip_access_list_deleted'
             WHEN a.action_name IN ('createIpAccessList', 'updateIpAccessList', 'replaceIpAccessList')
               THEN 'ip_access_list_changed'
             -- workspaceConfEdit bundles keys and values as comma-joined lists. Pair them by position when the counts
             -- match. When they do not (a value holds a comma) the pairing is unknown, so a standalone false in the
             -- values counts as disabled: the conservative reading, never 'changed' (which the weakening filter drops).
             WHEN a.action_name = 'workspaceConfEdit'
              AND coalesce(a.request_params['workspaceConfKeys'], '') LIKE '%enableIpAccessLists%'
              AND (
                (size(split(coalesce(a.request_params['workspaceConfKeys'], ''), ','))
                   = size(split(coalesce(a.request_params['workspaceConfValues'], ''), ','))
                 AND exists(sequence(0, size(split(coalesce(a.request_params['workspaceConfKeys'], ''), ',')) - 1),
                            i -> trim(split(a.request_params['workspaceConfKeys'], ',')[i]) = 'enableIpAccessLists'
                                 AND lower(trim(split(a.request_params['workspaceConfValues'], ',')[i])) = 'false'))
                OR (size(split(coalesce(a.request_params['workspaceConfKeys'], ''), ','))
                      <> size(split(coalesce(a.request_params['workspaceConfValues'], ''), ','))
                    AND lower(coalesce(a.request_params['workspaceConfValues'], '')) RLIKE '(^|,) *false *(,|$)'))
               THEN 'workspace_ip_access_lists_disabled'
             ELSE 'workspace_ip_access_lists_changed'
           END AS change_kind,
           coalesce(a.request_params['network_policy_id'],
                    get_json_object(a.request_params['network_policy'], '$.network_policy_id'),
                    CASE WHEN a.action_name = 'updateWorkspaceNetworkOption'
                         THEN concat(coalesce(a.request_params['workspace_id'], ''), ' -> ',
                                     coalesce(get_json_object(a.request_params['workspace_network_option'], '$.network_policy_id'), '')) END,
                    a.request_params['ipAccessListId'], a.request_params['settingTypeName'],
                    CAST(a.workspace_id AS STRING)) AS target
    FROM system.access.audit AS a
    WHERE a.event_time >= start_time - INTERVAL 90 DAYS AND a.event_time <= end_time
      AND a.response.status_code = 200
      AND ((a.service_name = 'accountsManager'
            AND a.action_name IN ('createNetworkPolicy', 'updateNetworkPolicy', 'deleteNetworkPolicy',
                                  'updateWorkspaceNetworkOption'))
           OR (a.action_name IN ('setSetting', 'deleteSetting')
               AND a.request_params['settingTypeName'] IN ('acct_ip_acl_enable', 'acct_ip_acl_rule',
                                                            'network_policy', 'network_policy_binding'))
           OR a.action_name IN ('createIpAccessList', 'updateIpAccessList', 'replaceIpAccessList', 'deleteIpAccessList')
           OR (a.action_name = 'workspaceConfEdit'
               AND coalesce(a.request_params['workspaceConfKeys'], '') LIKE '%enableIpAccessLists%'))
  ),
  weakening AS (
    -- Changes that can open access (switching a control on cannot)
    SELECT * FROM ingress
    WHERE change_kind NOT IN ('account_ip_access_list_enabled', 'workspace_ip_access_lists_changed')
  ),
  in_window AS (
    SELECT w.*,
           CASE WHEN w.actor RLIKE '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                THEN 'sp' ELSE 'user' END AS actor_kind,
           w.change_kind IN ('network_policy_deleted', 'workspace_rebound_to_default_policy',
                             'account_ip_access_list_disabled', 'legacy_ingress_setting_deleted',
                             'ip_access_list_deleted', 'workspace_ip_access_lists_disabled') AS removed
    FROM weakening AS w
    WHERE w.event_time BETWEEN start_time AND end_time
  ),
  changers AS (
    -- First ingress change per principal; a change is a first one when nothing came more than 2 hours before it
    SELECT i.actor, min(i.event_time) AS first_change FROM ingress AS i GROUP BY i.actor
  ),
  actor_ips AS (
    SELECT h.user_identity.email AS actor, h.source_ip_address AS src_ip, min(h.event_time) AS first_seen
    FROM system.access.audit AS h
    WHERE h.event_time >= start_time - INTERVAL 30 DAYS AND h.event_time <= end_time
      AND h.user_identity.email IN (SELECT actor FROM in_window)
    GROUP BY h.user_identity.email, h.source_ip_address
  ),
  arm_change AS (
    SELECT w.event_time AS event_time, w.actor AS actor, w.actor_kind AS actor_kind, w.src_ip AS source_ip,
           w.user_agent AS user_agent, w.workspace_id AS workspace_id, w.action AS action,
           w.change_kind AS change_kind, w.target AS target,
           CASE WHEN w.removed THEN 'control_removed_or_disabled'
                WHEN c.first_change IS NULL OR c.first_change >= w.event_time - INTERVAL 2 HOURS
                  THEN 'first_ingress_change_by_principal'
                ELSE 'ingress_change_from_new_ip' END AS reason,
           CAST(NULL AS STRING) AS denied_source_ip, w.event_time AS change_time,
           CAST(NULL AS BIGINT) AS prior_denials, CAST(NULL AS BIGINT) AS requests_after
    FROM in_window AS w
    LEFT JOIN changers AS c ON c.actor = w.actor
    LEFT JOIN actor_ips AS p ON p.actor = w.actor AND p.src_ip = w.src_ip
                            AND p.first_seen < w.event_time - INTERVAL 2 HOURS
    WHERE w.removed
       OR c.first_change IS NULL OR c.first_change >= w.event_time - INTERVAL 2 HOURS
       OR (p.actor IS NULL AND w.src_ip IS NOT NULL
           AND NOT w.src_ip RLIKE '^(10[.]|192[.]168[.]|172[.](1[6-9]|2[0-9]|3[01])[.]|100[.](6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])[.]|127[.])')
  ),
  recent_changes AS (
    -- Changes up to 24 hours before the window, so arm 3 sees their effect inside it
    SELECT * FROM weakening
    WHERE event_time >= start_time - INTERVAL 25 HOURS AND event_time <= end_time
  ),
  net AS (
    SELECT n.account_id, n.workspace_id, n.source.ip AS ip, n.authenticated_as AS ident, n.event_time, n.policy_outcome
    FROM system.access.inbound_network AS n
    WHERE n.event_time >= start_time - INTERVAL 9 DAYS AND n.event_time <= end_time
      AND n.policy_outcome IN ('DENIED', 'DRY_RUN_DENIAL')
  ),
  denied_before AS (
    SELECT c.event_time AS change_time, c.actor, c.src_ip, c.user_agent, c.action, c.change_kind, c.target,
           d.workspace_id, d.ip, d.ident, count(*) AS prior_denials
    FROM recent_changes AS c
    JOIN net AS d ON d.account_id = c.account_id AND d.policy_outcome = 'DENIED'
                 AND d.event_time >= c.event_time - INTERVAL 7 DAYS AND d.event_time < c.event_time
    GROUP BY ALL
  ),
  now_allowed AS (
    SELECT max(s.event_time) AS event_time, b.actor, b.src_ip, b.user_agent, b.workspace_id, b.action,
           b.change_kind, b.target, 'denied_source_now_allowed' AS reason, b.ip AS denied_source_ip, b.change_time,
           max(b.prior_denials) AS prior_denials, count(*) AS requests_after
    FROM denied_before AS b
    JOIN system.access.audit AS s ON CAST(s.workspace_id AS STRING) = b.workspace_id AND s.source_ip_address = b.ip
         AND s.event_time BETWEEN start_time AND end_time AND s.event_time > b.change_time
         AND s.event_time < b.change_time + INTERVAL 24 HOURS AND s.response.status_code = 200
         AND (b.ident IS NULL OR b.ident IN ('users', 'account users') OR b.ident = s.user_identity.email)
    WHERE NOT EXISTS (
      SELECT 1 FROM net AS d2
      WHERE d2.workspace_id = b.workspace_id AND d2.ip = b.ip AND d2.policy_outcome = 'DENIED'
        AND d2.event_time > b.change_time)
    GROUP BY ALL
  ),
  now_dry_run AS (
    SELECT max(r.event_time) AS event_time, b.actor, b.src_ip, b.user_agent, b.workspace_id, b.action,
           b.change_kind, b.target, 'enforcement_moved_to_dry_run' AS reason, b.ip AS denied_source_ip, b.change_time,
           max(b.prior_denials) AS prior_denials, count(*) AS requests_after
    FROM denied_before AS b
    JOIN net AS r ON r.workspace_id = b.workspace_id AND r.ip = b.ip AND r.policy_outcome = 'DRY_RUN_DENIAL'
         AND r.event_time BETWEEN start_time AND end_time AND r.event_time > b.change_time
         AND r.event_time < b.change_time + INTERVAL 24 HOURS
    GROUP BY ALL
  ),
  effects AS (
    SELECT e.event_time, e.actor,
           CASE WHEN e.actor RLIKE '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                THEN 'sp' ELSE 'user' END AS actor_kind,
           e.src_ip AS source_ip, e.user_agent, e.workspace_id, e.action, e.change_kind, e.target, e.reason,
           e.denied_source_ip, e.change_time, e.prior_denials, e.requests_after
    FROM (SELECT * FROM now_allowed UNION ALL SELECT * FROM now_dry_run) AS e
  ),
  all_findings AS (
    SELECT * FROM arm_change
    UNION ALL
    SELECT * FROM effects
  )
  SELECT * FROM all_findings;
