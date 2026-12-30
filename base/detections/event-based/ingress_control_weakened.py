# Databricks notebook source
# MAGIC %run ../../../lib/common

# COMMAND ----------

# MAGIC %md
# MAGIC ```yaml
# MAGIC dscc:
# MAGIC   author: Arun Pamulapati - Databricks
# MAGIC   created: '2026-12-02T12:00:00'
# MAGIC   modified: '2026-12-02T12:00:00'
# MAGIC   uuid: 4c255045-3a5a-47bf-907e-5812bbd92985
# MAGIC   content_type: detection
# MAGIC   detection:
# MAGIC     name: Ingress Control Weakened
# MAGIC     description: Front-end ingress protection weakened -- a context-based ingress
# MAGIC       (network) policy deleted, a workspace rebound to the default policy, an account
# MAGIC       or workspace IP access list deleted or switched off, an ingress control changed
# MAGIC       by a principal or from an IP with no such history, or a source the policy was
# MAGIC       denying that gets in right after a change.
# MAGIC     objective: 'An attacker holding an admin credential widens front-end access before
# MAGIC       using it from their own network: they delete or loosen the context-based ingress
# MAGIC       policy (for example an allow rule for all IP ranges), rebind a workspace to the
# MAGIC       default policy, or switch off the account IP access list. The audit log records
# MAGIC       that a policy changed but not its rules, so the detection combines the change
# MAGIC       with its effect. It reports (1) a control removed or switched off:
# MAGIC       deleteNetworkPolicy, updateWorkspaceNetworkOption to default-policy,
# MAGIC       deleteIpAccessList, the account IP access list setting set to false,
# MAGIC       enableIpAccessLists set to false, or a legacy ingress setting deleted; (2) any
# MAGIC       other ingress change (network policy created or updated, workspace rebound, IP
# MAGIC       access list created or updated) by a principal with no ingress change in the 90
# MAGIC       days before, or from a public IP that principal has not used in the 30 days
# MAGIC       before; and (3) a source IP that system.access.inbound_network recorded as DENIED
# MAGIC       in the 7 days before an ingress change in the same account and that, within 24
# MAGIC       hours after it, makes successful requests to the same workspace (same identity
# MAGIC       when the denial names one) with no further denial, or turns into a DRY_RUN_DENIAL
# MAGIC       (enforcement moved to dry run). Successful changes only. To triage, open the
# MAGIC       policy (Account console > Security > Networking, or the network policies API)
# MAGIC       and check for an allow rule covering all IP ranges, a broad CIDR, or enforcement
# MAGIC       switched to dry run. Maps to MITRE ATT&CK T1562.007 - Disable or Modify Cloud
# MAGIC       Firewall and T1098 - Account Manipulation.'
# MAGIC     taxonomy:
# MAGIC       - MITRE.T1562.Impair_Defenses
# MAGIC       - MITRE.T1098.Account_Manipulation
# MAGIC     fidelity: medium
# MAGIC     category: DETECTION
# MAGIC     benign_scenarios:
# MAGIC     - scenario: A planned network change made through an approved change process that deletes or loosens a network policy or IP access list.
# MAGIC       allowlist_hint: principal
# MAGIC     - scenario: An infrastructure-as-code rollout that updates network policies or IP access lists on each deployment.
# MAGIC       allowlist_hint: principal
# MAGIC     - scenario: An administrator deliberately adding a source network that was previously denied, such as a new office or VPN range.
# MAGIC       allowlist_hint: src_ip
# MAGIC     severity: high
# MAGIC     consequence: control_weakened
# MAGIC     platform:
# MAGIC     - databricks
# MAGIC dscc-tests:
# MAGIC   tests:
# MAGIC   - function: ingress_control_weakened
# MAGIC     input:
# MAGIC       earliest: '2026-11-01'
# MAGIC       latest: '2026-12-01'
# MAGIC     expect:
# MAGIC       count: '>=0'
# MAGIC       schema: []
# MAGIC       data: null
# MAGIC     mocked_inputs:
# MAGIC     - table: system.access.audit
# MAGIC       path: None
# MAGIC     - table: system.access.inbound_network
# MAGIC       path: None
# MAGIC     required_columns:
# MAGIC     - event_time
# MAGIC     - account_id
# MAGIC     - workspace_id
# MAGIC     - service_name
# MAGIC     - action_name
# MAGIC     - user_identity.email
# MAGIC     - user_agent
# MAGIC     - source_ip_address
# MAGIC     - request_params
# MAGIC     - response.status_code
# MAGIC ```

# COMMAND ----------

@detect(output=Output.asDataFrame)
def ingress_control_weakened(earliest: str = None, latest: str = None):
    """Same logic as the Genie Agent function detect_ingress_control_weakened
    (genie-agent/functions/01_ip_access_and_config.sql) and the Lakewatch rule
    cwda_ingress_control_weakened. Keep the three in step.

    Arm 3 reads system.access.inbound_network (needs SELECT on it).
    """
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    earliest = earliest or (now - timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")
    latest = latest or now.strftime("%Y-%m-%d %H:%M:%S")

    audit = spark.table("system.access.audit")
    inbound = spark.table("system.access.inbound_network")

    query = """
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
                 -- workspaceConfEdit bundles keys and values as comma-joined lists. Pair them by position when the
                 -- counts match. When they do not (a value holds a comma) the pairing is unknown, so a standalone false
                 -- in the values counts as disabled: the conservative reading, never 'changed' (dropped by weakening).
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
        FROM {audit} AS a
        WHERE a.event_time >= CAST(:start_time AS TIMESTAMP) - INTERVAL 90 DAYS AND a.event_time <= CAST(:end_time AS TIMESTAMP)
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
               CASE WHEN w.actor RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$'
                    THEN 'sp' ELSE 'user' END AS actor_kind,
               w.change_kind IN ('network_policy_deleted', 'workspace_rebound_to_default_policy',
                                 'account_ip_access_list_disabled', 'legacy_ingress_setting_deleted',
                                 'ip_access_list_deleted', 'workspace_ip_access_lists_disabled') AS removed
        FROM weakening AS w
        WHERE w.event_time BETWEEN CAST(:start_time AS TIMESTAMP) AND CAST(:end_time AS TIMESTAMP)
      ),
      changers AS (
        -- First ingress change per principal; a change is a first one when nothing came more than 2 hours before it
        SELECT i.actor, min(i.event_time) AS first_change FROM ingress AS i GROUP BY i.actor
      ),
      actor_ips AS (
        SELECT h.user_identity.email AS actor, h.source_ip_address AS src_ip, min(h.event_time) AS first_seen
        FROM {audit} AS h
        WHERE h.event_time >= CAST(:start_time AS TIMESTAMP) - INTERVAL 30 DAYS AND h.event_time <= CAST(:end_time AS TIMESTAMP)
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
        WHERE event_time >= CAST(:start_time AS TIMESTAMP) - INTERVAL 25 HOURS AND event_time <= CAST(:end_time AS TIMESTAMP)
      ),
      net AS (
        SELECT n.account_id, n.workspace_id, n.source.ip AS ip, n.authenticated_as AS ident, n.event_time, n.policy_outcome
        FROM {inbound} AS n
        WHERE n.event_time >= CAST(:start_time AS TIMESTAMP) - INTERVAL 9 DAYS AND n.event_time <= CAST(:end_time AS TIMESTAMP)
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
        JOIN {audit} AS s ON CAST(s.workspace_id AS STRING) = b.workspace_id AND s.source_ip_address = b.ip
             AND s.event_time BETWEEN CAST(:start_time AS TIMESTAMP) AND CAST(:end_time AS TIMESTAMP) AND s.event_time > b.change_time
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
             AND r.event_time BETWEEN CAST(:start_time AS TIMESTAMP) AND CAST(:end_time AS TIMESTAMP) AND r.event_time > b.change_time
             AND r.event_time < b.change_time + INTERVAL 24 HOURS
        GROUP BY ALL
      ),
      effects AS (
        SELECT e.event_time, e.actor,
               CASE WHEN e.actor RLIKE '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$'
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
      SELECT * FROM all_findings
    """
    return spark.sql(query, args={"start_time": earliest, "end_time": latest}, audit=audit, inbound=inbound)

# COMMAND ----------

if __name__ == "__main__" or dbutils.widgets.get("earliest"):
    earliest, latest = get_time_range_from_widgets()
    display(ingress_control_weakened(
        earliest=dbutils.widgets.get("earliest"),
        latest=dbutils.widgets.get("latest")
    ))
# COMMAND ----------
