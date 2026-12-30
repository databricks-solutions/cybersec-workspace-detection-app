# Lakewatch detections for Databricks audit logs

This folder runs this repository's detections as [Lakewatch](https://docs.databricks.com/aws/en/lakewatch/introduction-to-lakewatch/)
detection rules on your `system.access.audit` table. There is nothing to ingest: Lakewatch rules read the system
table directly.

| Path | What it is |
|------|------------|
| [`SETUP.md`](SETUP.md) | From a workspace with no Lakewatch to running rules: enablement, a locked-down environment, the run-as service principal, the Content library rules, this folder's rules, and investigation with Genie. Start here. |
| `rules/` | 40 rule files: 22 generated from this repository's detections (`cwda_*`) and 18 attack-family rules (`cwdf_*`) |
| `templates/` | A rule that needs data outside system tables (cloud storage access logs); copy it into `rules/` once that data is ingested |
| `deploy.py` | Validates and deploys the rules (idempotent; leaves rules edited in the UI alone unless `--force`; creates the allow-list table; `--dry-run`, `--prune` disables orphans, `--prune-delete`, `--run-as`) |
| `tools/build_rules.py` | Regenerates the `cwda_*` rules from `genie-agent/functions/` and the notebooks' metadata |
| `tools/build_family_assets.py` | The reverse for the `cwdf_*` rules: regenerates their notebooks (`base/detections/`), Genie Agent functions (`genie-agent/functions/05_attack_families.sql`) and agent examples from the rules |
| `tools/check_family_equivalence.py` | Runs each `cwdf_*` rule and its generated Genie function side by side, on the fixture and on real windows, and fails on any row only one returns (read-only) |
| `tests/` | Rule checks (up to date with the detections, `IN_TIMERANGE` window, placeholders, MITRE, context keys) and `fixtures/`: synthetic audit rows with planted attacks and near misses for every family rule |
| `tools/try_fixtures.py`, `tools/backtest.py` | Run a rule on its fixture (true positives), or over its last N runs on your real audit table (noise), read-only |
| `tools/calibrate.py` | Replay every scheduled run of each rule over your audit table (read-only), and measure its alerts per week. Writes `cwd_rule_scorecard` and proposes allow-list rows; see *Calibrate before you enable* |
| [`demo/`](demo/README.md) | A self-contained demo on a synthetic audit table with a planted credential attack: stage and correlation rules, hunts, a dashboard and a Genie Agent (by Alex Ott) |

## Quick start

Follow [`SETUP.md`](SETUP.md). With Lakewatch set up, the rules deploy in two commands:

```bash
uv run lakewatch/deploy.py --profile <ws-profile> --catalog <lakewatch_catalog> --schema detection \
  --warehouse-id <warehouse-id> --run-as <sp-application-id> --dry-run
uv run lakewatch/deploy.py --profile <ws-profile> --catalog <lakewatch_catalog> --schema detection \
  --warehouse-id <warehouse-id> --run-as <sp-application-id>
```

Rules are created disabled. Calibrate them on your audit table first (see *Calibrate before you enable* below), then
enable the ones your alert budget allows.

## Calibrate before you enable

Noise depends on the environment, so measure it on yours. `calibrate.py` replays every rule over your audit table,
read-only (SELECT only), and writes one row per rule to `<catalog>.<schema>.cwd_rule_scorecard`:

```bash
uv run lakewatch/tools/calibrate.py --profile <ws-profile> --warehouse-id <warehouse-id> \
  --catalog <lakewatch_catalog> --schema detection --dry-run          # print the DDL and SQL, connect to nothing
uv run lakewatch/tools/calibrate.py --profile <ws-profile> --warehouse-id <warehouse-id> \
  --catalog <lakewatch_catalog> --schema detection --write            # run, and write the scorecard
uv run lakewatch/deploy.py --profile <ws-profile> --catalog <lakewatch_catalog> --schema detection \
  --warehouse-id <warehouse-id> --report                              # scorecard joined to the rules
uv run lakewatch/deploy.py ... --enable --budget 24                   # enable only what fits 24 alerts a week
```

- **Replay, not a sample.** Every scheduled run in the period is replayed with Lakewatch's own window
  (`schedule + extend_lookback`, 30 minutes in these rules), anchored at its run time. Anti-joins over earlier history
  see what the run sees. Default period: 7 days for rules that run hourly (168 runs), 14 days for the rest. `--days`
  overrides it. `--concurrency` (default 4) bounds the parallel statements.
- **Two methods, same findings.** `multirun` (the default) evaluates every run of one UTC day in one statement: each
  table the rule bounds is read once per day plus the look-back, and each run is a `run_at` on the rows. The query is
  rewritten on its SQL syntax tree (`lakewatch/tools/multirun.py`). `exact` runs one statement per run with the rule's
  macros expanded. A rule the rewrite cannot prove safe uses `exact`; `--dry-run` prints the reason per rule. Today 33
  rules use `multirun` and these 7 use `exact`:
  - `cwda_bulk_notebook_export`: `IN` over a per-run subquery that is not a WHERE or HAVING conjunct.
  - `cwda_potential_data_movement_workspace_downloads`: a `TIMERANGE_NOW()` bound outside any per-run relation.
  - `cwdf_anomalous_credential_minting`, `cwdf_discovery_breadth_or_novel_actions`,
    `cwdf_identity_provisioning_anomaly`, `cwdf_secret_bulk_read_burst`, `cwdf_secret_scope_enumeration`: an upper
    bound `column < TIMERANGE_NOW() - INTERVAL k` on a table read through the window. Its rows would need runs far in
    the future, so the rewrite refuses it.
  `--per-run` forces `exact` for every rule.
- **Statement count.** The count is printed before anything runs: one statement per rule per UTC day for `multirun`,
  one per run for `exact`. The default 7 and 14-day plan is about 1,300 statements, so a full calibration needs `--yes`
  (above 200). `--dry-run` prints the count and an estimate of rows read per statement, and connects to nothing.
- **Verify before you trust the method.** `--verify [--verify-day YYYY-MM-DD]` (default: yesterday, UTC) runs the
  multirun statement for one day and compares three sampled runs (first, last, busiest) with per-run replay, per rule.
  It reports `identical`, `fallback`, `mismatch` or `unknown`, and writes nothing. `--time RULE,...` compares every run
  of the named rules and times both methods. The sampled result is evidence, not proof: it shows the rewrite agrees on
  the runs checked, not on every run.
- **Runtimes are indicative.** On the test workspace, one multirun day statement took about 5 to 100 seconds, and for the
  two rules timed on every run of a day, the per-run replay took about three times as long (see the PR for the figures).
  These are single runs, not repeated measurements.
- **Alerts as Lakewatch counts them.** A rendered `output.summary` alerts once, then not again for
  `deduplication_time_window` (24 hours, rolling). Alerts are grouped by UTC day of their run.
- **Unknown is not zero.** A run that fails, times out, or returns no result is unknown. It lowers `coverage`, and a
  day with an unknown run is left out of the statistics.
- **Numbers.** The budget uses the median alerts per day times seven (`alerts_per_week`). The 90th percentile
  (`alerts_per_week_p90`) is shown so a busy week is visible. The top source is the single noisiest principal or IP over
  the whole period. Comma-joined principal or IP values are split first.
- **Scorecard rows** record `run_at`, `method` (`multirun` or `exact`), days and runs planned and completed. The latest `run_at` per rule
  is the current row.
- **Allow-list proposals.** When one principal or IP makes at least half of a rule's alerts, calibration proposes an
  allow-list row (90-day expiry) into `cwd_allowlist_proposals`, and prints it. Nothing is added to the allow-list
  automatically: a person reviews the proposal and copies it in.
- **Budget.** `--budget N` counts the rules already enabled in Lakewatch first, then enables rules in order (tier once
  published, then impact, then fewest expected alerts) until the next would exceed N. Rules with coverage below 0.8 or
  no scorecard row are skipped. A rule you disabled in Lakewatch stays disabled unless you add `--force-enable`.
  `--budget` without `--enable` only prints the plan. `--enable` warns about every rule without a calibration row.
- Requires Python 3.11 or later (`datetime.UTC`), like the rest of the tooling.

**The limit:** calibration measures noise. It cannot prove the environment is clean. An attacker active during the measured
days looks like normal traffic, so a quiet scorecard is not evidence of safety and nothing is suppressed by it.

## How the rules relate to the rest of the repository

Each rule is the repository's Genie Agent function for that detection (`genie-agent/functions/`), with the
function's time window turned into the Lakewatch run window (`IN_TIMERANGE`) and the metadata of the detection
notebook (`base/detections/`). The three versions (notebook, Genie Agent, Lakewatch rule) stay one detection:
change the function or the notebook, run `uv run lakewatch/tools/build_rules.py`, and the test fails until the
rule file matches.

The attack-family rules (`cwdf_*`) go the other way: the rule is the source, and
`uv run lakewatch/tools/build_family_assets.py` writes its notebook and Genie Agent function. The function runs
the rule's query without the allow-list step, over `window_start` / `window_end`; its history windows end before
`window_start`, so a window as long as one run returns the rule's own rows (`tools/check_family_equivalence.py`
checks this). The test fails until the generated files match the rules.

### Severity

No rule or notebook sets its own rule severity (a few rules also emit a per-row severity column, a triage hint
within one rule's results). Each declares a **consequence class**, what an attacker gains if a
hit is real (`annotations.consequence` in a `cwdf_*` rule, `consequence` in a notebook's `dscc` header), and
the severity is that class's impact in [`impact_classes.yaml`](impact_classes.yaml):

| Class | Impact | | Class | Impact |
|-------|--------|-|-------|--------|
| `code_execution` | High | | `identity_change` | Medium |
| `credential_use` | High | | `configuration_change` | Medium |
| `credential_exposure` | High | | `access_attempt` | Medium |
| `privilege_grant` | High | | `reconnaissance` | Medium |
| `data_exfiltration` | High | | `hygiene` | Low |
| `control_weakened` | High | | | |

To change how severe a kind of activity is, change its impact in the table; every detection in the class
follows. `tests/test_impact.py` fails when a rule or notebook carries any other severity.

The rules complement the Lakewatch Content library's *Databricks Audit Intelligence* pack. Sixteen cover detections
the pack does not have; four replace pack rules that share a bug fixed here (SETUP.md step 9 lists which pack rules
to turn off); two add thresholds.

| Rule | Severity | Runs every | MITRE | Source detection |
|------|----------|-----------|-------|------------------|
| `cwda_access_token_deleted` | Low | 1h | — | `base/detections/behavioral/access_token_deleted.py` |
| `cwda_account_admin_privileged_role_assignment` | High | 1h | T1098 | `base/detections/event-based/account_admin_privileged_role_assignment.py` |
| `cwda_bulk_notebook_export` | High | 24h | T1567 | `base/detections/behavioral/bulk_notebook_export.py` |
| `cwda_configuration_changes_account_level` | Medium | 1h | T1484 | `base/detections/event-based/configuration_changes_account_level.py` |
| `cwda_configuration_changes_high_priority` | High | 1h | T1484 | `base/detections/event-based/configuration_changes_high_priority.py` |
| `cwda_encoded_command_execution` | High | 1h | T1027, T1059 | `base/detections/behavioral/encoded_command_execution.py` |
| `cwda_group_created_or_member_added` | Medium | 1h | — | `base/detections/behavioral/principal_added_to_group.py` |
| `cwda_ingress_control_weakened` | High | 1h | T1562, T1098 | `base/detections/event-based/ingress_control_weakened.py` |
| `cwda_non_sso_login_detected` | High | 1h | — | `base/detections/behavioral/non_sso_login_detected.py` |
| `cwda_potential_data_movement_explicit_creds` | High | 1h | T1537 | `base/detections/behavioral/potential_data_movement_explicit_creds.py` |
| `cwda_potential_data_movement_sql_queries` | High | 1h | T1537 | `base/detections/behavioral/potential_data_movement_sql_queries.py` |
| `cwda_potential_data_movement_workspace_downloads` | High | 24h | T1567 | `base/detections/behavioral/potential_data_movement_workspace_downloads.py` |
| `cwda_secret_scanning_activity` | High | 24h | T1526 | `base/detections/behavioral/secret_scanning_activity.py` |
| `cwda_session_hijacking_frequent_logins` | High | 24h | — | `base/detections/behavioral/session_hijacking_frequent_logins.py` |
| `cwda_session_hijacking_multi_device` | High | 24h | — | `base/detections/behavioral/session_hijacking_multi_device.py` |
| `cwda_session_hijacking_session_count` | High | 24h | — | `base/detections/behavioral/session_hijacking_session_count.py` |
| `cwda_spike_in_table_admin_activity` | High | 24h | — | `base/detections/behavioral/spike_in_table_admin_activity.py` |
| `cwda_token_scanning_activity` | High | 24h | — | `base/detections/behavioral/token_scanning_activity.py` |
| `cwda_user_account_created` | Medium | 1h | T1078, T1098 | `base/detections/behavioral/user_account_created.py` |
| `cwda_user_password_changed` | Medium | 1h | — | `base/detections/behavioral/user_password_changed.py` |
| `cwda_verbose_audit_logging_disabled` | High | 1h | — | `base/detections/event-based/verbose_audit_logging_disabled.py` |
| `cwda_workspace_admin_privileged_role_assignment` | High | 1h | T1098 | `base/detections/event-based/workspace_admin_privileged_role_assignment.py` |

## Attack-family rules (`cwdf_*`)

These 18 rules describe how credential-driven attacks on Databricks look in the audit log: each family is a
behaviour that separates an attacker from normal activity (a credential used from a new network and client, one new
IP signing in as many principals, secret harvesting, export sweeps, remote command execution, staged code, token
rotation across networks, and so on). They are written directly as Lakewatch rules, mostly against each
principal's or credential's own 30-day history rather than fixed thresholds. Each has a fixture in
`tests/fixtures/` with planted attacks and near misses; run `uv run lakewatch/tools/try_fixtures.py` to check them,
and `uv run lakewatch/tools/backtest.py` to see what they would return on your data before you enable them.

| Rule | Severity | Runs every | MITRE | Detects |
|------|----------|-----------|-------|---------|
| `cwdf_anomalous_credential_minting` | High | 1h | T1098, T1550 | A credential is minted anomalously. |
| `cwdf_api_cluster_privileged_or_ephemeral` | High | 1h | T1078, T1578 | A cluster created or edited over the API with privilege-bearing configuration. |
| `cwdf_command_execution_api_public_ip` | High | 1h | T1059, T1651 | Remote command execution through the Command Execution API (1.2) from a public IP by a principal and IP with no such history. |
| `cwdf_credential_new_network_and_client` | High | 1h | T1078, T1550 | An external credential (personal access token or service principal OAuth secret) is used from a network and a client family that this credential has never used. |
| `cwdf_credential_pivot_same_source` | High | 1h | T1550, T1552 | A credential is first used from the IP that just harvested secrets or credential files, or the IP that used a revoked token switches to another credential (or the revoked token still works). |
| `cwdf_denied_privileged_action_burst` | Medium | 1h | T1069, T1098 | A burst of refused privileged or data actions by one principal. |
| `cwdf_discovery_breadth_or_novel_actions` | Medium | 1h | T1526, T1619 | One principal suddenly surveys many surfaces. |
| `cwdf_dormant_credential_reactivation` | High | 24h | T1078 | A PAT idle for at least 30 days, or a service principal idle for at least 90 days, authenticates again from a public IP. |
| `cwdf_identity_provisioning_anomaly` | Medium | 1h | T1098, T1136 | An identity is provisioned or elevated outside the normal path. |
| `cwdf_offensive_code_in_commands` | High | 1h | T1059, T1552 | A submitted command or Python UDF definition steals cloud instance-metadata credentials, spawns a shell or socket, or encodes secrets to get past output redaction. |
| `cwdf_one_new_ip_many_principals` | High | 1h | T1078, T1110 | A public /24 with no sign-in history in the account presents the credentials of several principals, or reaches several workspaces, within 24 hours of its first sign-in. |
| `cwdf_refused_auth_spray` | Medium | 1h | T1078, T1110 | Refused token logins or IP access list denials across workspaces from one source, with any later success from the same source. |
| `cwdf_secret_bulk_read_burst` | High | 1h | T1552, T1555 | A principal reads far more distinct secrets in one run than its own busiest hour of the last 30 days, after enumerating scopes, or from outside Databricks compute. |
| `cwdf_secret_scope_enumeration` | Medium | 1h | T1526, T1555 | Secret scope enumeration. |
| `cwdf_staged_code_one_time_run` | High | 1h | T1070, T1651 | Code staged and run once from a new source. |
| `cwdf_suspicious_client_user_agent` | High | 1h | T1550, T1595 | A client user agent that does not belong on the credential. |
| `cwdf_token_multi_network_rotation` | High | 1h | T1090, T1550 | One PAT or service principal credential authenticates from many networks in one run. |
| `cwdf_workspace_export_burst` | High | 1h | T1213, T1552, T1567 | Workspace exports across other users' home folders, of credential-shaped files, or in bulk from a source that never exported. |

Family 22 (SQL result files downloaded from root storage by an unknown IP) needs your cloud storage access
logs and is in `templates/` as an untested template.

## Development

```bash
uv run lakewatch/tools/build_rules.py                                   # regenerate rules/
uv run --with pytest --with pyyaml pytest lakewatch/tests -q            # rule checks
uv run lakewatch/tools/try_fixtures.py --profile <p> --warehouse-id <id> # planted attacks per rule
uv run lakewatch/tools/backtest.py --profile <p> --warehouse-id <id>     # rows per run on your data
uv run lakewatch/tools/calibrate.py --profile <p> --warehouse-id <id> --catalog <c> --schema <s> --dry-run  # 14-day noise SQL
cd lakewatch/demo && uv run --frozen --extra dev pytest -q              # demo checks
```

## Credits

The demo, its rule format and correlation approach are by Alex Ott. The attack families come from David Veuve's
coverage analysis. The deployer's idempotent update pattern
(content hash, owner-only update mask, managed rules and pruning) follows Andy Weaver's
[genie-trace-monitoring](https://github.com/andyweaves/genie-trace-monitoring).
