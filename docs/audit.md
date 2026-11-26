# Config audit

Every parsed firewall can be audited against a configurable rule set: policy
hygiene, unused objects, zones, VPN crypto, and CIS-style device settings such
as management services and admin trusthost. Severities are `critical`, `high`,
`medium`, `low`, `info`.

The rules are data. The built-in set is embedded
(`internal/audit/rules.default.yaml`). To override, extend or disable rules at
runtime, place a `rules.yaml` in the data volume (`/data/rules.yaml`). Entries
merge by `key` over the defaults: `enabled: false` disables a rule,
`severity` and `params` override. The file is hot-reloaded without a restart;
a broken file keeps the last good set and shows a warning.

Where to read the findings:

- UI: the Audit section of a site view (`GET /api/firewalls/<id>/audit`).
- CLI: `fwreview audit` (same rules); `--json` and `--fail-on <severity>` for CI.

Findings are not part of the `data.json` payload.
