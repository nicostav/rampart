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
- UI, several sites: with two or more firewalls in a review, the overview sidebar has an
  **Audit** entry listing the findings of all sites in one table, including the cross-site findings.
- CLI: `rampart audit` (same rules); `--fail-on <severity>` for CI.

## Export

The Audit sections (single site and review-wide) have an **Export** control: PDF, CSV or
JSON. The export contains exactly what the table shows, so the severity, category, family (IPv4 / IPv6), site and
search filters apply. A single-site view exports that site only; the review-wide view exports
all sites (or the one picked in the Site filter), cross-site findings included. Any role that can
read the firewall can export (`POST /api/audit/export`, same authorization as `/api/review`).

- **JSON**: `{generated, rampart_version, rules_version, rules_warnings, filter, sites[]}`;
  each site has `site`, `vendor`, `config_date` and `findings[]` (the fields of the audit API).
- **CSV**: one row per finding, columns `site, vendor, severity, category, rule, title, detail,
  reference, related, cis, family`. Cells that start with `=`, `+`, `-`, `@`, a tab or a carriage return
  get a leading `'`, because config text is untrusted and spreadsheets would run it as a formula.
- **PDF**: A4 landscape report with a summary header, logo, an overview table (findings per severity for each site), one table per site (the reference column names the policy, object type or zone kind, as the UI does) and page numbers. It is
  written without dependencies using the standard Helvetica fonts, so characters outside Latin-1
  (plus common punctuation) appear as `?`.

CLI: `rampart audit ... --json|--csv|--pdf [-o FILE] [--severity S] [--category C] [--family ipv4|ipv6] [--search TEXT]`.
Without `-o`, JSON and CSV go to stdout; PDF needs `-o`. Exports have no cross-site findings
in the CLI, as with the table output.

Findings are not part of the `data.json` payload.
