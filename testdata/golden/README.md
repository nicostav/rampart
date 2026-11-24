# Golden fixtures

Reference output captured per scenario from the original **Python**
implementation (`app.py --build-only`) before its removal. The Go `parse`
subcommand must produce semantically identical JSON for the same inputs
(compare with `generated` timestamps normalized away — see
`internal/project/golden_test.go`).

The fixtures are the frozen reference — do not regenerate them casually.
Only re-baseline deliberately (e.g. an intentional schema change), with the
Go CLI, and review the diff:

```bash
go run ./cmd/fwreview parse -c testdata/samples/fgt_hq.txt --build-only                               && cp web/static/data.json testdata/golden/fgt_single.json
go run ./cmd/fwreview parse -s HQ testdata/samples/mt_hq.rsc -s BR testdata/samples/mt_branch.rsc --build-only   && cp web/static/data.json testdata/golden/mt_two_site.json
go run ./cmd/fwreview parse -s HQ testdata/samples/fgt_hq.txt -s BR testdata/samples/mt_branch.rsc --build-only  && cp web/static/data.json testdata/golden/mixed_pair.json
```

`mt_anon.json` is different: `testdata/samples/mikrotik-anon.rsc` is a redacted
real-world RouterOS export added **after** the Python removal, so there is no
Python reference for it. Its fixture was captured once with the Go CLI and is
now a Go-parser regression baseline (it covers the WireGuard parsing):

```bash
go run ./cmd/fwreview parse -c testdata/samples/mikrotik-anon.rsc --build-only && cp web/static/data.json testdata/golden/mt_anon.json
```

`bs_two_site.json` is the same kind of Go-parser regression baseline: the
pfSense/OPNsense vendors (`testdata/samples/pf_hq.xml` +
`testdata/samples/opnsense_branch.xml`, synthetic pair connected by a
site-to-site IPsec tunnel) were added after the Python removal:

```bash
go run ./cmd/fwreview parse -s HQ testdata/samples/pf_hq.xml -s BR testdata/samples/opnsense_branch.xml --build-only && cp web/static/data.json testdata/golden/bs_two_site.json
```
