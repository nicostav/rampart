# Contributing

Bug reports, feature ideas, parser fixes, new audit rules and vendor
improvements are all welcome.

## Reporting problems and suggesting features

Use the [issue forms](https://github.com/nicostav/rampart/issues/new/choose).

- **Feature request:** describe the problem you are trying to solve, and a
  possible solution if you have one. Ideas are welcome even if you do not plan
  to implement them; for a larger change, open an issue before writing code so
  the approach can be agreed first.
- **Parser / import failure:** the most useful report includes the vendor, the
  firmware version and a redacted snippet of the failing section.
- **Wrong or missing audit finding:** include the finding and the rules or
  objects involved.
- **Other bug:** anything else that misbehaves, such as the flow display, the
  flow tester, the tables or user administration. Pick the area, say what you
  expected, and add a screenshot and your browser if it is a display problem.
- **Security problems:** do not open an issue. See [SECURITY.md](SECURITY.md).

Redact before you paste: replace IP addresses, host and user names,
pre-shared keys, certificates and password hashes with placeholders. Keep the
structure intact; a snippet that no longer parses like the original does not
help. Never attach a full unredacted export.

## Development setup

Rampart runs only inside Docker; do not start the server binary on the host.

```bash
# compile and test (no server involved)
gofmt -l . && go build ./... && go vet ./... && go test ./...
for f in web/static/*.js; do node --check "$f"; done

# end-to-end check: builds an image and exercises it with docker run
scripts/smoke.sh

# browser tests: Playwright against the image and the demo data (Docker only)
scripts/e2e.sh                       # E2E_IMAGE=rampart:dev skips the build, E2E_ONLY=audit runs one file

# regenerate the README screenshots in assets/ from the demo data (Docker + Playwright)
scripts/screenshots.sh

# run the app for manual testing
cp .env.example .env    # set FW_ADMIN_PASSWORD
docker compose -f docker-compose.yml -f compose.dev.yaml up -d --build
```

`gofmt -l .` must print nothing; CI enforces it. The frontend is plain
JavaScript and CSS in `web/` with no build step.

[AGENTS.md](AGENTS.md) describes the architecture and the pitfalls that were
already found the hard way. [docs/how-it-works.md](docs/how-it-works.md) and
[docs/audit.md](docs/audit.md) cover the analysis and the rule set.

## Pull requests

1. Branch off `main`; do not commit to it directly.
2. One logical change per pull request, with tests. Parser fixes should come
   with a small synthetic config that reproduces the problem (see `testdata/`).
3. Use [conventional commits](https://www.conventionalcommits.org/):
   `type(scope): summary`, imperative mood, around 72 characters. Types are
   `feat`, `fix`, `refactor`, `test`, `docs`, `build`, `chore`, `perf`, `ci`.
4. Update the docs and the [changelog](CHANGELOG.md) when behaviour changes.
5. Fill in the pull request template.

Test data and samples must be synthetic. Do not commit real configs, even
redacted ones, unless you are sure nothing identifying is left.

## Adding a vendor or an audit rule

- **Vendor:** `internal/vendors/<name>.go` with `Build()` and `Sniff()`,
  registered in `init()`, plus the entries listed under "Adding a vendor" in
  [AGENTS.md](AGENTS.md) and synthetic samples. Keep the `data.json` schema
  unchanged, or change the frontend in the same pull request.
- **Audit rule:** rules are YAML data in `internal/audit/rules.default.yaml`;
  checks are Go functions registered by name. Keep checks generic and
  parameterised: do not tune a rule to a single data set.

## License

By contributing you agree that your work is released under the project's
[license](LICENSE).
