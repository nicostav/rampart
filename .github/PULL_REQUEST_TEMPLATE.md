## What and why

<!-- What does this change, and what problem does it solve? Link issues with "Fixes #123". -->

## Type of change

- [ ] Bug fix
- [ ] New feature / improvement
- [ ] New or changed vendor parser
- [ ] Audit rule
- [ ] UI
- [ ] Documentation / build / CI

## Checklist

- [ ] `gofmt -l .` is empty, and `go build ./...`, `go vet ./...` and `go test ./...` pass
- [ ] `node --check` passes for changed files in `web/static/`
- [ ] Commits follow conventional commits (`type(scope): summary`)
- [ ] Tests added or updated (golden fixtures re-baselined only on purpose)
- [ ] Docs updated if behaviour, commands or layout changed: README, `docs/`, `AGENTS.md`, `CHANGELOG.md`
- [ ] Sample configs and test data contain no real secrets, IPs or names
