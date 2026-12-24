# Contributing

Contributions that strengthen defensive Android source-code auditing, OWASP MASVS coverage, reporting formats, or adapter normalizers are welcome.

1. Keep contributions strictly defensive (no exploitation, runtime hooking, or bypass tooling).
2. Run `go vet ./...`, `go test ./...`, and `bash -n scripts/*.sh` before opening a pull request.
3. Never commit real credentials or private app data.
