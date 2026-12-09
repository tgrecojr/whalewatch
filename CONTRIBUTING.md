# Contributing to whalewatch

Thanks for your interest. whalewatch is early: the scanning and result code exist,
and there is no runnable service yet. For anything beyond a small fix, please open
an issue first so that the design can be agreed before you write code.

## Setting up

You need Go 1.27, golangci-lint 2, and Docker. Tests that use PostgreSQL run
against a throwaway container; to run tests by hand, use
`scripts/with-postgres.sh go test ./...`.

```bash
scripts/check.sh          # format, vet, lint, test, build
scripts/install-hooks.sh  # run those checks before each commit
```

The tests that use the real tools need Syft, Grype, and Trivy at the versions in
`scripts/install-tools.sh`, and about 7 GB of vulnerability databases:

```bash
scripts/install-tools.sh DIR           # Linux; then add DIR to PATH
scripts/integration-test.sh SNAPSHOT   # downloads missing databases into SNAPSHOT
```

On macOS, install the tools yourself and run the second script.

## How changes are made

Design comes before code, and each level is kept in step with the one above it:

1. **Design.** [`docs/high-level-design.md`](docs/high-level-design.md), then the
   component designs under [`docs/intent/`](docs/intent/).
2. **Requirements.** One line each, in the `*-specs.md` file beside a design.
   `[x]` is implemented, `[ ]` is not yet, `[D]` is deferred.
3. **Tests**, written before the code.
4. **Code.**

Tests and code name the requirements they carry out in `@spec` comments:

```go
// @spec SCAN-SET-006
```

A change in behavior updates all four, a bug fix included. Documents describe what
the system is meant to do now, not how it came to be that way; rejected
alternatives go in a design's "Decisions & Alternatives" table.

## Rules for the code

- Log only through `internal/logging`, which keeps findings, credentials, and
  free text out of the log. Lint rejects other logging and printing.
- Never commit secrets, `.env` files, vulnerability databases, or image contents.
- Nothing taken from a scanned image may become a command argument or choose a
  file path on the worker.
- A scan must not say there is nothing to find when it did not look. When in
  doubt, report the gap.

## Upgrading a scanning tool

Change its version and checksums in `scripts/install-tools.sh` and its image in
`scripts/benchmark/Dockerfile`, then run the integration tests. Some behavior
rests on the tools' own defaults, and those tests are what notice a change. The
limits in the scanning design that came from measurement, such as
"Nested archive limits", should be measured again.

## Pull requests

- Branch from `main`. Changes reach `main` only through a pull request.
- CI must pass: both the `check` and `integration` jobs.
- Keep a pull request to one change, and start commit messages with `feat:`,
  `fix:`, `test:`, `docs:`, or `chore:`.

## Reporting a security problem

Please do not describe a vulnerability in a public issue. Open an issue asking for
a private way to report it, with no details.

## License

By contributing, you agree that your contribution is licensed under the
[MIT License](LICENSE).
