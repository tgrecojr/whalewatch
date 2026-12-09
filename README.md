# whalewatch

A self-hosted container image scanning service for release pipelines. It returns vulnerability findings and an SBOM without depending on a vendor's SaaS. Release policy is evaluated by the caller.

**Status:** in design. There is no runnable service yet.

## Reading a result

| `outcome` | Meaning |
|---|---|
| `VULNERABLE` | At least one finding. |
| `NO_KNOWN_VULNERABILITIES` | The scan was complete and nothing was found. |
| `INDETERMINATE` | Nothing was found, but the scan was not complete enough to say there is nothing. |

`completeness` is reported separately; a result can be both `VULNERABLE` and `INCOMPLETE`.

> **An end-of-life operating system is a finding with severity `HIGH`.** It makes the outcome `VULNERABLE` even when no vulnerability matched, and the scan is also `INCOMPLETE`. whalewatch assigns this rating itself and marks it `severity_assigned_by: whalewatch`.

## What a complete result does not check

A `COMPLETE` scan can still hold packages that no scanner data covers. Each is listed in `completeness.exemptions` with a `reason`:

| `reason` | What it is |
|---|---|
| `GO_MAIN_MODULE` | A Go program's own code, which has no published version. |
| `OS_PACKAGE_FILE` | A Java archive that cannot be identified, installed by an operating system package that is checked. |
| `JAVA_RUNTIME_FILE` | A Java archive that cannot be identified, in a checked Java runtime's library folder. A library copied into that folder is exempted too. |
| `WINDOWS_BINARY` | A native Windows binary in a Linux image. It could still run under an emulator such as Wine, or on a Windows machine it is copied to. |

If your release policy must not accept one of these, have it read `completeness.exemptions`.

## Documentation

- [High-level design](docs/high-level-design.md)
- [Scan result design](docs/intent/scan-result/scan-result-design.md) and [requirements](docs/intent/scan-result/scan-result-specs.md)
- [What the scanners can and cannot tell us](docs/experiments/scanner-evidence/README.md)

## Development

Needs Go 1.27, golangci-lint 2, and Docker.

```bash
scripts/check.sh          # format, vet, lint, test, build
scripts/install-hooks.sh  # run the checks before each commit
scripts/integration-test.sh SNAPSHOT_DIR  # tests against the real Syft, Grype, and Trivy
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

Environment variables are listed in `.env.example`.

## License

[MIT](LICENSE)
