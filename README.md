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

## Documentation

- [High-level design](docs/high-level-design.md)
- [Scan result design](docs/intent/scan-result/scan-result-design.md) and [requirements](docs/intent/scan-result/scan-result-specs.md)
- [What the scanners can and cannot tell us](docs/experiments/scanner-evidence/README.md)

## Development

Needs Go 1.27 and golangci-lint 2.

```bash
scripts/check.sh          # format, vet, lint, test, build
scripts/install-hooks.sh  # run the checks before each commit
```

Environment variables are listed in `.env.example`.
