---
node: scan-result
---

# Decision: an end-of-life operating system is a HIGH finding

## Context

A vendor stops publishing advisories for a release at end of life, so a scan of it cannot show what is wrong with it. Pipelines make release decisions from the result, and a policy may read only findings and outcome. How end of life appears therefore decides whether such an image can pass unnoticed.

[Testing](../../../experiments/scanner-evidence/README.md) shows end-of-life images still return many matches from advisories published before the cutoff.

## Decision Elements

- **Visible to a simple policy** (major): a consumer reading only outcome and findings notices the condition. Tenet: a trustworthy answer over a fast one.
- **One meaning per field** (moderate): consumers do not have to work out what kind of thing a finding is.
- **Facts, not policy** (moderate): the platform reports conditions and leaves the release decision upstream.

## Options in the Domain

### A completeness gap only

The scan is `INCOMPLETE` with `OS_END_OF_LIFE`. Findings hold vulnerabilities alone, and an end-of-life image with no matches is `INDETERMINATE`.

- Visible to a simple policy: **weak**. A policy must read completeness gaps.
- One meaning per field: **strong**. Every finding is a vulnerability.
- Facts, not policy: **strong**.

### A finding, and also a completeness gap

A finding of type `OS_END_OF_LIFE`, rated `HIGH`, makes the outcome `VULNERABLE`. The scan remains `INCOMPLETE`.

- Visible to a simple policy: **strong**. The outcome is `VULNERABLE` even with no matches.
- One meaning per field: **partial**. Consumers branch on the finding `type`.
- Facts, not policy: **partial**. It treats running an unsupported release as a vulnerable state and assigns it a rating no scanner gave.

## Selection

A finding rated `HIGH`, and also a completeness gap. Visibility carries the most weight: an end-of-life image must not look acceptable because nothing happened to match, or because a policy that acts on severity passes over a finding with none. `HIGH` is acted on by such policies without claiming the urgency of `CRITICAL`; leaving the severity empty keeps the platform out of rating but lets severity-based policies miss the condition.

Consequences:

- `VULNERABLE` means at least one finding, which may not be a CVE.
- The rating is marked `severity_assigned_by: whalewatch`, so consumers can tell it from a scanner's rating.
- Every end-of-life image is `VULNERABLE` until it is rebuilt on a supported release, so upstream policy needs its own exception path where one is warranted.
