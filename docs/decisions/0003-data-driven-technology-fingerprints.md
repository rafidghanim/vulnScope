# 0003: Data-driven technology fingerprints

Status: Accepted

## Context

Technology signatures evolve frequently and should not require a new Java detector for every product.

## Decision

Load fingerprint definitions from `data/fingerprints.json` and evaluate typed evidence sources in `FingerprintEngine`. Merge observations by technology name and retain evidence/confidence.

## Consequences

Adding ordinary signatures is a data change. The legacy detector hierarchy remains for compatibility/OOP examples but is not the current scan path. Fingerprint validation/regex precompilation is less strict than the secret dataset and should be improved later.
