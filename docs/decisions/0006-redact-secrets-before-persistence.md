# 0006: Redact secrets before persistence

Status: Accepted

## Context

A defensive scanner must identify accidental exposures without becoming a second source of plaintext credential leakage.

## Decision

Allow raw candidate text only in ephemeral `PatternMatch`/method-local values. Before constructing `SecretCandidate` or `Finding`, mask the value, sanitize context, and compute an irreversible SHA-256 deduplication fingerprint. Do not persist HTTP responses.

## Consequences

GUI, history, reports, logs, and object strings receive sanitized data. Exact raw reconstruction and later credential validation are intentionally impossible. Immutable Java strings cannot be reliably zeroized, so memory lifetime is minimized rather than guaranteed erased.
