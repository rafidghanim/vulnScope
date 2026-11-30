# 0004: Data-driven secret patterns

Status: Accepted

## Context

Secret formats vary, regexes can be expensive, and detection rules must evolve without modifying orchestration.

## Decision

Load versioned secret-pattern JSON through `SecretPatternRepository`, validate field types/IDs/capture groups, compile once per reload, and evaluate with bounded `RegexSecretPatternMatcher`.

## Consequences

New regexes do not require `ScanEngine` changes. Invalid entries fail independently. Regex matching remains heuristic and Java regex cancellation is cooperative, so size/time/match limits and careful pattern review remain necessary.
