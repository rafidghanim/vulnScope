# VulnScope CWE Mapping Guidelines

Internal policy for mapping VulnScope findings to MITRE Common Weakness Enumeration (CWE) entries.

## 1. Authoritative Reference & Scope

- Primary local reference: `src/main/resources/data/cwe/699.csv` (**CWE-699: Software Development View**).
- **Important limitation**: CWE-699 is a View-specific subset (405 entries), **not** the complete MITRE CWE catalog. Entries outside CWE-699 (such as configuration/operations-oriented weaknesses like `CWE-548` or `CWE-942`) must be verified against official MITRE CWE documentation (`https://cwe.mitre.org/`).
- **CWE-699 itself is a View** and must never be used as a finding classification ID.

## 2. Mapping Principles

1. **Map the underlying weakness**, not merely the observed symptom, HTTP status, or potential impact.
2. **Never infer CWE from a finding title or keyword** (e.g., do not map "Reflected Input" to `CWE-79` without executable script injection evidence).
3. **Review the official CWE entry** (Name, Description, Extended Description, Mapping Notes, and relationships) before assigning a CWE.
4. **Prefer the most specific applicable Base or Variant weakness**.
5. **Class-level weaknesses** may be used only when no accurate Base or Variant exists.
6. **Never map to CWE Views** (e.g., `CWE-699`, `CWE-1000`).
7. **Never map to CWE Categories**.
8. **Respect MITRE Vulnerability Mapping labels**:
   - `ALLOWED`
   - `ALLOWED with careful review`
   - `DISCOURAGED`
   - `PROHIBITED`
9. **`DISCOURAGED` and `PROHIBITED` entries must never be used for automatic mapping.**
10. **Default to `UNMAPPED`** when scanner evidence is insufficient, ambiguous, or no suitable CWE exists.

## 3. Evidence Requirements

Every `REVIEWED` mapping in `cwe-mappings.json` must document:
- **Observed behavior**: What the scanner actually saw in HTTP traffic.
- **Underlying weakness**: What software/configuration flaw produces that behavior.
- **CWE match justification**: Why the official CWE definition matches the observation.
- **Required scanner evidence**: Exact evidence required to support the mapping.
- **Limitations / assumptions**: What remains unverified without manual review.

## 4. Confidence Policy

Mapping confidence reflects **evidence quality**, not keyword presence:
- **`HIGH`**: Direct, unambiguous scanner evidence strongly supports the CWE definition (e.g., structured directory listing for `CWE-548`, specific database/stack-trace error for `CWE-209`).
- **`MEDIUM`**: Evidence supports the classification with meaningful ambiguity; requires careful review (`NEEDS_REVIEW` if not yet verified).
- **`LOW`**: Insufficient evidence for an authoritative mapping; must remain `UNMAPPED` and must **never** be published automatically as a CWE classification.
