# Scanner Safety Model

VulnScope is an educational defensive assessment tool. A target must be owned by the user or explicitly authorized for testing.

## Allowed behavior

- validate explicit HTTP/HTTPS target URLs;
- issue bounded GET requests to the target and in-scope discovered resources;
- issue GET requests to four standard metadata paths;
- issue OPTIONS against the root and record advertised methods;
- support HEAD in `HttpService` for callers, although the current crawler primarily uses GET/OPTIONS;
- follow a bounded redirect chain when policy permits;
- parse headers, cookies, HTML, JavaScript text, JSON, text, XML, TLS metadata, robots, and sitemaps;
- statically discover links, forms, input names/types, script/style assets, query parameter names, and naturally referenced source maps;
- perform same-origin technology, configuration, version, endpoint, and secret-pattern correlation;
- report inert observations as potential, likely, or informational findings.

## Explicitly prohibited/absent behavior

- remote command execution, reverse shells, persistence, or exploit chaining;
- SQL data extraction or destructive payload execution;
- credential brute force, authentication bypass, token validation/reuse, or privileged access with discovered secrets;
- form submission, login attempts, file upload exploitation, or JavaScript execution;
- PUT, DELETE, TRACE, or other state-changing/destructive requests (TRACE may only be reported if advertised);
- SSRF exploitation toward internal infrastructure;
- unlimited crawling, external-origin crawling by default, or directory wordlists;
- silent TLS certificate-validation bypass.

## Enforced boundaries

`UrlValidator` accepts only HTTP/HTTPS and rejects embedded credentials. `HttpService` allowlists GET/HEAD/OPTIONS, caps bodies, sets timeouts, manually bounds redirects, and checks redirect scope. `ScanPolicy` bounds pages/depth/requests/rate and defaults to same-origin without subdomains. `CrawlerService` checks cancellation/scope and never submits discovered forms.

Secret analysis receives only content already fetched inside these limits. A match is redacted before entering `ScanResult`; it is never sent elsewhere.

## Interpretation

Technology fingerprints, banners, version constraints, missing headers, and regex matches are probabilistic evidence. A `LIKELY` status reflects high configured confidence, not exploit confirmation. Distribution backports, proxies, misleading banners, context, and compensating controls may change actual risk. Manual verification remains required.

## Safe extension checklist

Before registering a new module or collector, verify that it:

1. consumes existing context where possible;
2. routes any request through bounded HTTP/scope policy;
3. uses only safe read-oriented methods;
4. handles cancellation and per-input failures;
5. sanitizes secrets/cookies/authorization data before evidence/logging;
6. labels output as potential/informational;
7. has deterministic offline tests;
8. cannot expand scope merely because response content contains a URL.
