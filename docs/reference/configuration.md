# Runtime Configuration Reference

VulnScope currently exposes fixed safe defaults rather than a general configuration file.

## ScanPolicy defaults

| Setting | Default | Setter bounds/current meaning |
|---|---:|---|
| maximum pages | 30 | clamped 1–100; counts HTML pages |
| maximum depth | 2 | clamped 0–5 |
| maximum requests | 100 | clamped 1–250 |
| request delay | 100 ms | clamped 0–5000 ms |
| same origin only | true | restricts discovered/followed resources |
| allow subdomains | false | applies only to same-origin policy checks |
| follow redirects | true | redirects also obey HTTP/scope checks |

The current Settings page displays these values but does not edit them. `ScanController` uses `ScanPolicy.safeDefaults()`.

## HTTP defaults

`HttpService()` configures:

- connect timeout: 5 seconds;
- request timeout: 10 seconds;
- maximum redirects: 5;
- maximum response body read: 2,000,000 bytes;
- user agent: `VulnScope/1.0 Educational Defensive Scanner`;
- allowed methods: GET, HEAD, OPTIONS;
- Java `HttpClient.Redirect.NEVER`, with application-controlled redirect following.

## Metadata probes

`CrawlerService` has a fixed list: `/robots.txt`, `/sitemap.xml`, `/security.txt`, and `/.well-known/security.txt`. There is no wordlist or arbitrary directory brute force.

## Storage paths

- history: `~/.vulnscope/history.json`;
- user-imported vulnerability definitions: `~/.vulnscope/vulnerabilities`;
- bundled fingerprint/secret/vulnerability data: classpath resources below `/data`.

Constructors on `HistoryService`, `JsonVulnerabilityRepository`, `JsonSecretPatternRepository`, and `HttpService` expose selected values for tests/embedding. The JavaFX application uses defaults.
