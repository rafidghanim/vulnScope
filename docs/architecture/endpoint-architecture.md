# Endpoint Architecture

Endpoint collection is target-centric and scan-scoped. `CrawlerService` discovers observations; `EndpointQueryService` owns identity and aggregation; controllers only query and display the selected `ScanResult`.

## Identity

`OriginUtil.endpointIdentity(uri, method)` returns:

```text
normalized-origin | normalized-path | UPPERCASE-METHOD
```

Examples:

```text
https://test.local/leet#top    GET
https://test.local/leet#bottom GET
```

both identify `https://test.local|/leet|GET`. Fragments are removed by `UrlNormalizer.resolve` and do not affect server resource identity.

`http://test.local`, `https://test.local`, and `http://test.local:8080` are different origins. Explicit default ports 80/443 normalize away; non-default ports remain.

## Query parameter aggregation

Query values do not define an endpoint row. `EndpointQueryService.merge` unions decoded parameter names and preserves distinct observed URLs:

```text
/search?q=a
/search?q=b&page=1
```

becomes one `GET /search` endpoint with parameters `q, page`. This limits duplicate rows and avoids treating user-supplied values as identity.

When observations merge, the existing record keeps the first meaningful status/content type, the minimum depth, all parameter names, and observed URL examples. Discovery source/source page generally come from the first inserted observation.

## Discovery sources

`HtmlAnalysisService` discovers links, script assets, stylesheet assets, and forms. `CrawlerService` adds the target, four metadata paths, robots paths, sitemap locations, naturally referenced source maps, and an OPTIONS endpoint. `EndpointSource` records how an observation was found.

Only `LINK`, `SITEMAP`, `SCRIPT`, and `SOURCE_MAP` GET observations are queued from normal HTML analysis. Forms are recorded but never submitted. Stylesheets are recorded but are not normally queued. Metadata probes are a fixed four-path list, not directory brute force.

## Scope and fetch identity

The crawler uses the same origin/path/GET key to prevent repeated fetching, checks `ScanPolicy`, respects page/depth/request limits, and rate-delays requests. Same-origin comparison includes scheme and effective port; optional subdomain traversal is controlled by policy and disabled by default.

## UI ownership

The Endpoint Explorer receives completed history records, orders them by timestamp, and selects exactly one scan ID. The table is populated from that result only. `ScanSelectionContext` shares the selected scan and endpoint for cross-page navigation. Findings and recon queries also select by scan ID, so no global endpoint list exists.
