# Shlink REST API authentication bypass via percent-encoded `/rest` prefix

**Finder:** Ahmed Salah Abdalhfaz (Elsfa7-110) — [github.com/Elsfa7-110](https://github.com/Elsfa7-110)
**Tracking ID:** CAN-2026-2057266 (CVE ID pending MITRE review)
**Advisory date:** 2026-12-18

## Summary

Shlink 1.4.0 through 5.1.9 mount the REST API authentication middleware as a
path-scoped middleware group (`'rest' => ['path' => '/rest', ...]`). Mezzio wraps
that group in `Laminas\Stratigility\Middleware\PathMiddlewareDecorator`, which
matches the `/rest` prefix against the **raw, still percent-encoded** request
path, while `Mezzio\Router\FastRouteRouter::match()` applies `rawurldecode()`
before matching the route.

Result: a request with one percent-encoded character in `/rest` skips the whole
`/rest` middleware group (including `AuthenticationMiddleware`) but is still
routed to the normal REST handler.

    GET /rest/v1/mercure-info     -> 401  (missing X-Api-Key)
    GET /%72est/v1/mercure-info   -> 200  (handler runs with no API key at all)

Equivalent encodings that work: `/%72est/`, `/r%65st/`, `/res%74/`, `/rest%2F`.
Double encoding and uppercase hex (`/%52EST/`) return 404.

## Impact

* **4.x / 5.x:** with Mercure configured, `GET /%72est/v1/mercure-info` returns
  the Mercure hub URL and a subscription JWT with claim
  `{"mercure":{"subscribe":["*"]}}` — unauthenticated read access to all
  real-time visit telemetry topics for the configured lifetime. Other REST
  routes (e.g. `/%72est/v1/short-urls`, `/%72est/v1/tags`) skip the gate and
  return HTTP 500 because the handler dereferences the missing `ApiKey`
  attribute.
* **1.x:** the bypass reaches data-returning read routes directly —
  `GET /%72est/v1/short-urls` returns HTTP 200 with the short-URL list.
* Any deployment that protects `/rest` with a literal string rule
  (proxy/WAF auth gate) is bypassed by the same request because the raw path
  does not match `/rest` while the back end decodes it.

## Affected / fixed

| Shlink | Status |
|---|---|
| 1.4.0 – 5.1.9 | affected (verified 1.20.0, 2.10.0, 3.0.0, 4.0.0, 4.1.0, 4.4.0, 4.6.0, 5.1.9) |
| 5.2.0+ | fixed (bundles `laminas/laminas-stratigility` 4.4.1) |

Dependency-level mitigation (any affected Shlink version):
`laminas/laminas-stratigility` 3.13.2 / 3.14.2 / 4.0.3 / 4.1.1 / 4.2.1 / 4.3.2 / 4.4.1.

## Reproduction

    ./poc.sh

Runs the official `shlinkio/shlink` Docker images locally (SQLite, dummy Mercure
settings, `localhost` only), prints the 401 vs 200 delta, and decodes the JWT
payload. See `evidence.txt` for the captured run.

## References

* Upstream framework advisory: https://github.com/laminas/laminas-stratigility/security/advisories/GHSA-rjfp-5fv9-wjp4
* Laminas advisory LP-2026-05: https://getlaminas.org/security/advisory/LP-2026-05
* Shlink middleware pipeline (v4.1.0): https://github.com/getshlink/shlink/blob/v4.1.0/config/autoload/middleware-pipeline.global.php
* Shlink release v5.2.0: https://github.com/getshlink/shlink/releases/tag/v5.2.0

## License

MIT — see LICENSE. PoC and writeup by Ahmed Salah Abdalhfaz (Elsfa7-110).
