# Desktop diagnostics

## Validate a subscription

```sh
rill -t --offline --compat-report -f config.yaml
```

On success the command writes one JSON document to stdout, with logs on
stderr. On failure use the nonzero exit status and stderr. Offline mode
skips remote provider fetches and missing geodata downloads. A later
online start can discover additional problems.

Schema 1 reports effective rule, proxy (including built-ins) and named
listener counts, DNS enablement, TCP concurrency and probe timing mode.
The `issues` array covers selected TUN fields, platform stack fallbacks,
unsupported DNS parameters, unavailable named DNS outbounds and named
listener restarts. It is not an exhaustive list of unknown YAML keys.
The report omits user names, endpoints, raw URLs and secrets. Treat
separate log output as sensitive.

A successful `PUT /configs` keeps the normal 204 status. When resolved
listener definitions differ from the startup sockets, the header
`X-Rill-Restart-Required: listeners` tells the controller to schedule a
restart. Check `GET /listeners` for the running snapshot. This hint covers
listener definitions, including per-listener users, rather than every
startup-only global option. TUN and DNS have their own live reconcilers.

With `unified-delay: true` the measured interval starts at the HTTP GET
and ends at the response status. The health check still uses one request
and its original deadline, including dial and TLS. With the option off,
delay includes setup. This is an approximation of warm-request timing.

## Locate a delay

On 64-bit atomic targets, `GET /metrics` exposes process-wide cumulative
histograms in seconds. Use a range of snapshots for a time window.
For example, the p95 over five minutes is

```promql
histogram_quantile(0.95, sum by (stage, le) (rate(rill_stage_seconds_bucket[5m])))
```

| Stage | Scope |
|---|---|
| `dns_exchange` | Completed DNS upstream exchanges, excluding cancelled races and local answers |
| `routing` | Successful lazy rule selection including any required enrichment |
| `dial` | TCP adapter dial, including retries and any internal handshakes |
| `tls` | Completed BoringSSL handshakes, including health and DNS traffic |
| `first_download` | Start of lazy routing to first forwarded downstream bytes |
| `network_refresh` | Route scan through session refresh and exclusion reconciliation, including retries |

Stages overlap. Do not sum them. First download includes client think time
and can be a TLS record. It does not measure browser HTTP TTFB inside an
encrypted tunnel. Routing and first download cover the shared TCP relay
and plain HTTP paths. Network refresh excludes the wait for detection
and does not verify connectivity to an external service.

`rill_events_total{kind="…"}` counts cache probes, stale answers, DNS pool
opens, reuses and retries, completed DNS exchange errors, TLS errors, TCP
dial retries and final errors by category, and network changes. A cache
probe may find one fresh family and the resolver may probe again. Stale
hits use a separate lookup. These are operation counts, not a count of
client queries. New series contain no destination labels.

## Repeat the checks

```sh
python3 tests/desktop_smoke.py target/release/rill --mihomo /path/to/mihomo --rounds 100
python3 tests/desktop_smoke.py target/release/rill --dns-delay-ms 150 --response-delay-ms 250
python3 bench/dot_reuse.py /path/to/baseline target/release/rill --queries 100
python3 bench/macos_idle.py /path/to/baseline target/release/rill --seconds 60
```

The smoke test uses temporary homes, local DNS and HTTP servers, and a
loopback mixed listener. Each round changes and restores the final rule,
checks the API and sends a request. The optional reference runs the same
scenario. The delay options introduce fixed waits at the loopback servers.

The DoT benchmark uses OpenSSL to create a temporary certificate and
disables verification only for the loopback fixture. It counts server
handshakes and times unique A queries through the local controller.
Results include HTTP overhead and exclude public network latency.

The macOS sampler reports CPU time, wakeups, RSS and physical
footprint of a quiet mixed listener. It cannot measure battery life or
TUN wakeups. Run timed comparisons without concurrent builds.

The Linux release check uses `tests/tun-global/tun-e2e.sh` on a disposable
runner. It needs root, TUN support, iproute2 and dig. The test creates
and removes namespaces named `rt-host` and `rt-net`. Use a dedicated host
where those names are free.
