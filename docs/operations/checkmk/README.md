# Monitor VERNIMP with a Checkmk local check

[Operations](../README.md) · [Metrics access](../prometheus/README.md) · [Scrape recovery](../../RUNBOOK.md#recover-a-missing-metrics-scrape)

Use one Linux Checkmk agent host per console. A collector publishes a fresh copy of the console's raw `GET /metrics` response on that host. The [local check](../../../cmd/vernimp-checkmk/main.go) reads it and prints one service named **VERNIMP** with four counts. It opens no connection, reads no credential and changes no VERNIMP state. This optional agent-side setup adds no server setting or role.

## Try it offline

From the repository root with the pinned Go toolchain and cached test dependencies, run the following in a shell on the build host.

```sh
GOPROXY=off GOTOOLCHAIN=local go test -p=1 -count=1 ./cmd/vernimp-checkmk
GOPROXY=off GOTOOLCHAIN=local go build -o ./vernimp-checkmk ./cmd/vernimp-checkmk
./vernimp-checkmk --stdin < cmd/vernimp-checkmk/testdata/healthy.prom
```

Expect one line starting with `0 "VERNIMP" vernimp_expiring=0`. The tests exercise the real metrics handler with a temporary synthetic database and an in-memory HTTP recorder. No listener or console is required. The `--stdin` option checks content only. Use it for fixtures. Run the installed check without arguments so it checks freshness.

## Publish the snapshot in a lab

1. On the console, open **Settings → Monitoring → Prometheus metrics**. Confirm the direct HTTPS scrape URL. Leave certificate display names off. Follow [metrics access](../prometheus/README.md#configure-one-lab-console) for the approved collector credential. Generating a replacement invalidates the existing one for all scrapers.
2. On the agent host, use the service manager to create `/run/vernimp-checkmk` at each boot. Restrict writes to the collector and grant the agent read access to the snapshot only. Protect the directory from other users. The raw body can include IDs and inventory across teams.
3. Every minute publish a complete HTTP 200 response as `/run/vernimp-checkmk/metrics.prom` using an atomic rename in that directory. Preserve the raw UTF-8 Prometheus text including `# TYPE` lines and the final newline. Do not combine instances or use a Prometheus query result. Remove the snapshot on failure. Never refresh the timestamp of cached data.
4. If the existing collector cannot save the body, the example below can run under a dedicated collector account on Linux. Use a private directory with the agent's read-only group and setgid bit (mode 2750). Have the secret store provide `/etc/vernimp-checkmk/authorization.header` as a collector-only file (mode 0600) with one Authorization header using the Bearer scheme and the dedicated metrics token. Keep it outside the repository, scripts, command arguments, environment and logs. Set the example URL and trusted public CA file locally. Keep redirects off and TLS verification on.

```sh
#!/bin/sh
set -eu
umask 077
dir=/run/vernimp-checkmk
dest=$dir/metrics.prom
tmp=$(mktemp "$dir/.metrics.XXXXXXXX")
trap 'rm -f -- "$tmp"' EXIT
if code=$(curl -q --silent --proto '=https' --noproxy '*' --max-time 10 \
    --max-filesize 8388608 --cacert /etc/vernimp-checkmk/console-ca.pem \
    --header @/etc/vernimp-checkmk/authorization.header \
    --output "$tmp" --write-out '%{http_code}' \
    https://console.example.invalid:8443/metrics) && [ "$code" = 200 ]; then
    chmod 0640 "$tmp"
    mv -f -- "$tmp" "$dest"
else
    rm -f -- "$dest"
    exit 1
fi
```

Schedule only one collector for the file. Monitor its exit status. Pause on authentication or rate-limit errors and follow [scrape recovery](../../RUNBOOK.md#recover-a-missing-metrics-scrape) before resuming. If the collector stops, the check rejects the old snapshot after two minutes.

## Discover the service

Build for the agent host's Linux architecture. Install the executable as a root-owned file in the agent's local check directory, commonly `/usr/lib/check_mk_agent/local/vernimp-checkmk` (mode 0755). Keep the collector and credential files outside this directory. Run the binary once as the agent account. In Checkmk, run service discovery on that host, accept **VERNIMP** and activate the changes. Check for an existing service of the same name first.

| State | Condition at the last scrape | Action |
| --- | --- | --- |
| 0 OK | All four counts are zero. Empty inventory and no reporting workers are valid. | Confirm expected coverage in the console. |
| 1 WARN | At least one certificate has more than zero and at most seven days left, an alert is open, or a worker last polled over 600 seconds ago. | Check **Certificates**, **Activity → Alerts** with **Show** set to **Open**, and the affected agents. |
| 2 CRIT | At least one certificate has zero or fewer days left. Takes precedence over warnings. | Review affected inventory, renewal and delivery. Check each live binding separately. |
| 3 UNKNOWN | Snapshot missing, unreadable, over 8 MiB, dated in the future, older than 120 seconds, malformed or missing required metrics. | Check the collector, local clock, permissions and [scrape status](../../RUNBOOK.md#recover-a-missing-metrics-scrape). No counts are emitted. |

The performance values are `vernimp_expiring` and `vernimp_expired` from `vernimp_certificate_expiry_days`, the sum of `vernimp_open_alerts` and `vernimp_overdue_workers` from `vernimp_worker_last_poll_age_seconds`. The check requires the inventory gauges `vernimp_certificates` and a single `vernimp_build_info` value of 1. The first field of the line carries the state. Thresholds apply immediately to each snapshot. Use Checkmk's notification policy for delays.

Expiry includes paused or revoked inventory with an expiry date. An unissued certificate without a version contributes no expiry. Revoked workers and those that never polled contribute no poll age. The snapshot reports stored state. Only a separate live probe can verify what a listener serves.

## Remove the integration

Remove the executable, rediscover the host, remove the vanished service and activate changes. Stop the dedicated collector schedule and remove its snapshot and private header file if unused. Keep shared metrics access in place while other scrapers depend on it.
