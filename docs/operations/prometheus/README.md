# Monitor VERNIMP with Prometheus

[Operations](../README.md) · [Grafana dashboard](../grafana/README.md) · [Scrape recovery](../../RUNBOOK.md#recover-a-missing-metrics-scrape)

The console serves read-only Prometheus text format 0.0.4 at `GET /metrics`. No agent, new listener or general API account is needed. A successful scrape reports stored state. Only a separate live probe can verify what a service presents.

## Configure one lab console

1. Open **Settings → Monitoring → Prometheus metrics**. Record the **Scrape URL**. Leave **Certificate display names** off. Metrics include object IDs and may cover more than one team. Restrict access to the collector, its storage and any downstream receivers.
2. Use the existing metrics credential if an approved scraper already holds it. Otherwise an administrator can choose **Generate token…**. Store the one-time value in a protected file readable by the scraper, outside the repository. The file contains just the token. Never put it in a URL, command, environment variable or configuration snippet.
3. Copy [vernimp.rules.yml](vernimp.rules.yml) beside the Prometheus configuration. Merge the two list entries from [prometheus.yml](prometheus.yml) into the existing lists. Replace `console.example.invalid:8443` with the console host and port. Set the token file path and the path to the public CA bundle for the console. Omit `tls_config` when the system trust store already covers it. Keep certificate verification enabled and redirects off.
4. Check the merged configuration with `promtool check config /etc/prometheus/prometheus.yml` using the actual configuration path. Reload the collector through its normal operating procedure. Check the target and both `up{job="vernimp"}` and `vernimp_build_info{job="vernimp"}`. Each should be 1 for the same instance. Check that the rule group is loaded. Route alerts through the monitoring system's existing notification policy.

Keep the job name `vernimp` or change the selectors and tests together. For each additional console use a separate job, credential and matching rule group. Never share one token between targets.

## Equivalent collector settings

Any compatible collector can request the displayed HTTPS URL once a minute with a ten-second timeout. Send one `Authorization` header using the Bearer scheme and the dedicated token from a protected credential store. Verify hostname and trust, reject redirects and discard failed responses. Track scrape success separately. Prometheus adds `up`, `job` and `instance` locally. Other collectors need their own target identity and success signal.

| Example alert | Signal sustained for two minutes | Operator check |
| --- | --- | --- |
| `VernimpScrapeUnavailable` | A failed scrape, missing build information or no target for the job | Follow [scrape recovery](../../RUNBOOK.md#recover-a-missing-metrics-scrape). |
| `VernimpCertificateExpiry` | `vernimp_certificate_expiry_days` ≤ 7, including negative values | Review the certificate ID, renewal status and approvals. The gauge has no state filter and may include paused or revoked inventory. Certificates without an expiry have no sample. |
| `VernimpOpenAlerts` | Sum of `vernimp_open_alerts` above zero per instance | Review **Activity → Alerts** with **Show** set to **Open**. A condition disappears once its last open alert closes. |
| `VernimpWorkerPollOverdue` | `vernimp_worker_last_poll_age_seconds` above 600 | Review the host ID and connectivity. Revoked workers and hosts that have never polled have no sample. |

Adjust the sample thresholds to local renewal windows and worker polling schedules. The rules omit certificate display names and alert details. They do not initiate renewal or delivery.

## Test without a console

Run these commands from this directory with Prometheus's `promtool`. They read only the rules and [synthetic series](vernimp.test.yml). No token, listener or certificate is needed.

```sh
promtool check rules vernimp.rules.yml
promtool test rules vernimp.test.yml
```

The cases cover failed and incorrect targets, a missing job, threshold boundaries, pending and firing alerts, and recovery. The repository's Go metrics tests also check these files against the exporter using a local synthetic database.

## Rotate or remove the integration

**Rotate token…** invalidates the previous value immediately. Coordinate all scrapers, replace their protected files atomically, reload as required and confirm a successful scrape. After a restore, generate a new token before resuming. If the new value is lost, an administrator must rotate again.

To roll back, remove this job and its rule file entry together, check and reload the previous configuration, then remove the unused credential file. When no other scraper depends on the token, an administrator can select **Revoke token…** to disable the endpoint.
