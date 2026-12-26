# Monitor VERNIMP in Grafana

[Prometheus setup](../prometheus/README.md) · [Scrape recovery](../../RUNBOOK.md#recover-a-missing-metrics-scrape)

[VERNIMP operations](vernimp.json) is a classic Grafana dashboard (schema 39) with built-in Stat and Table panels. It reads an existing Prometheus data source. It creates no alerts and makes no requests to the console. The separate [Prometheus rules](../prometheus/vernimp.rules.yml) handle notifications through your monitoring system.

## Import in a lab

1. Check the [example job](../prometheus/prometheus.yml) in Prometheus. The dashboard expects `job="vernimp"`, a nonempty `instance` label per target and support for `present_over_time` and `absent_over_time`. For another job name, change every job selector in a local copy, including the instance variable's query and definition. Keep separate console credentials in the scraper.
2. Use a restricted Grafana folder and a read-only Prometheus data source. Viewers may see object IDs and data across teams. Dashboard filters provide no access control. Leave certificate display names off. Grafana needs no VERNIMP token.
3. Choose *Dashboards → New → Import*, upload [vernimp.json](vernimp.json) and select the folder. If UID `vernimp-overview` already exists, choose a new UID and title for the trial. Preserve any previous dashboard before replacing it.
4. Choose **Import**. On the dashboard, select the lab source under **Prometheus**, then choose one or more targets or **All** under **Instance**. The selector uses Prometheus's `up` so failed targets remain selectable. The default view refreshes every minute. Values are snapshots at the end of the selected time range.

## Check the result

In **Explore**, run `up{job="vernimp"}` and `vernimp_build_info{job="vernimp"}` against the same source. Both must be 1 for the same instance to show **Reporting**. Select one instance and check that all panels exclude the others. Switch back to **All** and compare the list with the expected targets.

| Scrape status | Meaning and action |
| --- | --- |
| Scrape failed | Prometheus reports `up=0`. Check the target's last error and follow [scrape recovery](../../RUNBOOK.md#recover-a-missing-metrics-scrape). |
| Build info missing | The scrape succeeded without the expected build gauge. Check the destination and metric filtering. |
| Target missing | Prometheus has no current `up` sample for a target seen in the preceding 24 hours. Check service discovery and the job configuration. |
| No targets | No selected target has an `up` sample in that window. Check the source, job and instance filter. After 24 hours a missing target can disappear from a mixed selection. |
| Query error or no data in the status panel | Treat the state as unknown. Check data source access, the query inspector and the time range. |

The other panels only include reporting instances. A missing row during an outage cannot establish recovery. If the scraper drops individual metrics, even a successful scrape can mislead. Check that the job retains all VERNIMP metrics.

- **Open alerts** sums open conditions per instance and shows zero when none remain. Compare **Open alerts by condition** with **Activity → Alerts** with **Show** set to **Open**. A condition disappears when its last alert closes.
- **Certificate expiry** shows days remaining by certificate ID. Review values at or below seven days. Negative values mean expired. Paused and revoked certificates can appear. Certificates without an expiry have no row. Compare **Certificate inventory** with stored states. Use **Check live** on the binding to verify what a listener serves.
- **Agent polls** shows seconds since the last poll at scrape time. Check **Systems → Agents** above 600 seconds. Revoked agents and hosts that never polled have no row.

The sample rules wait two minutes before firing. The dashboard shows the latest measurements without that delay.

## Test offline

Run `promtool test rules vernimp.test.yml` in this directory. The [synthetic cases](vernimp.test.yml) cover the six queries, including a failed scrape, missing build information, a vanished target, no targets, an expired certificate, an overdue agent and a closed alert. The Go metrics tests compare the expanded expressions with the dashboard and check the selectors against a local test collection.

## Roll back

Delete the imported dashboard or restore the saved version if you replaced one. Confirm the previous dashboard still opens and the Prometheus job still scrapes. Leave shared sources, rules and credentials in place. To retire the scraper separately, follow [Remove the integration](../prometheus/README.md#rotate-or-remove-the-integration).
