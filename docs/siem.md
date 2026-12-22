# SIEM integration

Yes. MustQL can send findings and alerts to any SIEM that accepts JSON, syslog, CEF, LEEF, OCSF, HEC, or a webhook. Those are the common ingest paths for Splunk, Microsoft Sentinel, Elastic, IBM QRadar, CrowdStrike Falcon Next-Gen SIEM, Google Security Operations, and most other platforms.

MustQL does not need a custom app inside each SIEM to be useful. The SIEM collects the events. Optional vendor connectors only change the transport.

## Portable formats

```bash
mustql scan --format ndjson --out findings.ndjson
mustql scan --format cef --out findings.cef
mustql scan --format leef --out findings.leef
mustql scan --format ocsf --out findings.ocsf.json
mustql scan --format ecs --out findings.ecs.json
mustql scan --format syslog --out findings.syslog
mustql scan --format hec --out findings.hec.ndjson
mustql scan --format sarif --out findings.sarif
```

| Format | Why a SIEM can use it |
| --- | --- |
| NDJSON / JSON | Universal HTTP, file, and HEC ingest |
| CEF | ArcSight, Sentinel `CommonSecurityLog`, many syslog collectors |
| LEEF | IBM QRadar |
| OCSF | Shared finding schema used by newer security lakes and SIEMs |
| ECS | Elastic Common Schema |
| Syslog | RFC 5424 messages that wrap CEF |
| HEC | Splunk HTTP Event Collector and CrowdStrike Falcon Next-Gen SIEM |
| SARIF | Code scanning platforms and some SOAR tools |

List them with `mustql siems`.

## Send findings

```bash
mustql scan --send webhook --url https://siem.example/ingest
mustql scan --send syslog
mustql scan --send splunk
mustql scan --send elastic
mustql scan --send sentinel
mustql scan --send qradar
mustql scan --send crowdstrike
```

You can also write a file first, then send it:

```bash
mustql scan --format json --out findings.json
mustql send --input findings.json --to splunk
```

Credentials stay in environment variables. Do not put tokens in the repository.

## Splunk

Set:

```text
MUSTQL_SPLUNK_HEC_URL=https://splunk.example:8088/services/collector
MUSTQL_SPLUNK_HEC_TOKEN=...
```

Then:

```bash
mustql scan --send splunk
```

Events arrive with `sourcetype=mustql:finding`. Example search:

```spl
sourcetype=mustql:finding severity=error
| table time repo file line rule_id message path
```

## Microsoft Sentinel

Preferred path: Azure Monitor Logs Ingestion API.

```text
MUSTQL_SENTINEL_DCE=https://<dce>.ingest.monitor.azure.com
MUSTQL_SENTINEL_DCR=dcr-xxxxxxxx
MUSTQL_SENTINEL_STREAM=Custom-MustQLFindings_CL
MUSTQL_SENTINEL_TOKEN=...
```

Or set `MUSTQL_AZURE_TENANT_ID`, `MUSTQL_AZURE_CLIENT_ID`, and `MUSTQL_AZURE_CLIENT_SECRET`.

```bash
mustql scan --send sentinel
```

Example KQL:

```kusto
MustQLFindings_CL
| where severity == "error"
| project TimeGenerated, repo, file, line, rule_id, message, path
```

Alternate path: send CEF over syslog to a collector that writes `CommonSecurityLog`.

```kusto
CommonSecurityLog
| where DeviceVendor == "MustQL"
| project TimeGenerated, FilePath, Activity, Message
```

## Elastic

```text
MUSTQL_ELASTIC_URL=https://elastic.example:9200
MUSTQL_ELASTIC_INDEX=mustql-findings
MUSTQL_ELASTIC_API_KEY=...
```

```bash
mustql scan --send elastic
```

Documents use ECS fields such as `rule.id`, `file.path`, and `vulnerability.severity`.

## IBM QRadar

QRadar accepts LEEF over syslog.

```text
MUSTQL_SYSLOG_HOST=qradar.example
MUSTQL_SYSLOG_PORT=514
MUSTQL_SYSLOG_PROTO=udp
```

```bash
mustql scan --send qradar
```

## CrowdStrike Falcon Next-Gen SIEM

Falcon Next-Gen SIEM ingests third-party findings through an HEC/HTTP Event data connector. MustQL posts Splunk-compatible HEC events to that connector.

1. In the Falcon console, go to **Next-Gen SIEM > Data ingestion > Data connectors**.
2. Add the **HEC/HTTP Event** data connector.
3. Assign a JSON parser, or the sample parser in `examples/siem/crowdstrike-parser.cql`.
4. Copy the connector API URL and API key. The key is shown once.

Set:

```text
MUSTQL_CROWDSTRIKE_HEC_URL=https://<url-key>.ingest.us-1.crowdstrike.com/services/collector
MUSTQL_CROWDSTRIKE_HEC_TOKEN=...
```

Or set `MUSTQL_CROWDSTRIKE_URL_KEY` and `MUSTQL_CROWDSTRIKE_REGION` (`us-1`, `us-2`, `eu-1`, or `us-gov-1`).

```bash
mustql scan --send crowdstrike
mustql scan --intel --send crowdstrike
```

MustQL sends `Authorization: Bearer <token>` and HEC envelopes with `sourcetype=mustql:finding`. If the connector URL ends in `/services/collector/raw`, that path is kept.

You can also write HEC NDJSON for Falcon LogScale Collector to ship:

```bash
mustql scan --format hec --out findings.hec.ndjson
```

Syslog collectors can forward CEF into the same HEC connector:

```bash
mustql scan --format syslog --out findings.syslog
mustql scan --send syslog
```

Example Advanced Event Search queries:

```text
#connector=* sourcetype=mustql:finding
| table([@timestamp, rule_id, severity, file, line, cve, cwe, message])
```

```text
Vendor.rule_id="mustql/remote-to-eval"
| table([@timestamp, Vendor.file, Vendor.line, Vendor.message, Vendor.path])
```

Standalone Falcon LogScale uses a different ingest API. Next-Gen SIEM uses the HEC data connector path above.

## Google Security Operations and other SIEMs

Use OCSF or NDJSON over a webhook, or CEF over syslog. If the SIEM can collect a file, drop `findings.ndjson` or `findings.cef` on the collector path.

```bash
mustql scan --format ocsf --out findings.ocsf.json
mustql scan --send webhook --url https://ingest.example/mustql
```

## What “plugged into a SIEM” means

1. CI or a scheduled job runs `mustql extract`, `mustql scan`, and `mustql send`.
2. The SIEM stores the events.
3. Analysts hunt with the SIEM’s own language: SPL, KQL, EQL, AQL, or CrowdStrike Query Language.
4. Correlation rules turn MustQL findings into alerts.

MustQL remains the code-query engine. The SIEM remains the system of record for alerts.
