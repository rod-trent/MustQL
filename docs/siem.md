# SIEM integration

Yes. MustQL can send findings and alerts to any SIEM that accepts JSON, syslog, CEF, LEEF, OCSF, or a webhook. Those are the common ingest paths for Splunk, Microsoft Sentinel, Elastic, IBM QRadar, Google Security Operations, and most other platforms.

MustQL does not need a custom app inside each SIEM to be useful. The SIEM collects the events. Optional vendor connectors only change the transport.

## Portable formats

```bash
mustql scan --format ndjson --out findings.ndjson
mustql scan --format cef --out findings.cef
mustql scan --format leef --out findings.leef
mustql scan --format ocsf --out findings.ocsf.json
mustql scan --format ecs --out findings.ecs.json
mustql scan --format syslog --out findings.syslog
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

## Google Security Operations and other SIEMs

Use OCSF or NDJSON over a webhook, or CEF over syslog. If the SIEM can collect a file, drop `findings.ndjson` or `findings.cef` on the collector path.

```bash
mustql scan --format ocsf --out findings.ocsf.json
mustql scan --send webhook --url https://ingest.example/mustql
```

## What “plugged into a SIEM” means

1. CI or a scheduled job runs `mustql extract`, `mustql scan`, and `mustql send`.
2. The SIEM stores the events.
3. Analysts hunt with the SIEM’s own language: SPL, KQL, EQL, or AQL.
4. Correlation rules turn MustQL findings into alerts.

MustQL remains the code-query engine. The SIEM remains the system of record for alerts.
