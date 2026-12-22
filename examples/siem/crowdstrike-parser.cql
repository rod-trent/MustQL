// MustQL parser for CrowdStrike Falcon Next-Gen SIEM.
// Assign this parser to the HEC/HTTP Event data connector.

parseJson(prefix="Vendor.")
| parseTimestamp(field="Vendor.time", format="yyyy-MM-dd'T'HH:mm:ssX")
| #Vendor := "mustql"
| #event.module := "mustql"
| event.module := "mustql"
| event.dataset := "mustql.finding"
| event.kind := "alert"
| observer.type := "mustql"
| rule.id := Vendor.rule_id
| rule.name := Vendor.rule_name
| file.path := Vendor.file
| message := Vendor.message
| event.severity := case {
    Vendor.severity == "note" | Vendor.severity == "low" => 20;
    Vendor.severity == "warning" | Vendor.severity == "medium" => 50;
    Vendor.severity == "error" | Vendor.severity == "high" => 80;
    Vendor.severity == "critical" => 90;
    * => 50;
  }
