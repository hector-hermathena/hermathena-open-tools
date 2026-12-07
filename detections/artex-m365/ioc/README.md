# FBI IC3 ARTEX IP watchlist

Indicators in `fbi-ic3-artex-ips.csv` are IPv4 addresses published by the
FBI Internet Crime Complaint Center (IC3). Columns are `ip`, `source_id`,
`published`, and `source_url`. The file has one row per IP.

## Provenance

- I-120526-PSA, published 2026-12-05, 102 IPs from the PSA body. 102 CSV rows use this source.
  https://www.ic3.gov/PSA/2026/PSA261205
- IC3-CSA-261113, published 2026-11-13, 24 IPs from the Nov 13 CSA CSV. 24 CSV rows use this source.
  https://www.ic3.gov/CSA/2026/261113.csv

Combined unique IPs: 126. Overlap between the two sources: 0.
An IP present in both sources is kept once, under I-120526-PSA.

The PSA references a STIX JSON attachment but none was linked on the IC3
page when fetched on 2026-12-07, so the IPs come from the PSA body and the
Nov 13 CSA CSV.

## Use

FBI caution that cloud and virtual IPs may be reassigned, so treat these as
historically observed and corroborate with current telemetry before blocking.

The publisher has not checked these against any production telemetry. Use
for match and review only, never auto-block.
