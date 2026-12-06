# ARTEX Microsoft 365 detections

Standalone KQL hunting queries. Each file is one query. The lookback is `ago(1h)`. Widen that window when you hunt further back.

## Defender XDR

Open the Microsoft Defender portal. Go to Advanced hunting. Paste one `.kql` file. Run it.

The portal time range and the `ago()` filter both apply. Set the time range so it covers the lookback, or the query returns no rows.

## Microsoft Sentinel

Open the Log Analytics workspace. Go to Logs. Paste the same query.

`CloudAppEvents`, `IdentityInfo`, `IdentityLogonEvents`, and the `Device*` tables must already be in the workspace. They arrive through the Microsoft Defender XDR connector, or an equivalent connector. A missing table fails the query.

## What is here

`identity/` has queries 01 through 10.

Queries 01 through 07 read `CloudAppEvents`. Query 07 also reads `IdentityInfo`. Queries 08 and 09 read `CloudAppEvents`. Query 10 reads `IdentityLogonEvents`.

`section-e/` has queries E01 through E12. They read `DeviceProcessEvents`, `DeviceNetworkEvents`, or `DeviceFileEvents`. Those tables need a healthy Microsoft Defender for Endpoint sensor. Until a sensor reports, the tables are empty and these queries return no rows.

## Held back

This package does not include the `ioc/` folder. It does not include section E13 or E14. It does not include a runner script.

Queries 08, 09, and 10 keep their behavioral logic. The IP indicator list in each file is empty:

```kql
let IocIps = dynamic([]);
```

The operator may add their own indicators. This package ships no IP addresses.

Read `GCC-HIGH-NOTES.md` before you run these queries in GCC High.

Rule ids for this package are mapped in `../RULE-INDEX.md`.

## License

Apache-2.0. See the repository `LICENSE` and `NOTICE` in this directory.
