# ARTEX Microsoft 365 detections

Standalone KQL hunting queries. Each file is one query. The lookback is `ago(1h)`. Widen that window when you hunt further back.

## Defender XDR

Open the Microsoft Defender portal. Go to Advanced hunting. Paste one `.kql` file. Run it.

The portal time range and the `ago()` filter both apply. Set the time range so it covers the lookback, or the query returns no rows.

## Microsoft Sentinel

Open the Log Analytics workspace. Go to Logs. Paste the same query.

`CloudAppEvents`, `IdentityInfo`, `IdentityLogonEvents`, and the `Device*` tables must already be in the workspace. They arrive through the Microsoft Defender XDR connector, or an equivalent connector. A missing table fails the query.

## Deploy with Bicep

Prerequisites:

- A resource group that already contains a Microsoft Sentinel workspace.
- The Microsoft Defender XDR connector, or an equivalent connector, writing `CloudAppEvents`, `IdentityInfo`, `IdentityLogonEvents`, and the `Device*` tables into that workspace. A missing table fails a scheduled rule.

`iac/bicep/main.bicep` deploys one scheduled analytics rule per `.kql` file. Rules deploy disabled by default (`enabled = false` in `main.bicep` and in `main.bicepparam`). Review each query before you set `enabled` to true.

From this directory, with placeholder names:

```bash
az deployment group create \
  --name artex-m365-rules \
  --resource-group <resource-group> \
  --template-file iac/bicep/main.bicep \
  --parameters iac/bicep/main.bicepparam \
  --parameters workspaceName=<sentinel-workspace>
```

Replace `<resource-group>` and `<sentinel-workspace>` with your resource group and Log Analytics workspace names.

This template creates Microsoft Sentinel scheduled analytics rules only. Defender XDR custom detections are created in the Microsoft Defender portal from the same KQL. Paste each `.kql` file into a custom detection rule there. The Bicep deployment does not create those portal rules.

Read `GCC-HIGH-NOTES.md` before you deploy in GCC High.

## What is here

`identity/` has queries 01 through 10.

Queries 01 through 07 read `CloudAppEvents`. Query 07 also reads `IdentityInfo`. Queries 08 and 09 read `CloudAppEvents`. Query 10 reads `IdentityLogonEvents`.

`section-e/` has queries E01 through E12. They read `DeviceProcessEvents`, `DeviceNetworkEvents`, or `DeviceFileEvents`. Those tables need a healthy Microsoft Defender for Endpoint sensor. Until a sensor reports, the tables are empty and these queries return no rows.

## Held back

The IP list now ships from `ioc/`. Queries 08, 09, and 10 match those addresses and are for review only.

This package does not include section E13 or E14. It does not include a runner script.

Air-gapped or GCC High tenants that cannot fetch the published CSV use the inline fallback in each query:

```kql
let IocIps = dynamic([]);
```

Read `GCC-HIGH-NOTES.md` before you run these queries in GCC High.

Rule ids for this package are mapped in `../RULE-INDEX.md`.

## License

Apache-2.0. See the repository `LICENSE` and `NOTICE` in this directory.
