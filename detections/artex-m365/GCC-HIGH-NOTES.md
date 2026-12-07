# GCC High notes

These notes come from the query comments and from the tables each query reads. They were not checked against a live GCC High tenant. Microsoft was not asked to confirm table availability. Treat every gap below as unverified until you run the query in your tenant.

## Azure Government

GCC High uses the Azure Government cloud. Point the Azure CLI at that cloud before `az deployment group create` or any other Azure CLI command for this tenant:

```bash
az cloud set --name AzureUSGovernment
```

Confirm you are on Azure Government (`az cloud show`) before you deploy `iac/bicep/main.bicep`. The commercial cloud will not see a GCC High resource group.

`raw.githubusercontent.com` may be unreachable from GCC High, so queries 08, 09, and 10 cannot load the published IP CSV. Use the inline fallback already in each of those queries:

```kql
let IocIps = dynamic([]);
```

An empty list adds no IOC hits. Leave that fallback in place when the CSV host is blocked.

Confirm table availability in the Sentinel workspace before you enable a rule. `CloudAppEvents`, `IdentityInfo`, `IdentityLogonEvents`, and the `Device*` tables must exist in that workspace. The sections below name the table each query reads. A missing table fails the query. Whether those tables are populated in a given GCC High tenant is unknown until you run the query there.

## Identity 01 through 07

Queries 01 through 07 read `CloudAppEvents`. Query 07 also reads `IdentityInfo`. `IdentityInfo` rows appear only when their timestamp is inside the lookback.

Entra sign-in tables are often absent. Names seen in the source comments are `AADSignInEventsBeta`, `AADSpnSignInEventsBeta`, `EntraIdSignInEvents`, and `EntraIdSpnSignInEvents`. Query 04 records Conditional Access and authentication-method changes in `CloudAppEvents`. It cannot show whether a later sign-in was affected.

`IdentityDirectoryEvents` needs Microsoft Defender for Identity (MDI). Without MDI that table is empty. That limits cloud-only coverage in three queries:

- Query 03. On-prem directory role assignment is not in `CloudAppEvents`.
- Query 05. On-prem password-reset bursts are not in `CloudAppEvents`.
- Query 06. On-prem user-creation bursts are not in `CloudAppEvents`.

Queries 01 and 02 do not read `OAuthAppInfo`. An empty `OAuthAppInfo` table does not block them. They also do not show a standing app inventory.

## Identity 08 through 10

Queries 08 and 09 read `CloudAppEvents`. Query 08 uses the ISP column for hosting-provider mailbox reads. A true unfamiliar-IP baseline needs Entra sign-in tables. Those tables are often absent, so this query does not build that baseline.

Query 10 reads `IdentityLogonEvents`. That table may be missing or partial in GCC High. The failed-logon and hosting-ISP branches return nothing when the table or the ISP column is empty. Entra sign-in tables and `IdentityDirectoryEvents` are not queried. Risky sign-in detail and an unfamiliar-ISP baseline are out of reach when those sources are absent. MDI is often not present.

The operator IP list in 08, 09, and 10 is empty. An empty list adds no IOC hits.

## Section E

E01, E02, E04, E05, E06, E07, E08, E09, and E10 read `DeviceProcessEvents`.

E03 and E11 read `DeviceNetworkEvents`.

E12 reads `DeviceFileEvents`.

Those tables need a healthy Microsoft Defender for Endpoint sensor. Until a sensor reports, `Device*` tables are empty and E01 through E12 return no rows.

Entra sign-in tables and `IdentityDirectoryEvents` (MDI) are often absent. That limits E01 through E07 as follows.

- E01 matches Kerberoast and AS-REP roast tooling in process creation. Windows Security 4768, 4769, and 4771 are not process events. Ticket encryption type and a short ticket burst cannot be evaluated here. Kerberos username enumeration has no `Device*` equivalent in this query.
- E02 matches AD recon tooling on the command line. Mass directory reads (4662) and expensive LDAP (1644) need Windows Security auditing or MDI. Those bursts cannot be counted when `IdentityDirectoryEvents` is empty.
- E03 matches scripted LDAP connections. It needs `DeviceNetworkEvents`. It does not use MDI.
- E04 matches DCSync tooling, including the public replication-rights GUIDs on the command line. A real DCSync is Security 4662 and is not in `DeviceProcessEvents`. Without MDI, `IdentityDirectoryEvents` stays empty.
- E05 matches LAPS password tooling. A real LAPS read is Security 4662 on computer object type `bf967a86-0de6-11d0-a285-00aa003049ba`. The read burst needs that audit or MDI. This query does not see it.
- E06 matches AD CS ESC1 tooling (Certipy and Certify). CA audit events 4886, 4887, 4899, and 4900 are not in `DeviceProcessEvents`. Without MDI they are not in this query.
- E07 matches `webhook.site` in a process command line. It needs `DeviceProcessEvents`. DNS and URL coverage for that host is not in this package.

E08 through E12 have the same sensor dependency. E08 and E11 do not use MDI. E09, E10, and E12 do not read `IdentityDirectoryEvents`.

## Held-back IOC queries

The `ioc/` folder and section E13 and E14 are not in this package. Those queries also use `EmailEvents`, `EmailUrlInfo`, `EmailAttachmentInfo`, `UrlClickEvents`, `IdentityLogonEvents`, and `DeviceEvents`. Those tables may be missing or partial in GCC High. This note does not include the queries.

Source comments also name `DeviceInfo`, `DeviceLogonEvents`, and `DeviceRegistryEvents` on the held-back endpoint IOC path. Those tables have the same sensor dependency. That list was not re-checked beyond the source comments.

## Unverified

No GCC High tenant was queried.

Current GCC High table lists were not re-checked against Microsoft documentation.

Whether `CloudAppEvents`, `IdentityInfo`, and `IdentityLogonEvents` are populated in a given GCC High tenant is unknown until you run 01 through 10.

Whether any `Device*` table has rows is unknown until a sensor reports.
