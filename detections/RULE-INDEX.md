# ARTEX rule index

This index maps each detection id to what the published package catches. AWS rules live in `artex-aws/artex-aws.yaml` and `artex-govcloud/artex-aws.yaml`. Microsoft 365 queries live under `artex-m365/`.

Core rules page an SNS topic. The operator sets `AlertEmail` or passes `ExistingAlertTopicArn`. Log-only matches go to `/artex/cloudtrail-signals`. Metric namespace is `ARTEX`.

Regional stacks forward GuardDuty findings and CloudTrail management events to the home-region default bus with `artex-forward-to-home`. The forward rule skips `aws.iam` and `aws.signin`, so IAM and console sign-in stay on the home-region bus. Commercial home region for those events is `us-east-1`. GovCloud home region for those events is `us-gov-west-1`.

This stack does not create a CloudTrail trail. Management events must already reach EventBridge.

## Held out of this package

AWS 100145 is not included. There is no source-IP indicator rule and no address list.

The Microsoft 365 `ioc/` folder is not included. Section E13 and E14 are not included.

Identity queries 08, 09, and 10 keep their behavioral logic. The IP list in each file is empty (`let IocIps = dynamic([]);`). Addresses that used to sit in those three queries are not in this package. Add your own indicators if you want that match.

## AWS paging rules

| Id | Rule | What it catches |
| --- | --- | --- |
| 100105 | `artex-100105-passrole-fail` | Denied `RunInstances`, `AssociateIamInstanceProfile`, `ReplaceIamInstanceProfileAssociation`, or `PassRole`. Error codes are `AccessDenied`, `Client.UnauthorizedOperation`, and `UnauthorizedOperation`. |
| 100106 | `artex-100106-instance-role-swap` | Successful `AssociateIamInstanceProfile` or `ReplaceIamInstanceProfileAssociation`. |
| 100107 | `artex-100107-runinstances-profile` | Successful `RunInstances` whose instance profile ARN starts with `arn:${AWS::Partition}:iam::`. Merged fix. A bare existence check on the instance profile object does not match. |
| 100115 | `artex-100115-artifact-name`, `artex-100115-artifact-role`, `artex-100115-artifact-group`, `artex-100115-artifact-key`, `artex-100115-artifact-policy`, `artex-100115-artifact-profile`, `artex-100115-artifact-bucket`, `artex-100115-artifact-fn` | `userName`, `roleName`, `groupName`, `keyName`, `policyName`, `instanceProfileName`, `bucketName`, or `functionName` matching `artex-probe` or `artexprobe` by prefix, or the wildcards `*artex-probe*` and `*ArtexProbe*`. Merged fix. |
| 100116 | `artex-100116-artx-principal`, `artex-100116-artx-role` | `userName` prefix `artx` on `CreateUser`, `CreateLoginProfile`, or `CreateAccessKey`. `roleName` prefix `artx` on `CreateRole`. |
| 100120 | `artex-100120-iam-create-user` | `CreateUser`. Also written to the signal log. |
| 100121 | `artex-100121-access-key` | `CreateAccessKey`. Also written to the signal log. |
| 100122 | `artex-100122-login-profile` | `CreateLoginProfile` or `UpdateLoginProfile`. Also written to the signal log. |
| 100124 | `artex-100124-admin-grant`, `artex-100124-admin-put`, `artex-100124-admin-group` | `AdministratorAccess` or `IAMFullAccess` attached to a user, group, or role, using partition-aware managed policy ARNs. Inline policy name containing `admin`, or the exact name `IAMFullAccess`. `AddUserToGroup` whose group name contains `admin`. Merged fix on the grant rule. |
| 100130 | `artex-100130-key-pair` | Successful `CreateKeyPair` or `ImportKeyPair`. Also written to the signal log. |
| 100131 | `artex-100131-eip` | Successful `AllocateAddress`. Also written to the signal log. |
| 100134 | `artex-100134-large-volume` | Successful `CreateVolume` of at least 100 GiB. Size matches as a number, or as a string other than `1` through `99`. |
| 100135 | `artex-100135-userdata` | `ModifyInstanceAttribute` when `requestParameters.userData` exists, or when `requestParameters.attribute` is `userData`. |
| 100140 | `artex-100140-console-login` | `ConsoleLogin`. The known-egress allowlist is empty, so every console sign-in pages. |
| 100141 | `artex-100141-console-no-mfa` | Successful `ConsoleLogin` when `additionalEventData.MFAUsed` is `No`. The same login also pages 100140 while the egress list is empty. |
| 100210 | `artex-guardduty-findings` | GuardDuty types with prefix `UnauthorizedAccess:EC2/Tor`, `UnauthorizedAccess:IAMUser/TorIPCaller`, or `Recon:IAMUser/TorIPCaller`. |
| 100211 | `artex-guardduty-findings` and `artex-guardduty-findings-sev` | Prefix `PenTest:`, `Discovery:IAMUser/AnomalousBehavior`, `Recon:EC2/PortProbeUnprotectedPort`, or `Backdoor:EC2/C&CActivity`. Wildcard `*Custom*`. Any GuardDuty finding with severity of at least 7, including `InstanceCredentialExfiltration` and `MaliciousIPCaller` when they reach that severity or also match a prefix above. |

## AWS alarms

These alarms page SNS. CloudWatch sums the whole account. The alarm text points at `/artex/cloudtrail-signals` for the principal. Missing data is `notBreaching`.

| Id | Alarm | What it catches |
| --- | --- | --- |
| 100102 | `artex-100102-dryrun-burst` | `DryRunCount` sum of at least 10 in 60 seconds. The metric counts `Client.DryRunOperation` in the signal log. |
| 100104 | `artex-100104-denied-burst` | `DeniedCount` sum of at least 15 in 60 seconds. The metric counts `AccessDenied`, `Client.UnauthorizedOperation`, and `UnauthorizedOperation`. |
| 100123 | `artex-100123-iam-burst` | `IamChangeCount` sum of at least 3 in 600 seconds. Events are `CreateUser`, `CreateAccessKey`, `CreateLoginProfile`, and `UpdateLoginProfile`. |
| 100133 | `artex-100133-keypair-then-eip` | Same-hour overlap of `KeyPairCount` (`CreateKeyPair`, `ImportKeyPair`) and `EipOrRunCount` (`AllocateAddress`, `RunInstances`). The two counts are account-wide. |

## AWS log-only rules

| Id | Where | What it catches |
| --- | --- | --- |
| 100101 | `artex-signals-to-logs` | `errorCode` `Client.DryRunOperation`, except event names logged by the IAM and EC2 signal rules. Those names still reach the log group through the other two rules. Feeds 100102. |
| 100103 | `artex-signals-to-logs` | Denied calls with `AccessDenied`, `Client.UnauthorizedOperation`, or `UnauthorizedOperation`, with the same event-name split as 100101. Feeds 100104. |
| 100125 | `artex-signals-to-logs-iam` | `CreateUser`, `CreateAccessKey`, `CreateLoginProfile`, `UpdateLoginProfile`, `DeleteUser`, `DeleteAccessKey`, `AttachUserPolicy`, and `PutUserPolicy`. |
| 100132 | `artex-signals-to-logs-ec2` | Successful path for `CreateKeyPair`, `ImportKeyPair`, `AllocateAddress`, and `RunInstances`. A `RunInstances` that sets an IAM instance profile also pages through 100107. Feeds 100133. |

## AWS ids with no rule in this package

| Id | What the id was for | Published state |
| --- | --- | --- |
| 100100 | CloudTrail `eventName` outside a stock name list | No rule. Unknown event names are not paged. |
| 100110 | `PutObject` | Not in the log rules. S3 data events are not selected. |
| 100111 | `DeleteObject` | Same S3 data-event gap as 100110. |
| 100112 | Same object key and principal, `PutObject` then `DeleteObject` within 10 seconds | No correlation rule. GuardDuty S3 protection can raise an anomaly. That anomaly pages when the finding type or severity matches the GuardDuty rules above. |
| 100145 | Source IP on an indicator list | Not in this package. No address list. |
| 100200 | VPC flow toward an indicator address | No flow-log rule. A GuardDuty `*Custom*` threat-list finding can page. This package supplies no address list, so that path stays quiet until you add one. |
| 100201 | VPC flow from an indicator address | Same gap as 100200. |
| 100202 | ACCEPT flow to port 8787 or 8790 | No match. Those ports need VPC flow logs. |
| 100203 | ACCEPT flow to port 9001, 9030, 9050, or 9150 | No port match. Tor coverage is the GuardDuty prefixes under 100210. |
| 100300 through 100820 | Cloudflare, web, Linux, Windows and AD, application console, and Docker detections | No AWS control-plane rule. The detector enables foundational protection and S3 data events. Runtime monitoring stays off. |

## AWS gaps that remain

100140 has an empty egress allowlist, so every console sign-in pages.

Burst alarms 100102, 100104, 100123, and 100133 are account-wide.

S3 data-event gap: 100110, 100111, and 100112 do not run on CloudTrail data events. This stack does not create a trail and does not select S3 object events. GuardDuty S3 data events on the detector are the remaining S3 signal, and they page only through the GuardDuty rules.

VPC flow gap: 100200, 100201, 100202, and 100203 have no flow-log rule. Indicator-address traffic and ports 8787, 8790, 9001, 9030, 9050, and 9150 are not matched as flows.

100103 and the `DeniedCount` metric omit `AccessDeniedException` and `UnauthorizedAccess`.

100105 lists eventName `PassRole`. A denial of `iam:PassRole` on `RunInstances` is usually the `RunInstances` event with the denial in the error message. The rule matches `errorCode` on the listed event names and does not read error message text.

100115 matches the eight request fields listed above. A hit that appears only in user data or a tag is missed.

100116 covers the `artx` prefix on user and role create paths listed above. `CreateInstanceProfile` and `CreatePolicy` are outside the rule.

100124 cannot match a literal asterisk inside `policyDocument`. An inline policy whose name is ordinary, with an `Action` of star, does not page.

GovCloud uses the same detection set. Read `artex-govcloud/GOVCLOUD-GAPS.md` for partition, region, and GuardDuty differences.

## Microsoft 365 identity

Lookback is `ago(1h)`. Queries 01 through 09 read `CloudAppEvents`. Query 07 also reads `IdentityInfo`. Query 10 reads `IdentityLogonEvents`.

| Id | File | What it catches |
| --- | --- | --- |
| 01 | `artex-m365/identity/ARTEX-M365-01-sp-credentials.kql` | Service principal credential and certificate changes. MITRE T1098.001. |
| 02 | `artex-m365/identity/ARTEX-M365-02-app-consent-role.kql` | New app, service principal, owner, consent, or app role. MITRE T1098.003. |
| 03 | `artex-m365/identity/ARTEX-M365-03-privileged-role.kql` | Privileged role assignment. MITRE T1098.003. On-prem directory role assignment needs Microsoft Defender for Identity. |
| 04 | `artex-m365/identity/ARTEX-M365-04-ca-authmethods.kql` | Conditional Access and authentication-method changes. MITRE T1562.008 and T1556.006. Later sign-in effect is outside this query. |
| 05 | `artex-m365/identity/ARTEX-M365-05-password-reset-burst.kql` | Five or more password resets in a 5-minute bin by one actor. Related ids 100520 and 100521. On-prem reset bursts need Microsoft Defender for Identity. |
| 06 | `artex-m365/identity/ARTEX-M365-06-user-creation-burst.kql` | Three or more user-creation events in a 10-minute bin by one actor. Related ids 100523 and 100524. On-prem creation bursts need Microsoft Defender for Identity. |
| 07 | `artex-m365/identity/ARTEX-M365-07-artex-accounts.kql` | `artx` prefix, or the string `artex`, in the account id, UPN, display name, or object name. Related ids 100522, 100116, and 100710. `IdentityInfo` rows appear when their timestamp is inside the lookback. |
| 08 | `artex-m365/identity/ARTEX-M365-08-mailbox-recon.kql` | Mailbox forwarding or delete-rule changes, mailbox reads from an operator-supplied indicator address, a hosting-provider mailbox read, or 10 or more `MailItemsAccessed` events in an hour. The indicator list is empty. |
| 09 | `artex-m365/identity/ARTEX-M365-09-mass-file-access.kql` | 20 or more `FileDownloaded`, or 200 or more `FileAccessed`, in 10 minutes, or a file read from an operator-supplied indicator address. SharePoint and OneDrive. The indicator list is empty. |
| 10 | `artex-m365/identity/ARTEX-M365-10-logon-spray-ioc.kql` | 10 or more failed logons, or 5 or more distinct UPNs, in 10 minutes from one IP. A logon from an operator-supplied indicator address. A successful logon from a hosting-provider ISP. Related ids 100503 and 100504. The indicator list is empty. |

## Microsoft 365 section E

E01, E02, E04, E05, E06, E07, E08, E09, and E10 read `DeviceProcessEvents`. E03 and E11 read `DeviceNetworkEvents`. E12 reads `DeviceFileEvents`. Those tables stay empty until a Defender for Endpoint sensor reports.

| Id | File | What it catches |
| --- | --- | --- |
| E01 | `artex-m365/section-e/ARTEX-M365-E01-kerberoast-tooling.kql` | Kerberoast and AS-REP roast tooling in process creation. Related ids 100500, 100501, 100502, and 100603. Ticket events 4768, 4769, and 4771 are outside this query. |
| E02 | `artex-m365/section-e/ARTEX-M365-E02-ad-recon-tooling.kql` | AD recon tooling on the command line. Related ids 100513, 100514, 100515, 100516, and 100603. Mass directory reads (4662) and expensive LDAP (1644) need Windows Security auditing or Microsoft Defender for Identity. |
| E03 | `artex-m365/section-e/ARTEX-M365-E03-scripted-ldap.kql` | Scripted LDAP connections. Related ids 100612 and 100613. Under 20 events in the same 2-minute window on one device is the low-severity case. 20 or more is the high-severity case. |
| E04 | `artex-m365/section-e/ARTEX-M365-E04-dcsync-tooling.kql` | DCSync tooling, including public replication-rights GUIDs on the command line. Related ids 100510 and 100603. A real DCSync is Security 4662 and is outside `DeviceProcessEvents`. |
| E05 | `artex-m365/section-e/ARTEX-M365-E05-laps-tooling.kql` | LAPS password tooling on the command line. Related ids 100511, 100512, and 100603. A real LAPS read is Security 4662 on the computer object type and is outside this query. |
| E06 | `artex-m365/section-e/ARTEX-M365-E06-adcs-esc1-tooling.kql` | AD CS ESC1 tooling (Certipy and Certify) in process creation. Related ids 100530, 100531, 100532, 100533, and 100603. CA audit events 4886, 4887, 4899, and 4900 are outside this query. |
| E07 | `artex-m365/section-e/ARTEX-M365-E07-webhook-site.kql` | `webhook.site` in a process command line. Related id 100600. DNS and URL coverage for that host is not in this package. |
| E08 | `artex-m365/section-e/ARTEX-M365-E08-tunnel-tools.kql` | Tunnel tool process creation. Related id 100601. |
| E09 | `artex-m365/section-e/ARTEX-M365-E09-artex-markers.kql` | ARTEX marker strings in process creation. Related id 100602. File writes of the same artifacts are E12. Known-hash matching is not in this package. |
| E10 | `artex-m365/section-e/ARTEX-M365-E10-mysql-log-poison.kql` | MySQL log-poison process creation. Related id 100604. The webshell file write is E12. |
| E11 | `artex-m365/section-e/ARTEX-M365-E11-tor-console-ports.kql` | Tor and console-port connections in `DeviceNetworkEvents`. Related id 100611. |
| E12 | `artex-m365/section-e/ARTEX-M365-E12-webshell-writes.kql` | Webshell file writes. Related id 100630. Known-hash matching is not in this package. |

E13, E14, and the `ioc/` folder are not in this package.

GCC High table limits for these queries are in `artex-m365/GCC-HIGH-NOTES.md`.
