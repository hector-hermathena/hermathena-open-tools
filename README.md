# Hermathena open tools

Open packages from Hermathena Labs. This tree groups them by category. Each package is self-contained: its own README, and its own tests when the package includes checks.

License: Apache-2.0. The terms are in `LICENSE`. Copyright is in `NOTICE`.

Detections is the first populated category. The other categories are reserved for later packages.

## Detections

| Package | Stack | Description |
| --- | --- | --- |
| [artex-aws](detections/artex-aws/) | CloudFormation, EventBridge, GuardDuty | AWS commercial ARTEX detections. Core in the home region, Regional in each other region you monitor. |
| [artex-govcloud](detections/artex-govcloud/) | CloudFormation, EventBridge, GuardDuty | AWS GovCloud (US) ARTEX detections. Same merged rule set, with partition and region limits. |
| [artex-m365](detections/artex-m365/) | KQL, Microsoft Defender XDR, Microsoft Sentinel | Microsoft 365 hunting queries for identity and endpoint activity. |

The rule id map is [detections/RULE-INDEX.md](detections/RULE-INDEX.md). Category notes are in [detections/README.md](detections/README.md).

## Apps

Future packages will land in [apps/](apps/README.md). None are included yet.

| Package | Stack | Description |
| --- | --- | --- |
| | | |

## Auditors

Future packages will land in [auditors/](auditors/README.md). None are included yet.

| Package | Stack | Description |
| --- | --- | --- |
| | | |

## Tools

Future packages will land in [tools/](tools/README.md). None are included yet.

| Package | Stack | Description |
| --- | --- | --- |
| | | |

## Skills

Future packages will land in [skills/](skills/README.md). None are included yet.

| Package | Stack | Description |
| --- | --- | --- |
| | | |

## Demos

Future packages will land in [demos/](demos/README.md). None are included yet.

| Package | Stack | Description |
| --- | --- | --- |
| | | |
