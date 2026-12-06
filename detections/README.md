# Detections

Detection packages from Hermathena Labs. Each package ships its own rules, notes, and tests.

Operators supply their own alert email or SNS topic. Operators supply their own threat indicators when they want indicator matching. These packages ship no indicator list.

The AWS rules for 100107, 100124, and 100115 include the merged fixes.

The rule id map for this category is [RULE-INDEX.md](RULE-INDEX.md).

| Package | Stack | Description |
| --- | --- | --- |
| [artex-aws](artex-aws/) | CloudFormation, EventBridge, GuardDuty | Commercial template `artex-aws.yaml`, deploy notes, and `test_patterns.py`. |
| [artex-govcloud](artex-govcloud/) | CloudFormation, EventBridge, GuardDuty | GovCloud template `artex-aws.yaml`, `GOVCLOUD-GAPS.md`, and `test_patterns.py`. |
| [artex-m365](artex-m365/) | KQL, Microsoft Defender XDR, Microsoft Sentinel | Identity and section E hunting queries, plus `GCC-HIGH-NOTES.md`. |

License: Apache-2.0. See the repository `LICENSE`. Each package has a `NOTICE`.
