# ARTEX AWS commercial detections

Hermathena Labs package for AWS commercial regions. The template is `artex-aws.yaml`. Deploy Core in the home region. Deploy Regional in each other region you monitor.

GovCloud (US) is the sibling package `../artex-govcloud/`.

## Core

Deploy in the home region. The default home region is `us-east-1`.

```bash
aws cloudformation deploy \
  --stack-name artex-detections-core \
  --region us-east-1 \
  --template-file artex-aws.yaml \
  --parameter-overrides StackMode=Core HomeRegion=us-east-1
```

Core creates a KMS key, an SNS topic named `artex-alerts`, the log group `/artex/cloudtrail-signals`, EventBridge detection rules, metric filters, and alarms.

Set `AlertEmail` to subscribe an address. The template has no default address. Confirm the subscription after deploy.

Pass `ExistingAlertTopicArn` to use a topic that already exists in this region and account. This stack sets a topic policy only for the topic it creates. An existing topic must allow `events.amazonaws.com` and `cloudwatch.amazonaws.com` in this account to publish.

`EnableGuardDuty` defaults to `false`. Set it to `true` to create a GuardDuty detector in the home region.

IAM and console sign-in events are recorded in `us-east-1` on commercial AWS. Use `us-east-1` as the home region when those rules must run.

## Regional

Deploy the same template outside the home region. Regional mode refuses the home region.

```bash
aws cloudformation deploy \
  --stack-name artex-detections-us-west-2 \
  --region us-west-2 \
  --template-file artex-aws.yaml \
  --parameter-overrides StackMode=Regional HomeRegion=us-east-1 \
  --capabilities CAPABILITY_NAMED_IAM
```

Regional creates a GuardDuty detector and the rule `artex-forward-to-home`. The rule sends GuardDuty findings and CloudTrail management events to the home region default bus. It skips `aws.iam` and `aws.signin`.

The detector enables foundational protection and S3 data events. Other GuardDuty features stay off. GuardDuty allows one detector in a region. Import an existing detector, or remove it, before this stack creates one.

Repeat the Regional deploy for each commercial region you monitor. Keep `HomeRegion` the same as the Core stack.

## Parameters

| Parameter | Default | Purpose |
| --- | --- | --- |
| StackMode | Core | `Core` or `Regional`. |
| HomeRegion | us-east-1 | Region that runs Core and receives forwarded events. |
| AlertEmail | empty | Optional subscription address. Core only. |
| ExistingAlertTopicArn | empty | Optional existing topic ARN. Core only. |
| EnableGuardDuty | false | Create the home region detector when `true`. |
| ThreatIntelUrl | empty | Optional HTTPS URL for a GuardDuty threat intel set. |

Leave `ThreatIntelUrl` empty. The threat intel set is created only after you set an HTTPS URL. In Core mode, set `EnableGuardDuty` to `true` before you set the URL. The URL must be a TXT object the GuardDuty service can read. This package does not supply that object.

## Merged rules

These rules match the merged fix set.

`artex-100107-runinstances-profile` matches a successful `RunInstances` call whose instance profile ARN starts with `arn:${AWS::Partition}:iam::`.

`artex-100124-admin-grant` matches `AdministratorAccess` and `IAMFullAccess` with partition-aware managed policy ARNs. `artex-100124-admin-put` and `artex-100124-admin-group` keep the core name matches.

Each `artex-100115-*` rule matches case-insensitive prefixes `artex-probe` and `artexprobe`, plus wildcards `*artex-probe*` and `*ArtexProbe*`.

Event patterns omit the `account` field. The bus is already in this account.

## Omitted

This package omits the IOC address list and the rule `artex-100145-ioc-ip`. It omits live probe scripts. It does not create a CloudTrail trail.

## Pattern check

From this directory:

```bash
python3 test_patterns.py
```

The script parses the template and checks static fixtures on this machine. It does not need AWS credentials. It creates no resources.

Optional API check, still with no resource creation:

```bash
python3 test_patterns.py --profile hermathena-admin
```

That path calls `events:TestEventPattern` only. It substitutes the commercial partition `aws` for `${AWS::Partition}` before the call.

## License

Apache-2.0. See the repository `LICENSE` and `NOTICE` in this directory. Rule ids are mapped in `../RULE-INDEX.md`.
