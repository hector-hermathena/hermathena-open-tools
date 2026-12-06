# ARTEX AWS GovCloud detections

Hermathena Labs package for AWS GovCloud (US). The template is `artex-aws.yaml`. Deploy it in `us-gov-west-1` or `us-gov-east-1`. The default home region is `us-gov-west-1`.

Read `GOVCLOUD-GAPS.md` before you deploy. The commercial package is `../artex-aws/`. Event patterns match that package aside from the partition.

## Core

```bash
aws cloudformation deploy \
  --stack-name artex-detections-core \
  --region us-gov-west-1 \
  --template-file artex-aws.yaml \
  --parameter-overrides StackMode=Core HomeRegion=us-gov-west-1
```

Core creates a KMS key, an SNS topic named `artex-alerts`, the log group `/artex/cloudtrail-signals`, EventBridge detection rules, metric filters, and alarms.

Set `AlertEmail` to subscribe an address. The template has no default address. Confirm the subscription after deploy.

Pass `ExistingAlertTopicArn` to use a topic that already exists in this region and account. This stack sets a topic policy only for the topic it creates. An existing topic must allow `events.amazonaws.com` and `cloudwatch.amazonaws.com` in this account to publish.

`EnableGuardDuty` defaults to `false`. Set it to `true` to create a GuardDuty detector in the home region.

IAM and console sign-in events are recorded in `us-gov-west-1`. Keep that region as HomeRegion when those rules must run.

## Regional

Regional mode refuses the home region. Deploy in the other GovCloud region.

```bash
aws cloudformation deploy \
  --stack-name artex-detections-us-gov-east-1 \
  --region us-gov-east-1 \
  --template-file artex-aws.yaml \
  --parameter-overrides StackMode=Regional HomeRegion=us-gov-west-1 \
  --capabilities CAPABILITY_NAMED_IAM
```

Repeat only for `us-gov-east-1` or `us-gov-west-1`. Keep `HomeRegion` the same as the Core stack.

## Parameters

| Parameter | Default | Purpose |
| --- | --- | --- |
| StackMode | Core | `Core` or `Regional`. |
| HomeRegion | us-gov-west-1 | Region that runs Core and receives forwarded events. |
| AlertEmail | empty | Optional subscription address. Core only. |
| ExistingAlertTopicArn | empty | Optional existing topic ARN. Core only. |
| EnableGuardDuty | false | Create the home region detector when `true`. |
| ThreatIntelUrl | empty | Optional HTTPS URL for a GuardDuty threat intel set. |

Leave `ThreatIntelUrl` empty. The threat intel set is created only after you set an HTTPS URL. In Core mode, set `EnableGuardDuty` to `true` before you set the URL. The URL must be a TXT object the GuardDuty service can read. This package does not supply that object.

## Omitted

This package omits the IOC address list and the rule `artex-100145-ioc-ip`. It omits live probe scripts. It does not create a CloudTrail trail.

## Pattern check

From this directory:

```bash
python3 test_patterns.py
```

The script parses the template and checks static fixtures on this machine. It does not call AWS. It compares event patterns with `../artex-aws/artex-aws.yaml` after partition substitution.

## License

Apache-2.0. See the repository `LICENSE` and `NOTICE` in this directory. Rule ids are mapped in `../RULE-INDEX.md`.
