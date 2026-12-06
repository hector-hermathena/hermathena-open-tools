# GovCloud gaps

Short comparison of `artex-aws.yaml` in this package with `../artex-aws/artex-aws.yaml` and with the AWS GovCloud (US) user guide.

## What carries over

EventBridge rules that match CloudTrail management events keep state ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS. AWS documented that read-only CloudTrail management events and this rule state are available in us-gov-west-1 and us-gov-east-1. The announcement date is 2024-10-30.

Core detections are the same merged set, including the 100107, 100124, and 100115 rules.

SNS email, KMS, CloudWatch Logs, EventBridge, and CloudWatch alarms stay in the template.

The optional threat intel parameter is still an operator-supplied HTTPS URL for a TXT IP address list. The template ships no addresses.

## What differs

The default home region is us-gov-west-1.

ARNs use AWS::Partition. The template expects partition aws-us-gov.

Regional mode deploys only in us-gov-east-1 or us-gov-west-1. Regional mode refuses the home region.

EventBridge Pipes, API destinations, and API Gateway targets are unavailable in GovCloud. This pack targets SNS and the same-partition default bus.

## GuardDuty

Entity lists are unavailable in GovCloud. IP address lists remain available. This pack keeps the optional URL parameter and does not create an entity list.

Some EKS anomalous-behavior finding types are unavailable in GovCloud. That difference is residual. The prefixes in this pack are mostly EC2 and IAM Tor, PenTest, Discovery (including Discovery:IAMUser/AnomalousBehavior), PortProbe, C&C, Custom, and severity. Those prefixes do not select the unavailable Kubernetes types. The guide also lists CredentialAccess:IAMUser/CompromisedCredentials as unavailable. This pack does not match that type.

GuardDuty cross-region data transfer is unavailable. Regional stacks forward with EventBridge PutEvents to the home-region default bus.

The detector enables foundational protection and S3 data events. EKS audit logs, EBS malware protection, RDS login events, Lambda network logs, and runtime monitoring stay disabled. S3 Protection and Runtime Monitoring exist in GovCloud. This pack leaves runtime monitoring disabled.

## IAM and console sign-in

Match IAM and console sign-in events in us-gov-west-1. CloudTrail records IAM global service events in that region. Console sign-in events use the same GovCloud home.

If an operator sets HomeRegion to us-gov-east-1, the Core rules for IAM and console sign-in run in us-gov-east-1 and miss events recorded in us-gov-west-1.

## Unverified

This package was checked offline. It was not deployed in a GovCloud account.

Still unverified against a live account:

- Creating a detector while the unused GuardDuty features are set to disabled.
- Activating a threat intel set from an operator URL.
- A live ConsoleLogin event landing in us-gov-west-1 for this pack's rule.
- The 2024-10-30 EventBridge rule state in the current GovCloud console.

The unavailable EKS Kubernetes anomalous-behavior types were read from the Amazon GuardDuty page in the AWS GovCloud (US) user guide. This pack's prefixes do not select them.
