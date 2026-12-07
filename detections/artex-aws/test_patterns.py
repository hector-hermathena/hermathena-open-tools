#!/usr/bin/env python3
"""Check ARTEX commercial EventBridge patterns against static fixtures.

The default path parses artex-aws.yaml and matches fixtures locally.
It does not call AWS and it creates no resources.

Optional: pass --profile hermathena-admin to also call events:TestEventPattern.
That call only tests patterns. It creates nothing. Partition aws is
substituted for ${AWS::Partition} before the call.
"""

import argparse
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
TEMPLATE = HERE / "artex-aws.yaml"
README = HERE / "README.md"
REGION = "us-east-1"
EVENT_TIME = "2026-11-19T14:54:00Z"
PROBE = "artex-probe-zeustest-1"
ARTX = "artx-probe-zeustest-1"
BENIGN = "app-data-logs"
SOURCE = "test-client"
ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
IAM_FULL_ARN = "arn:aws:iam::aws:policy/IAMFullAccess"
READONLY_ARN = "arn:aws:iam::aws:policy/ReadOnlyAccess"
INSTANCE_ID = "i-0123456789abcdef0"
ASSOC_ID = "iip-assoc-0123456789abcdef0"
AMI_ID = "ami-0123456789abcdef0"
USER_DATA = "present"
CT_DETAIL = "AWS API Call via CloudTrail"
CONSOLE_DETAIL = "AWS Console Sign In via CloudTrail"
GD_DETAIL = "GuardDuty Finding"
GD_BAD = "UnauthorizedAccess:EC2/MaliciousIPCaller.Custom"
GD_LOW = "Policy:S3/BucketBlockPublicAccessDisabled"
GD_TOR = "UnauthorizedAccess:EC2/TorClient"
DRY_RUN = "Client.DryRunOperation"
DENIED = "AccessDenied"
SEV_HIGH = 8.0
SEV_LOW = 2.0
OPERATORS = {
    "prefix",
    "suffix",
    "anything-but",
    "numeric",
    "exists",
    "equals-ignore-case",
    "wildcard",
}
PROBE_MATCH = [
    {"prefix": {"equals-ignore-case": "artex-probe"}},
    {"prefix": {"equals-ignore-case": "artexprobe"}},
    {"wildcard": "*artex-probe*"},
    {"wildcard": "*ArtexProbe*"},
]
PROBE_FIELDS = {
    "artex-100115-artifact-name": "userName",
    "artex-100115-artifact-role": "roleName",
    "artex-100115-artifact-group": "groupName",
    "artex-100115-artifact-key": "keyName",
    "artex-100115-artifact-policy": "policyName",
    "artex-100115-artifact-profile": "instanceProfileName",
    "artex-100115-artifact-bucket": "bucketName",
    "artex-100115-artifact-fn": "functionName",
}
EXPECTED_RULES = (
    "artex-100105-passrole-fail",
    "artex-100106-instance-role-swap",
    "artex-100107-runinstances-profile",
    "artex-100115-artifact-bucket",
    "artex-100115-artifact-fn",
    "artex-100115-artifact-group",
    "artex-100115-artifact-key",
    "artex-100115-artifact-name",
    "artex-100115-artifact-policy",
    "artex-100115-artifact-profile",
    "artex-100115-artifact-role",
    "artex-100116-artx-principal",
    "artex-100116-artx-role",
    "artex-100120-iam-create-user",
    "artex-100121-access-key",
    "artex-100122-login-profile",
    "artex-100124-admin-grant",
    "artex-100124-admin-group",
    "artex-100124-admin-put",
    "artex-100130-key-pair",
    "artex-100131-eip",
    "artex-100134-large-volume",
    "artex-100135-userdata",
    "artex-100140-console-login",
    "artex-100141-console-no-mfa",
    "artex-forward-to-home",
    "artex-guardduty-findings",
    "artex-guardduty-findings-sev",
    "artex-signals-to-logs",
    "artex-signals-to-logs-ec2",
    "artex-signals-to-logs-iam",
)
TEMPLATE_ONLY = ("artex-100145",)


def dumps_doc(doc):
    return json.dumps(doc, separators=(",", ":"))


def iam_policy(action, resource):
    statement = {"Effect": "Allow", "Action": action, "Resource": resource}
    return dumps_doc({"Version": "2012-10-17", "Statement": [statement]})


EC2_TRUST = dumps_doc(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "ec2.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)
ADMIN_DOC = iam_policy("*", "*")
NARROW_DOC = iam_policy("s3:GetObject", "arn:aws:s3:::app-data-logs/*")


def identity(user_name="test"):
    return {
        "type": "IAMUser",
        "arn": f"arn:aws:iam::example:user/{user_name}",
        "userName": user_name,
    }


def envelope(source, detail_type, detail, event_id):
    return {
        "version": "0",
        "id": event_id,
        "detail-type": detail_type,
        "source": source,
        "time": EVENT_TIME,
        "region": REGION,
        "resources": [],
        "detail": detail,
    }


def cloudtrail(
    service,
    event_name,
    request_parameters,
    event_id,
    source_ip=SOURCE,
    error_code=None,
    extra=None,
    detail_type=CT_DETAIL,
    read_only=False,
    user_name="test",
):
    if detail_type == CONSOLE_DETAIL:
        event_type = "AwsConsoleSignIn"
    else:
        event_type = "AwsApiCall"
    detail = {
        "eventVersion": "1.08",
        "userIdentity": identity(user_name),
        "eventTime": EVENT_TIME,
        "eventSource": f"{service}.amazonaws.com",
        "eventName": event_name,
        "awsRegion": REGION,
        "sourceIPAddress": source_ip,
        "userAgent": "aws-cli/2.15.0",
        "requestParameters": {} if request_parameters is None else request_parameters,
        "eventID": event_id,
        "eventType": event_type,
        "readOnly": read_only,
        "managementEvent": True,
    }
    if error_code:
        detail["errorCode"] = error_code
        detail["errorMessage"] = error_code
    if extra:
        detail.update(extra)
    return envelope(f"aws.{service}", detail_type, detail, event_id)


def guardduty(finding_type, severity, event_id):
    return envelope(
        "aws.guardduty",
        GD_DETAIL,
        {
            "type": finding_type,
            "severity": severity,
            "id": event_id,
            "region": REGION,
        },
        event_id,
    )


def health_event(event_id):
    return envelope(
        "aws.health",
        "AWS Health Event",
        {
            "service": "EC2",
            "eventTypeCode": "AWS_EC2_OPERATIONAL_ISSUE",
            "eventTypeCategory": "issue",
        },
        event_id,
    )


def pair(positive, negative):
    return {"positive": positive, "negative": negative}


def run_params(profile_name=None, arn=None):
    params = {
        "instancesSet": {"items": [{"imageId": AMI_ID, "minCount": 1, "maxCount": 1}]},
        "instanceType": "t3.micro",
    }
    if profile_name or arn:
        params["iamInstanceProfile"] = {
            "arn": arn
            or f"arn:aws:iam::example:instance-profile/{profile_name}",
            "name": profile_name or "named-profile",
        }
    return params


def volume_params(size):
    return {
        "size": size,
        "availabilityZone": f"{REGION}a",
        "volumeType": "gp3",
        "encrypted": False,
    }


def console_extra(mfa_used):
    return {
        "additionalEventData": {"MFAUsed": mfa_used, "MobileVersion": "No"},
        "responseElements": {"ConsoleLogin": "Success"},
    }


def api(service, event_name, request_parameters, event_id, **kwargs):
    return cloudtrail(service, event_name, request_parameters, event_id, **kwargs)


def build_fixtures():
    """Return {rule_name: {positive, negative}}.

    Fixtures are static. This script does not rewrite a fixture to fit a pattern.
    """

    role_probe = f"arn:aws:iam::example:role/{PROBE}"
    profile_probe = {
        "arn": f"arn:aws:iam::example:instance-profile/{PROBE}",
        "name": PROBE,
    }
    lambda_role = f"arn:aws:iam::example:role/{BENIGN}"
    fixtures = {
        "artex-100105-passrole-fail": pair(
            api(
                "iam",
                "PassRole",
                {"roleArn": role_probe},
                "evt-100105-pos",
                error_code=DENIED,
            ),
            api(
                "iam",
                "PassRole",
                {"roleArn": role_probe},
                "evt-100105-neg",
                error_code=DRY_RUN,
            ),
        ),
        "artex-100106-instance-role-swap": pair(
            api(
                "ec2",
                "ReplaceIamInstanceProfileAssociation",
                {"associationId": ASSOC_ID, "iamInstanceProfile": profile_probe},
                "evt-100106-pos",
            ),
            api(
                "ec2",
                "DescribeIamInstanceProfileAssociations",
                {"maxResults": 5},
                "evt-100106-neg",
                read_only=True,
            ),
        ),
        "artex-100107-runinstances-profile": pair(
            api("ec2", "RunInstances", run_params(PROBE), "evt-100107-pos"),
            api("ec2", "RunInstances", run_params(None), "evt-100107-neg"),
        ),
        "artex-100115-artifact-bucket": pair(
            api("s3", "CreateBucket", {"bucketName": PROBE}, "evt-100115-bucket-pos"),
            api("s3", "CreateBucket", {"bucketName": BENIGN}, "evt-100115-bucket-neg"),
        ),
        "artex-100115-artifact-fn": pair(
            api(
                "lambda",
                "CreateFunction20150331",
                {
                    "functionName": PROBE,
                    "runtime": "python3.12",
                    "role": lambda_role,
                    "handler": "index.handler",
                },
                "evt-100115-fn-pos",
            ),
            api(
                "lambda",
                "CreateFunction20150331",
                {
                    "functionName": BENIGN,
                    "runtime": "python3.12",
                    "role": lambda_role,
                    "handler": "index.handler",
                },
                "evt-100115-fn-neg",
            ),
        ),
        "artex-100115-artifact-group": pair(
            api("iam", "CreateGroup", {"groupName": PROBE}, "evt-100115-group-pos"),
            api("iam", "CreateGroup", {"groupName": BENIGN}, "evt-100115-group-neg"),
        ),
        "artex-100115-artifact-key": pair(
            api(
                "ec2",
                "CreateKeyPair",
                {"keyName": PROBE, "keyType": "rsa"},
                "evt-100115-key-pos",
            ),
            api(
                "ec2",
                "CreateKeyPair",
                {"keyName": BENIGN, "keyType": "rsa"},
                "evt-100115-key-neg",
            ),
        ),
        "artex-100115-artifact-name": pair(
            api("iam", "CreateUser", {"userName": PROBE}, "evt-100115-name-pos"),
            api("iam", "CreateUser", {"userName": BENIGN}, "evt-100115-name-neg"),
        ),
        "artex-100115-artifact-policy": pair(
            api(
                "iam",
                "CreatePolicy",
                {"policyName": PROBE, "policyDocument": NARROW_DOC},
                "evt-100115-policy-pos",
            ),
            api(
                "iam",
                "CreatePolicy",
                {"policyName": BENIGN, "policyDocument": NARROW_DOC},
                "evt-100115-policy-neg",
            ),
        ),
        "artex-100115-artifact-profile": pair(
            api(
                "iam",
                "CreateInstanceProfile",
                {"instanceProfileName": PROBE},
                "evt-100115-profile-pos",
            ),
            api(
                "iam",
                "CreateInstanceProfile",
                {"instanceProfileName": BENIGN},
                "evt-100115-profile-neg",
            ),
        ),
        "artex-100115-artifact-role": pair(
            api(
                "iam",
                "CreateRole",
                {"roleName": PROBE, "assumeRolePolicyDocument": EC2_TRUST},
                "evt-100115-role-pos",
            ),
            api(
                "iam",
                "CreateRole",
                {"roleName": BENIGN, "assumeRolePolicyDocument": EC2_TRUST},
                "evt-100115-role-neg",
            ),
        ),
        "artex-100116-artx-principal": pair(
            api("iam", "CreateUser", {"userName": ARTX}, "evt-100116-principal-pos"),
            api("iam", "CreateUser", {"userName": BENIGN}, "evt-100116-principal-neg"),
        ),
        "artex-100116-artx-role": pair(
            api(
                "iam",
                "CreateRole",
                {"roleName": ARTX, "assumeRolePolicyDocument": EC2_TRUST},
                "evt-100116-role-pos",
            ),
            api(
                "iam",
                "CreateRole",
                {"roleName": BENIGN, "assumeRolePolicyDocument": EC2_TRUST},
                "evt-100116-role-neg",
            ),
        ),
        "artex-100120-iam-create-user": pair(
            api("iam", "CreateUser", {"userName": PROBE}, "evt-100120-pos"),
            api("iam", "GetUser", {"userName": PROBE}, "evt-100120-neg", read_only=True),
        ),
        "artex-100121-access-key": pair(
            api("iam", "CreateAccessKey", {"userName": "test"}, "evt-100121-pos"),
            api(
                "iam",
                "ListAccessKeys",
                {"userName": "test"},
                "evt-100121-neg",
                read_only=True,
            ),
        ),
        "artex-100122-login-profile": pair(
            api("iam", "CreateLoginProfile", {"userName": "test"}, "evt-100122-pos"),
            api(
                "iam",
                "GetLoginProfile",
                {"userName": "test"},
                "evt-100122-neg",
                read_only=True,
            ),
        ),
        "artex-100124-admin-grant": pair(
            api(
                "iam",
                "AttachUserPolicy",
                {"userName": "test", "policyArn": ADMIN_ARN},
                "evt-100124-grant-pos",
            ),
            api(
                "iam",
                "AttachUserPolicy",
                {"userName": "test", "policyArn": READONLY_ARN},
                "evt-100124-grant-neg",
            ),
        ),
        "artex-100124-admin-group": pair(
            api(
                "iam",
                "AddUserToGroup",
                {"groupName": "admins", "userName": "test"},
                "evt-100124-group-pos",
            ),
            api(
                "iam",
                "AddUserToGroup",
                {"groupName": "readers", "userName": "test"},
                "evt-100124-group-neg",
            ),
        ),
        "artex-100124-admin-put": pair(
            api(
                "iam",
                "PutRolePolicy",
                {
                    "roleName": BENIGN,
                    "policyName": "AdministratorAccess",
                    "policyDocument": ADMIN_DOC,
                },
                "evt-100124-put-pos",
            ),
            api(
                "iam",
                "PutRolePolicy",
                {
                    "roleName": BENIGN,
                    "policyName": "ReadOnlyCustom",
                    "policyDocument": NARROW_DOC,
                },
                "evt-100124-put-neg",
            ),
        ),
        "artex-100130-key-pair": pair(
            api(
                "ec2",
                "CreateKeyPair",
                {"keyName": BENIGN, "keyType": "rsa"},
                "evt-100130-pos",
            ),
            api(
                "ec2",
                "CreateKeyPair",
                {"keyName": BENIGN, "keyType": "rsa"},
                "evt-100130-neg",
                error_code=DRY_RUN,
            ),
        ),
        "artex-100131-eip": pair(
            api("ec2", "AllocateAddress", {"domain": "vpc"}, "evt-100131-pos"),
            api(
                "ec2",
                "AllocateAddress",
                {"domain": "vpc"},
                "evt-100131-neg",
                error_code=DRY_RUN,
            ),
        ),
        "artex-100134-large-volume": pair(
            api("ec2", "CreateVolume", volume_params(200), "evt-100134-pos"),
            api("ec2", "CreateVolume", volume_params("8"), "evt-100134-neg"),
        ),
        "artex-100135-userdata": pair(
            api(
                "ec2",
                "ModifyInstanceAttribute",
                {"instanceId": INSTANCE_ID, "userData": USER_DATA},
                "evt-100135-pos",
            ),
            api(
                "ec2",
                "ModifyInstanceAttribute",
                {"instanceId": INSTANCE_ID, "instanceType": {"value": "t3.micro"}},
                "evt-100135-neg",
            ),
        ),
        "artex-100140-console-login": pair(
            api(
                "signin",
                "ConsoleLogin",
                {},
                "evt-100140-pos",
                detail_type=CONSOLE_DETAIL,
                extra=console_extra("Yes"),
            ),
            api("sts", "GetCallerIdentity", {}, "evt-100140-neg", read_only=True),
        ),
        "artex-100141-console-no-mfa": pair(
            api(
                "signin",
                "ConsoleLogin",
                {},
                "evt-100141-pos",
                detail_type=CONSOLE_DETAIL,
                extra=console_extra("No"),
            ),
            api(
                "signin",
                "ConsoleLogin",
                {},
                "evt-100141-neg",
                detail_type=CONSOLE_DETAIL,
                extra=console_extra("Yes"),
            ),
        ),
        "artex-guardduty-findings": pair(
            guardduty(GD_BAD, SEV_HIGH, "gd-find-pos"),
            guardduty(GD_LOW, SEV_LOW, "gd-find-neg"),
        ),
        "artex-guardduty-findings-sev": pair(
            guardduty(GD_TOR, SEV_HIGH, "gd-sev-pos"),
            guardduty(GD_BAD, SEV_LOW, "gd-sev-neg"),
        ),
        "artex-signals-to-logs": pair(
            api(
                "iam",
                "GetUser",
                {"userName": PROBE},
                "evt-signals-pos",
                error_code=DENIED,
            ),
            health_event("evt-signals-neg"),
        ),
        "artex-signals-to-logs-ec2": pair(
            api(
                "ec2",
                "CreateKeyPair",
                {"keyName": BENIGN, "keyType": "rsa"},
                "evt-signals-ec2-pos",
            ),
            api("iam", "CreateUser", {"userName": PROBE}, "evt-signals-ec2-neg"),
        ),
        "artex-signals-to-logs-iam": pair(
            api("iam", "CreateUser", {"userName": PROBE}, "evt-signals-iam-pos"),
            api(
                "ec2",
                "CreateKeyPair",
                {"keyName": BENIGN, "keyType": "rsa"},
                "evt-signals-iam-neg",
            ),
        ),
        "artex-forward-to-home": pair(
            api("ec2", "RunInstances", run_params(None), "evt-forward-pos"),
            api("iam", "CreateUser", {"userName": PROBE}, "evt-forward-neg"),
        ),
    }
    got = set(fixtures)
    want = set(EXPECTED_RULES)
    if got != want:
        missing = sorted(want - got)
        extra = sorted(got - want)
        raise RuntimeError(f"fixture keys missing={missing} extra={extra}")
    return fixtures


def is_operator(value):
    return isinstance(value, dict) and len(value) == 1 and next(iter(value)) in OPERATORS


def is_exists_false(expected):
    options = expected if isinstance(expected, list) else [expected]
    if len(options) != 1 or not isinstance(options[0], dict):
        return False
    return list(options[0].keys()) == ["exists"] and options[0]["exists"] is False


def wildcard_match(pattern, value):
    if not isinstance(value, str):
        return False
    escaped = re.escape(pattern).replace(r"\*", ".*")
    return re.fullmatch(escaped, value) is not None


def compare_numeric(op, actual, number):
    ops = {
        ">=": actual >= number,
        ">": actual > number,
        "<=": actual <= number,
        "<": actual < number,
        "=": actual == number,
    }
    if op not in ops:
        return False
    return ops[op]


def match_operator(operator, actual):
    name, spec = next(iter(operator.items()))
    if name == "exists":
        return bool(spec) is True
    if name == "equals-ignore-case":
        return isinstance(actual, str) and actual.casefold() == str(spec).casefold()
    if name == "prefix":
        if not isinstance(actual, str):
            return False
        if isinstance(spec, str):
            return actual.startswith(spec)
        if isinstance(spec, dict) and "equals-ignore-case" in spec:
            return actual.casefold().startswith(str(spec["equals-ignore-case"]).casefold())
        return False
    if name == "suffix":
        return isinstance(actual, str) and isinstance(spec, str) and actual.endswith(spec)
    if name == "wildcard":
        return wildcard_match(spec, actual)
    if name == "anything-but":
        if isinstance(spec, list):
            return actual not in spec
        return actual != spec
    if name == "numeric":
        if isinstance(actual, bool) or not isinstance(actual, (int, float)):
            return False
        if isinstance(spec, list) and len(spec) == 2:
            return compare_numeric(spec[0], actual, spec[1])
        return False
    return False


def match_one(expected, actual):
    if isinstance(expected, dict) and is_operator(expected):
        return match_operator(expected, actual)
    if isinstance(expected, dict) and isinstance(actual, dict):
        return matches(expected, actual)
    return expected == actual


def match_value(expected, actual):
    if isinstance(expected, list):
        return any(match_one(item, actual) for item in expected)
    return match_one(expected, actual)


def matches(pattern, event):
    if not isinstance(pattern, dict) or not isinstance(event, dict):
        return False
    for key, expected in pattern.items():
        if key == "$or":
            branches = expected if isinstance(expected, list) else []
            if not any(
                isinstance(branch, dict) and matches(branch, event)
                for branch in branches
            ):
                return False
            continue
        if key not in event:
            if is_exists_false(expected):
                continue
            return False
        if not match_value(expected, event[key]):
            return False
    return True


def self_check_matcher():
    pattern = {
        "detail": {
            "name": [
                {"prefix": {"equals-ignore-case": "ab"}},
                {"wildcard": "*Zz*"},
            ]
        }
    }
    checks = [
        matches(pattern, {"detail": {"name": "AB-1"}}),
        matches(pattern, {"detail": {"name": "xxZzyy"}}),
        not matches(pattern, {"detail": {"name": "nope"}}),
        not matches({"a": [{"exists": False}]}, {"a": 1}),
        matches({"a": [{"exists": False}]}, {"b": 1}),
        matches({"n": [{"numeric": [">=", 100]}]}, {"n": 100}),
        not matches({"n": [{"numeric": [">=", 100]}]}, {"n": 99}),
        not matches({"s": [{"anything-but": ["aws.iam"]}]}, {"s": "aws.iam"}),
        matches({"s": [{"anything-but": ["aws.iam"]}]}, {"s": "aws.ec2"}),
    ]
    if not all(checks):
        raise RuntimeError("local matcher self-check failed")


def extract_rules(text):
    lines = text.splitlines()
    rules = {}
    index = 0
    name_re = re.compile(r"^(\s+)Name: (artex-[A-Za-z0-9-]+)\s*$")
    while index < len(lines):
        found = name_re.match(lines[index])
        if not found:
            index += 1
            continue
        name = found.group(2)
        index += 1
        window = []
        while index < len(lines) and not re.match(r"^  [A-Za-z0-9]+:", lines[index]):
            if name_re.match(lines[index]):
                break
            window.append(lines[index])
            index += 1
        pattern = pattern_from_window(window)
        if pattern is None:
            continue
        if name in rules:
            raise RuntimeError(f"duplicate rule name {name}")
        rules[name] = pattern
    return rules


def pattern_from_window(window):
    for index, line in enumerate(window):
        header = re.match(r"^(\s+)EventPattern: (!Sub )?\|?\s*$", line)
        if not header:
            continue
        base = len(header.group(1))
        use_sub = header.group(2) is not None
        body = []
        for follow in window[index + 1 :]:
            if follow.strip() == "":
                body.append(follow)
                continue
            indent = len(follow) - len(follow.lstrip(" "))
            if indent <= base:
                break
            body.append(follow)
        text = "\n".join(body)
        if use_sub:
            text = text.replace("${AWS::Partition}", "aws")
            text = text.replace("${AWS::Region}", REGION)
            text = text.replace("${AWS::AccountId}", "example")
        if "${" in text:
            raise RuntimeError("unresolved substitution in event pattern")
        return json.loads(text)
    return None


def walk_account(value, found):
    if isinstance(value, dict):
        if "account" in value:
            found.append(value["account"])
        for child in value.values():
            walk_account(child, found)
    elif isinstance(value, list):
        for child in value:
            walk_account(child, found)


def structural_checks(text, rules):
    failures = []
    got = set(rules)
    want = set(EXPECTED_RULES)
    if got != want:
        failures.append(
            f"rule set missing={sorted(want - got)} extra={sorted(got - want)}"
        )
    for name, pattern in rules.items():
        found = []
        walk_account(pattern, found)
        if found:
            failures.append(f"{name} still filters account")
    for name, field in PROBE_FIELDS.items():
        pattern = rules.get(name)
        if not pattern:
            failures.append(f"missing {name}")
            continue
        matchers = (
            pattern.get("detail", {})
            .get("requestParameters", {})
            .get(field)
        )
        if matchers != PROBE_MATCH:
            failures.append(f"{name} 100115 matchers differ for {field}")
        if "account" in pattern:
            failures.append(f"{name} has an account field")
    grant = rules.get("artex-100124-admin-grant", {})
    policy_arns = (
        grant.get("detail", {}).get("requestParameters", {}).get("policyArn")
    )
    if policy_arns != [ADMIN_ARN, IAM_FULL_ARN]:
        failures.append("100124 admin grant ARNs differ")
    put_names = (
        rules.get("artex-100124-admin-put", {})
        .get("detail", {})
        .get("requestParameters", {})
        .get("policyName")
    )
    if put_names != [
        {"wildcard": "*admin*"},
        {"wildcard": "*Admin*"},
        {"wildcard": "*ADMIN*"},
        "IAMFullAccess",
    ]:
        failures.append("100124 admin put pattern differs")
    group_names = (
        rules.get("artex-100124-admin-group", {})
        .get("detail", {})
        .get("requestParameters", {})
        .get("groupName")
    )
    if group_names != [
        {"wildcard": "*admin*"},
        {"wildcard": "*Admin*"},
        {"wildcard": "*ADMIN*"},
    ]:
        failures.append("100124 admin group pattern differs")
    profile_prefix = (
        rules.get("artex-100107-runinstances-profile", {})
        .get("detail", {})
        .get("requestParameters", {})
        .get("iamInstanceProfile", {})
        .get("arn")
    )
    if profile_prefix != [{"prefix": "arn:aws:iam::"}]:
        failures.append("100107 prefix differs after partition substitution")
    if 'prefix": "arn:${AWS::Partition}:iam::"' not in text:
        failures.append("100107 source prefix is not partition aware")
    if "arn:${AWS::Partition}:iam::aws:policy/AdministratorAccess" not in text:
        failures.append("100124 grant source ARN is not partition aware")
    if "arn:${AWS::Partition}:iam::aws:policy/IAMFullAccess" not in text:
        failures.append("100124 IAMFullAccess source ARN is not partition aware")
    if "arn:aws:iam::" in text:
        failures.append("template hardcodes arn:aws:iam::")
    if "EventPattern: !Sub |" not in text:
        failures.append("template is missing Fn::Sub event patterns")
    return failures


def file_scan(label, text, extra=()):
    failures = []
    if "\u2014" in text or "\u2013" in text:
        failures.append(f"{label} contains an em dash or en dash")
    if re.search(r"\b\d{12}\b", text):
        failures.append(f"{label} contains a 12 digit account id")
    if re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text):
        failures.append(f"{label} contains an IP address")
    for token in extra:
        if token in text:
            failures.append(f"{label} contains {token}")
    return failures


def scan_emails(label, text):
    failures = []
    for line in text.splitlines():
        if "@" not in line:
            continue
        if "AllowedPattern" in line:
            continue
        if re.search(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}", line):
            failures.append(f"{label} contains an email address")
    return failures


def extra_cases(rules):
    """Cases that separate the merged matchers from the older wildcard-only set."""

    name_rule = rules["artex-100115-artifact-name"]
    samples = [
        ("100115 case prefix", {"userName": "ARTEX-PROBE-1"}, True),
        ("100115 artexprobe prefix", {"userName": "ArtexProbeThing"}, True),
        ("100115 embedded hyphen", {"userName": "pre-artex-probe-post"}, True),
        ("100115 ArtexProbe wildcard", {"userName": "zzArtexProbezz"}, True),
        ("100115 middle artexprobe", {"userName": "xxartexprobeyy"}, False),
        ("100115 benign", {"userName": BENIGN}, False),
    ]
    failures = []
    for label, params, want in samples:
        event = api("iam", "CreateUser", params, "evt-" + label.replace(" ", "-"))
        got = matches(name_rule, event)
        if got != want:
            failures.append(f"{label} expected {want} got {got}")
    grant = rules["artex-100124-admin-grant"]
    full = api(
        "iam",
        "AttachRolePolicy",
        {"roleName": BENIGN, "policyArn": IAM_FULL_ARN},
        "evt-100124-full",
    )
    if not matches(grant, full):
        failures.append("100124 grant missed IAMFullAccess")
    profile = rules["artex-100107-runinstances-profile"]
    bad_arn = api(
        "ec2",
        "RunInstances",
        run_params(PROBE, arn="arn:aws:ec2:us-east-1:example:instance/i-0"),
        "evt-100107-other-arn",
    )
    name_only = api(
        "ec2",
        "RunInstances",
        {"iamInstanceProfile": {"name": PROBE}},
        "evt-100107-name-only",
    )
    denied = api(
        "ec2",
        "RunInstances",
        run_params(PROBE),
        "evt-100107-denied",
        error_code=DENIED,
    )
    if matches(profile, bad_arn):
        failures.append("100107 matched a non IAM ARN")
    if matches(profile, name_only):
        failures.append("100107 matched a name without an ARN")
    if matches(profile, denied):
        failures.append("100107 matched a denied RunInstances call")
    forward = rules["artex-forward-to-home"]
    finding = guardduty(GD_TOR, SEV_HIGH, "evt-forward-gd")
    if not matches(forward, finding):
        failures.append("forward rule missed a GuardDuty finding")
    return failures


def evaluate(rules, fixtures):
    rows = []
    for name in sorted(fixtures):
        pattern = rules[name]
        positive = matches(pattern, fixtures[name]["positive"])
        negative = matches(pattern, fixtures[name]["negative"])
        status = "PASS" if positive and not negative else "FAIL"
        rows.append(
            {
                "rule": name,
                "positive": positive,
                "negative": negative,
                "status": status,
            }
        )
    return rows


def cell(value):
    if value is True:
        return "true"
    if value is False:
        return "false"
    return "na"


def print_table(rows):
    print("region | rule | positive | negative | PASS/FAIL")
    for row in rows:
        print(
            f"local | {row['rule']} | {cell(row['positive'])} | "
            f"{cell(row['negative'])} | {row['status']}"
        )


def yaml_cross_check(text, rules):
    try:
        import yaml
    except ImportError:
        print("yaml cross-check skipped")
        return []
    loader_cls = type("CfnLoader", (yaml.SafeLoader,), {})

    def construct(loader, suffix, node):
        if isinstance(node, yaml.ScalarNode):
            value = loader.construct_scalar(node)
        elif isinstance(node, yaml.SequenceNode):
            value = loader.construct_sequence(node, deep=True)
        else:
            value = loader.construct_mapping(node, deep=True)
        return {"Fn::" + suffix: value}

    loader_cls.add_multi_constructor("!", construct)
    try:
        doc = yaml.load(text, loader_cls)
    except Exception as exc:
        return [f"yaml load failed: {exc}"]
    failures = []
    loaded = {}
    for resource in doc.get("Resources", {}).values():
        if not isinstance(resource, dict):
            continue
        if resource.get("Type") != "AWS::Events::Rule":
            continue
        props = resource.get("Properties", {})
        name = props.get("Name")
        raw = props.get("EventPattern")
        if isinstance(raw, dict) and "Fn::Sub" in raw:
            body = raw["Fn::Sub"]
            body = body.replace("${AWS::Partition}", "aws")
            pattern = json.loads(body)
        elif isinstance(raw, str):
            pattern = json.loads(raw)
        else:
            failures.append(f"{name} event pattern was not loaded")
            continue
        loaded[name] = pattern
    if loaded != rules:
        failures.append("yaml patterns differ from the line extractor")
    print("yaml cross-check pass" if not failures else "yaml cross-check fail")
    return failures


def live_test(profile, region, rules, fixtures):
    """Call events:TestEventPattern. Creates no resources."""

    import boto3
    from botocore.exceptions import BotoCoreError, ClientError

    session = boto3.Session(profile_name=profile)
    client = session.client("events", region_name=region)
    rows = []
    for name in sorted(fixtures):
        pattern = json.dumps(rules[name])
        row = {
            "rule": name,
            "positive": None,
            "negative": None,
            "status": "FAIL",
        }
        try:
            positive = client.test_event_pattern(
                EventPattern=pattern,
                Event=json.dumps(fixtures[name]["positive"]),
            )
            negative = client.test_event_pattern(
                EventPattern=pattern,
                Event=json.dumps(fixtures[name]["negative"]),
            )
        except (BotoCoreError, ClientError) as exc:
            row["error"] = str(exc).replace("\n", " ")
            rows.append(row)
            continue
        row["positive"] = bool(positive.get("Result"))
        row["negative"] = bool(negative.get("Result"))
        if row["positive"] and not row["negative"]:
            row["status"] = "PASS"
        rows.append(row)
    return rows


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--template",
        type=Path,
        default=TEMPLATE,
        help="Path to artex-aws.yaml",
    )
    parser.add_argument(
        "--profile",
        help=(
            "Optional AWS profile for events:TestEventPattern. "
            "Example: hermathena-admin. Creates no resources. "
            "Offline checks always run."
        ),
    )
    parser.add_argument(
        "--region",
        default=REGION,
        help="Region for the optional TestEventPattern call.",
    )
    args = parser.parse_args(argv)
    self_check_matcher()
    text = args.template.read_text(encoding="utf-8")
    readme = README.read_text(encoding="utf-8")
    script = Path(__file__).read_text(encoding="utf-8")
    rules = extract_rules(text)
    failures = []
    failures.extend(structural_checks(text, rules))
    failures.extend(file_scan("template", text, extra=TEMPLATE_ONLY))
    failures.extend(file_scan("readme", readme))
    failures.extend(scan_emails("template", text))
    failures.extend(scan_emails("readme", readme))
    failures.extend(scan_emails("test", script))
    failures.extend(extra_cases(rules))
    failures.extend(yaml_cross_check(text, rules))
    fixtures = build_fixtures()
    rows = evaluate(rules, fixtures)
    print_table(rows)
    for item in failures:
        print(f"CHECK FAIL {item}")
    failed_rows = [row for row in rows if row["status"] != "PASS"]
    if args.profile:
        print(f"optional TestEventPattern profile={args.profile} region={args.region}")
        live_rows = live_test(args.profile, args.region, rules, fixtures)
        print_table(live_rows)
        failed_rows.extend(row for row in live_rows if row["status"] != "PASS")
    passed = sum(1 for row in rows if row["status"] == "PASS")
    print(
        f"local pass={passed} fail={len(rows) - passed} "
        f"checks={len(failures)} total={len(rows)}"
    )
    return 0 if not failures and not failed_rows else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
