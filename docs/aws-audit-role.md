# AWS audit role for the Prowler scan / AWS 検査の role

secpatrol checks AWS **configuration** with Prowler and a read-only role. It never reads the
**data** an account holds (S3 objects, function code, log events, container image layers, stored
passwords). This page lists the permissions the role needs and what is left out on purpose.

secpatrol は Prowler と読み取り専用の role で AWS の **設定** を検査します。account が持つ
**データ**（S3 の中身・関数のコード・ログの中身・イメージの中身・保存された資格情報）は読みません。

## Permissions / 権限

1. AWS managed policies `SecurityAudit` and `job-function/ViewOnlyAccess`.
   Do **not** use `ReadOnlyAccess`: it can read S3 objects and other data.
2. A small extra policy for calls Prowler makes that the two managed policies do not cover. Every
   action below returns settings or metadata only (no data):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ProwlerMetadataRead",
      "Effect": "Allow",
      "Action": [
        "account:GetContactInformation",
        "appstream:DescribeFleets",
        "appstream:ListTagsForResource",
        "codebuild:BatchGetReportGroups",
        "codebuild:ListReportGroups",
        "cognito-idp:GetUserPoolMfaConfig",
        "drs:DescribeJobs",
        "glue:GetMLTransforms",
        "glue:SearchTables",
        "lightsail:GetRelationalDatabases",
        "macie2:GetAutomatedDiscoveryConfiguration",
        "macie2:GetMacieSession",
        "ssm-incidents:GetReplicationSet",
        "ssm-incidents:ListReplicationSets",
        "ssm-incidents:ListResponsePlans",
        "ssm-incidents:ListTagsForResource",
        "support:DescribeServices",
        "wellarchitected:ListTagsForResource",
        "wellarchitected:ListWorkloads"
      ],
      "Resource": "*"
    },
    {
      "Sid": "ProwlerRestApiRead",
      "Effect": "Allow",
      "Action": "apigateway:GET",
      "Resource": "arn:aws:apigateway:*::/restapis/??????????"
    }
  ]
}
```

The API Gateway resource matches a REST API itself (`GetRestApi`; API IDs are 10 characters) and
nothing below it, so API exports and generated SDKs stay out of reach.

Without the extra policy the scan still runs; the services it covers show up in the report as
**uninspected scopes** with the reason `access-denied` and the action that was denied.

Prowler's own `prowler-additions-policy.json` grants more than this (for example
`lambda:GetFunction*`, `logs:FilterLogEvents`, `ecr:BatchGetImage`, `glue:GetConnections`,
`amplify:ListApps`, `s3:GetObjectAcl`). Those read data or return credentials, so secpatrol does
not ask for them and does not run the checks that need them (below).

## Excluded by design / 対象外とした範囲

These checks are never run (`--excluded-check`). The report lists each one with its reason under
**「対象外とした範囲と理由 / Excluded by design」** on every run, so nothing is left out silently.

| Check | Why it is excluded |
|---|---|
| `ec2_elastic_ip_shodan` | Sends the Elastic IPs to shodan.io, outside the allowlist |
| `awslambda_function_no_secrets_in_code` | Downloads function code (`lambda:GetFunction`) |
| `awslambda_layer_no_secrets_in_content` | Downloads layer content (`lambda:GetLayerVersion`) |
| `cloudwatch_log_group_no_secrets_in_logs` | Reads log events (`logs:FilterLogEvents`) |
| `ecr_repository_image_no_secrets` | Downloads image layers (`ecr:BatchGetImage`) |
| `amplify_app_no_secrets_in_environment` | Needs `amplify:ListApps`, which returns environment variables and basic-auth credentials |
| `glue_catalog_connection_no_secrets` | Needs `glue:GetConnections`, which returns connection passwords |
| `glue_database_connections_ssl_enabled` | Needs `glue:GetConnections`, which returns connection passwords |

Prowler still calls `glue:GetConnections` when it loads the Glue service for the other Glue checks.
That AccessDenied is expected: it is listed under "Excluded by design" with the scopes where it was
seen, and is **not** counted as an uninspected scope. Any other error in the same scope still is.

AWS has disabled Glue development endpoints (`glue:GetDevEndpoints` answers "operation is currently
disabled"). Prowler still makes the call; that exact error is listed under "Excluded by design" too,
not as an uninspected scope. Any other error from that call still counts.

Prowler runs with `--aws-retries-max-attempts 10` (its default is 3), so a brief API throttle is
retried instead of leaving a scope uninspected.

Secrets in Lambda environment variables, ECS task definitions and similar settings are still
checked: those values are part of the configuration that `SecurityAudit` already returns.

## Uninspected vs. excluded / 見られていない範囲と対象外の違い

- **Uninspected scopes** (`uninspectedScopes` in `report.json`): a service × region that errored
  this run (for example a missing permission or throttling). Its earlier findings are kept, not
  marked fixed. The goal is zero.
- **Excluded by design** (`excludedByDesign`): left out on purpose, the same on every run, with the
  reason. Not a failure.
