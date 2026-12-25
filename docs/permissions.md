# 必要な権限

このスクリプトが呼び出す API は、すべて参照系です。変更系の API（キーの無効化、リソースの作成・削除、認証情報レポートの生成など）は呼び出しません。

## 選び方

| 方法 | 内容 |
|---|---|
| AWS 管理ポリシー `ReadOnlyAccess` | 手早く始める場合。必要な操作をおおむね含みますが、範囲は広めです |
| 下記のカスタムポリシー | このスクリプトが使う操作だけに絞る場合 |

権限が足りない項目は「取得不可」としてレポートの 8 章に記録し、残りの調査を続けます（終了コード 3）。

## カスタムポリシーの例

`docs/iam/triage-readonly-policy.json` と同じ内容です。

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "Identity",
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity",
        "iam:GetAccountSummary",
        "iam:GetCredentialReport",
        "iam:ListUsers",
        "iam:ListRoles",
        "iam:ListAccessKeys",
        "iam:GetAccessKeyLastUsed",
        "iam:ListMFADevices",
        "iam:GetLoginProfile",
        "iam:ListAttachedUserPolicies",
        "iam:ListUserPolicies",
        "iam:ListGroupsForUser",
        "iam:ListAttachedGroupPolicies",
        "iam:ListGroupPolicies",
        "iam:ListServiceSpecificCredentials"
      ],
      "Resource": "*"
    },
    {
      "Sid": "CloudTrail",
      "Effect": "Allow",
      "Action": [
        "cloudtrail:LookupEvents",
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus"
      ],
      "Resource": "*"
    },
    {
      "Sid": "CostAndDetection",
      "Effect": "Allow",
      "Action": [
        "ce:GetCostAndUsage",
        "guardduty:ListDetectors",
        "guardduty:GetDetector",
        "guardduty:ListFindings",
        "guardduty:GetFindings"
      ],
      "Resource": "*"
    },
    {
      "Sid": "Inventory",
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeRegions",
        "ec2:DescribeInstances",
        "ec2:DescribeSpotInstanceRequests",
        "ec2:DescribeSpotFleetRequests",
        "ec2:DescribeKeyPairs",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeNetworkInterfaces",
        "ec2:DescribeAddresses",
        "ecs:ListClusters",
        "ecs:DescribeClusters",
        "eks:ListClusters",
        "rds:DescribeDBInstances",
        "lambda:ListFunctions",
        "lightsail:GetInstances",
        "sagemaker:ListNotebookInstances",
        "sagemaker:ListTrainingJobs",
        "autoscaling:DescribeAutoScalingGroups"
      ],
      "Resource": "*"
    }
  ]
}
```

## AssumeRole で調べる場合の信頼ポリシーの例

調査用のアカウント（例: `111111111111`）から、対象アカウントのロールへ AssumeRole する場合の例です。外部 ID や MFA の条件は、組織の方針に合わせてください。

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::111111111111:root" },
      "Action": "sts:AssumeRole",
      "Condition": {
        "StringEquals": { "sts:ExternalId": "<外部 ID>" }
      }
    }
  ]
}
```

実行例:

```bash
bin/triage.sh --profile security-audit --role-name IncidentTriageReadOnly \
  --external-id '<外部 ID>' --access-key-id AKIAXXXXXXXXXXXXXXXX 123456789012
```

## 注意

- 組織の SCP や権限境界で拒否されている操作は、上記の権限があっても取得できません。
- Cost Explorer が対象アカウントで有効でない場合、コストの章は空になります。AWS Organizations のメンバーアカウントでは、管理アカウント側の設定で Cost Explorer へのアクセスが制限されていることがあります。
- AWS が流出を検知してアタッチする隔離ポリシー（`AWSCompromisedKeyQuarantine` 系）は、流出したキーの持ち主に対するもので、調査に使うロールには影響しません。
