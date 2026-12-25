# aws-credential-exposure-triage

AWS アカウントでアクセスキーの流出（Credential Exposure）や不正利用が疑われるときに、初動調査を読み取り専用で自動化する bash スクリプトです。AWS CloudShell や手元の端末に `git clone` するだけで使えます。

通知されたキーを起点に、次の問いに答える材料を Markdown のレポートにまとめます。

- 誰のキーが、どこから、何に使われたか
- そのキーで、何が作られ、何が変更されたか
- 一時認証への切り替えや、コンソールへのログインはあったか
- Bedrock の不正利用（LLMjacking）など、コストに表れる悪用の兆候はあるか

レポートは事実を並べるだけです。リスクの判定や、第三者による利用かどうかの断定はしません。

> English: [README.en.md](README.en.md)

## クイックスタート

### AWS CloudShell で使う

調査したいアカウントのマネジメントコンソールで CloudShell を開き、次を実行します。

```bash
git clone https://github.com/kazzpapa3/aws-credential-exposure-triage.git
cd aws-credential-exposure-triage
bin/triage.sh --access-key-id AKIAXXXXXXXXXXXXXXXX
```

- 認証情報は CloudShell のものをそのまま使います（AssumeRole は不要です）。アカウント ID は省略できます。
- 結果は `output/<アカウント ID>_<日時>/report.md` にできます。[アクション] > [ファイルのダウンロード] で取得してください。
- 結果は、そのアカウントの CloudShell のホームディレクトリに残ります。侵害が疑われるアカウントに調査結果を置きたくない場合は、ダウンロード後に削除するか、別のアカウントから AssumeRole で調べてください（下記）。
- CloudShell は、キーボードやマウスの操作が 20〜30 分ほどないとセッションが終了し、実行中の処理も止まります（実行中のコマンドは操作に数えられません）。完了まで、ときどき矢印キーなどを押してください。
- CloudShell では、途中で入力を待たないよう、キー起点の追跡を全件まとめて実行します（`--key-batch` を指定した場合はそれに従います）。

### 手元の端末で使う

```bash
git clone https://github.com/kazzpapa3/aws-credential-exposure-triage.git
cd aws-credential-exposure-triage

# いまの認証情報（AWS_PROFILE、SSO、環境変数など）のアカウントを調べる
bin/triage.sh --profile my-admin --access-key-id AKIAXXXXXXXXXXXXXXXX

# セキュリティ用アカウントなどから、対象アカウントのロールへ AssumeRole して調べる
bin/triage.sh --profile security-audit --role-name IncidentTriageReadOnly \
  --access-key-id AKIAXXXXXXXXXXXXXXXX 123456789012
```

## 前提条件

| 項目 | 内容 |
|---|---|
| シェル | bash 3.2 以上（macOS 標準の bash でも動きます）。Linux、macOS、AWS CloudShell で使えます |
| 必須コマンド | `aws`（AWS CLI v2）、`jq`（1.6 以上）、`xargs`、`awk`、`sed`、`grep`、`sort`、`tr`、`cut`、`head`、`wc`、`mktemp`。CloudShell には最初から入っています |
| 任意 | `curl`（AWS の公開 IP 範囲の取得に使います。なくても動きます）、`caffeinate`（macOS。あれば自動でスリープを防ぎます） |
| ネットワーク | AWS API への接続。`ip-ranges.amazonaws.com` への HTTPS（なくても動きます） |
| パーティション | 商用リージョン（`aws`）を前提にしています。中国リージョンと GovCloud は未対応です |
| 権限 | 読み取り専用の権限。[必要な権限](#必要な権限) を参照してください |

あわせて、次の情報を手元に用意しておくと調査が早くなります。

- 通知に記載されたアクセスキー ID（`AKIA` または `ASIA` で始まる 20 文字）
- 対象アカウントの ID（AssumeRole で調べる場合）
- 組織の拠点や VPN の送信元 IP の一覧（`--known-ips` で照合できます）

## 必要な権限

調査に使う認証情報（AssumeRole の場合は調査用のロール）に、次の API アクションの許可が必要です。すべて参照系で、変更系のアクションは使いません。

| サービス | アクション | 用途 |
|---|---|---|
| STS | `sts:GetCallerIdentity` | 認証情報とアカウントの確認 |
| IAM | `iam:GetAccountSummary`<br>`iam:GetCredentialReport`<br>`iam:ListUsers`<br>`iam:ListRoles`<br>`iam:ListAccessKeys`<br>`iam:GetAccessKeyLastUsed`<br>`iam:ListMFADevices`<br>`iam:GetLoginProfile`<br>`iam:ListAttachedUserPolicies`<br>`iam:ListUserPolicies`<br>`iam:ListGroupsForUser`<br>`iam:ListAttachedGroupPolicies`<br>`iam:ListGroupPolicies`<br>`iam:ListServiceSpecificCredentials` | ユーザー、アクセスキー、MFA、ログインプロファイル、権限、ロール、サービス固有の認証情報（Bedrock API キーなど）、生成済みの認証情報レポート |
| CloudTrail | `cloudtrail:LookupEvents`<br>`cloudtrail:DescribeTrails`<br>`cloudtrail:GetTrailStatus` | イベント履歴の検索、証跡とロギングの状態 |
| Cost Explorer | `ce:GetCostAndUsage` | 日次・リージョン別・サービス別・使用タイプ別のコスト |
| GuardDuty | `guardduty:ListDetectors`<br>`guardduty:GetDetector`<br>`guardduty:ListFindings`<br>`guardduty:GetFindings` | 有効状態と検出結果 |
| EC2 | `ec2:DescribeRegions`<br>`ec2:DescribeInstances`<br>`ec2:DescribeSpotInstanceRequests`<br>`ec2:DescribeSpotFleetRequests`<br>`ec2:DescribeKeyPairs`<br>`ec2:DescribeSecurityGroups`<br>`ec2:DescribeNetworkInterfaces`<br>`ec2:DescribeAddresses` | 有効リージョン、インスタンス、スポット、キーペア、全開放のセキュリティグループ、自アカウントの公開 IP |
| ECS | `ecs:ListClusters`<br>`ecs:DescribeClusters` | クラスターと実行中のタスク数 |
| EKS | `eks:ListClusters` | クラスター |
| RDS | `rds:DescribeDBInstances` | DB インスタンス |
| Lambda | `lambda:ListFunctions` | 関数 |
| Lightsail | `lightsail:GetInstances` | インスタンス |
| SageMaker | `sagemaker:ListNotebookInstances`<br>`sagemaker:ListTrainingJobs` | ノートブックと実行中の学習ジョブ |
| Auto Scaling | `autoscaling:DescribeAutoScalingGroups` | Auto Scaling グループ |

- AssumeRole で調べる場合は、元の認証情報に、調査用ロールに対する `sts:AssumeRole` の許可も必要です。
- 手早く始める場合は、AWS 管理ポリシーの `ReadOnlyAccess` でおおむね足ります。上記のアクションだけに絞った IAM ポリシーは [docs/iam/triage-readonly-policy.json](docs/iam/triage-readonly-policy.json)、信頼ポリシーの例は [docs/permissions.md](docs/permissions.md) にあります。
- 許可が足りない項目は「取得不可」としてレポートの 8 章に記録し、残りの調査を続けます（終了コード 3）。SCP や権限境界で拒否されている操作は、上記の許可があっても取得できません。

## 認証の方式

| 方式 | 指定 | 対象アカウント | 想定する使い方 |
|---|---|---|---|
| 現在の認証情報 | 指定なし、または `--profile` | 認証情報のアカウント | CloudShell、アカウントの管理者が自分で調べる場合 |
| AssumeRole（ロール名） | `--role-name <名前>` とアカウント ID | 指定したアカウント | セキュリティ用アカウントや、運用代行の踏み台から調べる場合 |
| AssumeRole（ARN） | `--role-arn <ARN>` | ARN のアカウント | パスつきのロールや、外部 ID が必要な場合 |

- AssumeRole の元になる認証情報は、`--profile`、`AWS_PROFILE`、環境変数、CLI の既定のチェーン（SSO、CloudShell など）の順に決まります。
- 外部 ID（`--external-id`）、セッション名（`--session-name`）、有効期間（`--duration`）を指定できます。
- AssumeRole で得た一時認証情報は、環境変数とプロセス内だけで保持し、ファイルには書き出しません。期限が近づくと自動で取り直します。
- `--expect-caller-account` を指定すると、元の認証情報のアカウントが想定と違う場合に警告します（踏み台の取り違えの防止）。
- AssumeRole で使うロールの操作は、レポートで「（運用者）」と表示します。ほかに調査・運用する側の主体があれば、`--operator-pattern` で正規表現を追加できます。

## よく使う実行例

| やりたいこと | コマンド |
|---|---|
| 通知のキーを起点に調べる（推奨） | `bin/triage.sh --access-key-id AKIAXXXXXXXXXXXXXXXX` |
| キーが分からない場合（IAM のキーと、イベントに現れるキーを調べる） | `bin/triage.sh` |
| 組織の拠点・VPN の IP と照合する | `bin/triage.sh --known-ips ips.txt` |
| 運用代行など、調査する側のロールを区別する | `bin/triage.sh --operator-pattern '^(OpsRole\|SupportRole)$'` |
| 生データ（JSON）も残す | `bin/triage.sh --raw` |
| コストに関係なく Bedrock の呼び出し元を調べる | `bin/triage.sh --bedrock` |
| 追加のキーだけを調べる（再実行用） | `bin/triage.sh --keys-only --access-key-id AKIA...,AKIA...` |
| 遡る日数を短くする | `bin/triage.sh --days 30` |

すべてのオプションは `bin/triage.sh --help` で確認できます。

### 環境変数

| 変数 | 既定 | 内容 |
|---|---|---|
| `TRIAGE_OUTPUT_DIR` | `<リポジトリ>/output` | 出力先のベースディレクトリ（`--output-dir` と同じ） |
| `OPERATOR_PATTERN` | なし | `--operator-pattern` と同じ |
| `KEY_AGE_DAYS` / `DORMANT_DAYS` | 90 / 90 | 長期キー・休眠ユーザーの閾値（日） |
| `CT_INTERVAL` | 0.6 | `lookup-events` の呼び出し間隔（秒）。API の上限は約 2 回/秒です |
| `KEY_MAX_EVENTS` | 1000 | キー・リージョンごとの取得上限（件） |
| `KEY_WINDOW_DAYS` / `KEY_WINDOW_EVENTS` / `KEY_WINDOW_MAX` | 10 / 200 / 9 | 打ち切り時の補完取得（窓の幅、窓ごとの件数、窓の最大数） |
| `EXTRA_KEY_CAP` | 10 | IAM に存在しないが、イベントに現れるキーの追跡数の上限 |
| `DERIVED_CAP` | 20 | 派生キー（一時認証キーなど）の追跡数の上限 |
| `FED_CAP` | 10 | フェデレーションセッションの追跡数の上限 |
| `BEDROCK_USAGE_PATTERN` | `(^\|-)MP:\|_tokens\|bedrock\|Bedrock` | Bedrock の追加検索を起動する、コストの使用タイプのパターン |
| `REFRESH_MARGIN` | 600 | AssumeRole の認証情報の残りがこの秒数を下回ったら取り直す |
| `AWSIP_URL` | AWS 公開の `ip-ranges.json` | IP 範囲の取得元（テストでは `file://` を指定） |
| `TRIAGE_NO_CAFFEINATE` | なし | 1 にすると、macOS で `caffeinate` を使いません |
| `USAGE_WRITE_MAX` | 10000 | 利用系の検索で、変更系のイベントをまとめて取得する上限（件）。先頭 50 件から全体の件数を見積もり、超える見込みのリージョンは最初からイベント名ごとに検索します |

このスクリプトによる API 呼び出しは、対応する AWS CLI であれば、CloudTrail の User-Agent に `app/aws-credential-exposure-triage` が付きます（`AWS_SDK_UA_APP_ID`）。レポートでは、この印がある呼び出し（以前の実行を含む）を集計から外し、件数を 8.2 章に記載します。

### 終了コード

| コード | 意味 |
|---|---|
| 0 | 完了（取得できなかった項目なし） |
| 1 | 引数・前提の誤り（コマンド不足、不正なキー ID、アカウントの不一致など） |
| 2 | 認証に失敗 |
| 3 | 完了したが、一部が取得不可、またはレポート生成中にエラーがあった |

件数上限による打ち切り（TRUNCATED）、補完取得（SAMPLED）、SCP で拒否されたリージョンは、取得不可には数えません。

## 調査の流れ

| フェーズ | 内容 |
|---|---|
| 0〜2 | 認証の確認、（必要なら）AssumeRole、有効リージョンの列挙（未オプトインは除外） |
| 2b | 各リージョンを 1 回だけ試し、SCP で拒否されたリージョンを調査対象から除外 |
| 3 | IAM（ユーザー、キー、権限、ロール）、Cost Explorer、IAM 系・アカウント系の CloudTrail |
| 4 | リージョンごとに、利用系 CloudTrail、リソースの棚卸し、GuardDuty、CloudTrail の証跡 |
| 4c | コストに Bedrock・Marketplace のトークン課金があれば、Bedrock の呼び出し元を検索 |
| 4b | キー起点の追跡、派生キーの追跡、キーの持ち主の追跡、フェデレーションセッションの追跡 |
| 5 | 認証切れで失敗したタスクの再実行 |
| 6 | レポート生成 |

### キー起点の追跡

- `--access-key-id` を指定すると、そのキーを全有効リージョンで、CloudTrail の AccessKeyId 属性により検索します。
- 指定しない場合は、次の順で追跡します。
  1. IAM には存在しないが、イベント（削除・無効化の対象、Bedrock の呼び出しなど）に現れるキー。流出に気づいた管理者が、すでにキーを無効化・削除していることが多いためです。
  2. IAM のアクティブな全キー（最終使用が新しい順）。
- キーが多い場合は、`--key-batch`（既定 10 本）ずつ実行します。残りがある場合、端末で実行していれば「追加調査しますか？」と確認します。端末でない場合は、未追跡のキーと再実行用のコマンドを、レポートの 4.5 章に記載します。
- 追跡したキーが発行した一時認証キー（GetSessionToken、AssumeRole など）と、新規作成したアクセスキーを、1 段階だけ追跡します。
- 追跡したキーの持ち主（IAM ユーザー）を、Username 属性でも検索します。コンソールなど、キー以外の経路による操作を拾うためです。
- `GetFederationToken` で発行された一時認証は、コンソールのセッションに換えられると、別のキー ID で記録されます。セッション名を Username 属性で検索して、コンソールでの操作を取得します。

## 出力

`output/<アカウント ID>_<日時>/` に出力します。

| ファイル | 内容 |
|---|---|
| `report.md` | 調査レポート |
| `status.tsv` | 取得に失敗・不完全だった項目（収集項目、リージョン、API、状態、メッセージ） |
| `execution.log` | 実行した API 呼び出しと結果 |
| `report_errors.log` | レポート生成中のエラー（あるときだけ） |
| `raw/` | 生データ（`--raw` 指定時のみ） |

出力には、IP アドレス、ユーザー名、キー ID が含まれます。ディレクトリは権限 700、ファイルは 600 で作成し、`output/` は git の管理対象外にしています。共有する場合は、転記する範囲に注意してください。

### レポートの構成

| 章 | 内容 |
|---|---|
| 1 | 調査概要（対象、実施者、認証方式、実行環境、遡り日数） |
| 2 | 判断材料の一覧、2.1 主な出来事の時系列 |
| 3 | IAM（ユーザー、キー、ロール、ユーザーの権限、外部を信頼するロール） |
| 4 | CloudTrail の所見（IAM 変更、リソース作成・防御機能・一時認証、コンソールログイン、キー起点の追跡、フェデレーションセッション、ルートの操作、Bedrock） |
| 5 | リソース（リージョン別、GuardDuty、証跡） |
| 6 | コスト（日次、リージョン別、サービス別、使用タイプ別） |
| 7 | 送信元 IP の集計 |
| 8 | 確認できなかった範囲 |
| 9 | アカウントの管理者への確認事項（定型） |
| 10 | 付録（API 呼び出しの要約） |

### 表の読み方

- **AWS 由来**: AWS の公開 IP 範囲（IPv4）との照合結果です。AWS 上の NAT・踏み台・VPN の出口を見分ける印で、組織の正規の出口かどうかは別に確認が必要です。**【自アカウント】** は、対象アカウントの ENI・Elastic IP と一致したものです（調査時点の割り当てのみ）。
- **【ヘッドレス】**: User-Agent が HeadlessChrome などのヘッドレスブラウザのものです。
- **（運用者）**: AssumeRole に使ったロール、または `--operator-pattern` に一致する主体の操作です。
- **TRUNCATED / SAMPLED**: 件数上限で打ち切ったものと、古い期間を窓に区切って一部だけ補完したものです。「取得できた最古」より前は、全イベントを網羅していません。
- **サービス固有の認証情報**: Bedrock の長期 API キーなど、アクセスキーとは別の認証情報です。利用しても最終使用日時に反映されないため、休眠ユーザーの判定から外しています。
- **AccessDenied 系**: 権限の探索のほか、SCP、権限境界、MFA を必須にするポリシーによる明示的な拒否でも増えます。各キーの「エラーの内訳」のメッセージで区別してください。

## 注意と制約

- SCP でリージョンを制限している場合、拒否されたリージョンは調査せず、8.3 章に一覧を載せます。取得不可には数えません。
- 読み取り専用です。キーの無効化、リソースの変更、S3 のオブジェクトの取得は行いません。認証情報レポートの生成（`generate-credential-report`）もしません。
- CloudTrail の検索は、管理イベントの直近 90 日分です。データイベント（S3 のオブジェクト操作など）と、90 日より前のイベントは追えません。証跡がなくても、イベント履歴から 90 日分は検索できます。
- キー・リージョンごとに 1000 件で打ち切るため、常時使われるキーでは、古い時期が欠けることがあります（補完は一部のみ）。
- 他アカウントのロールへ AssumeRole したあとの操作は、相手側アカウントの CloudTrail に記録されるため、追跡できません。
- IPv6 は「AWS 由来」の照合をしません。自アカウントの IP は、調査時点のものだけです。
- 調査中も、対象アカウントでは封じ込めなどの作業が進んでいることがあります。時系列は、管理者の説明と突き合わせて読んでください。
- 第三者による利用だったかどうかは、このレポートだけでは断定できません。

## 困ったとき

| 症状 | 対処 |
|---|---|
| 終了コード 2 | 認証情報を確認します（`aws sts get-caller-identity`、`aws sso login` など）。CloudShell では、ブラウザを再読み込みします |
| 「現在の認証情報のアカウントと異なります」 | 別のアカウントを調べるときは、`--role-name` か `--role-arn` を指定します |
| AssumeRole に失敗する | ロール名、信頼ポリシー、外部 ID を確認します |
| 終了コード 3 | `status.tsv` とレポートの 8.1 章で、取得できなかった項目を確認します。`report_errors.log` があれば、そちらも確認します |
| `Signature expired` で失敗する | 実行中のスリープや時刻のずれが考えられます。認証切れとして、自動で 1 回だけ再実行します |
| キーが多く、一部が未追跡 | レポートの 4.5 章にあるコマンド（`--keys-only`）で、続きを実行します |

## テスト

実アカウントには接続せず、固定の JSON を返す `aws` のスタブ（`tests/stub/aws`、要 `python3`）で、通しの動作を確認できます。

```bash
tests/run_stub.sh                    # 現在の認証情報の方式
tests/run_stub.sh assume             # AssumeRole の方式
tests/run_stub.sh assume --key-batch 5
```

静的解析:

```bash
shellcheck -x -s bash -S warning -e SC1091,SC2034,SC2329 bin/triage.sh libexec/task.sh lib/*.sh lib/collectors/*.sh
```

## ディレクトリ構成

```
bin/triage.sh            エントリポイント（引数、認証、フェーズ制御）
lib/common.sh            共通関数、CloudTrail イベントの縮約、イベント名の一覧
lib/auth.sh              認証（現在の認証情報 / AssumeRole）、取り直し
lib/keytrace.sh          キー起点の追跡（対象選定、バッチ、派生キー、フェデレーション）
lib/bedrock.sh           Bedrock の追加検索の判定
lib/awsip.sh             AWS の公開 IP 範囲との照合
lib/report.sh            Markdown レポートの生成
lib/collectors/          収集項目（IAM、CloudTrail、リソース、コスト、GuardDuty、証跡 ほか）
libexec/task.sh          並列実行される 1 タスク
docs/                    設計の概要、必要な権限
tests/                   スタブと通し実行
```

## ライセンス

[MIT License](LICENSE)

## 免責

このツールは調査の補助です。結果の正確さや網羅性は保証しません。インシデント対応の判断は、利用者の責任で行ってください。
