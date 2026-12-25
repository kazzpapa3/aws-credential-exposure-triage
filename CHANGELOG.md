# 変更履歴

## 1.1.1

- 認証情報の取得や通信の一時的な失敗を、スロットリングと同じく最大 5 回まで再試行するようにした。CloudShell で並列に呼び出すと、コンテナ認証情報の配布元が一時的に 500 を返し（`Error when retrieving credentials from container-role`）、キー起点の追跡の一部が取得できないことがあった。

## 1.1.0

- SCP でリージョンを制限しているアカウントに対応。フェーズ 2b で各リージョンを 1 回だけ試し、SCP で拒否されたリージョンを調査対象から外して 8.3 章に記載するようにした。取得不可には数えない。
- 利用系の CloudTrail 検索を、`ReadOnly=false` の 1 回の検索にまとめた。上限に達したリージョンだけイベント名ごとに検索する。AWS CLI の起動回数がリージョンあたり約 50 回から 5 回程度に減り、CPU の小さい CloudShell でも時間がかかりにくくなった。
- 8.1 章で、同じ理由の失敗を 1 行にまとめるようにした。打ち切りと補完は別の表にした。
- サービス固有の認証情報（Bedrock の長期 API キーなど）を取得し、3.1 章と判断材料に表示するようにした。休眠ユーザーの判定から外した。必要な権限に `iam:ListServiceSpecificCredentials` を追加。
- この調査ツール自身の API 呼び出し（User-Agent の `app/aws-credential-exposure-triage`）を集計から外し、件数を 8.2 章に記載するようにした。
- CloudShell では、無操作でセッションが切れることを開始時に案内し、キー起点の追跡で入力を待たないようにした。
- macOS の bash 3.2 で、全角文字の直前の変数展開が失敗する問題を修正。
- jq の内部関数 `_nwise` を使わないようにした（jq の版によって ECS の取得に失敗していた）。

## 1.0.0

公開版の最初のリリースです。

- 認証の方式を選べるようにした（現在の認証情報 / `--role-name` / `--role-arn`）。`--external-id`、`--session-name`、`--duration`、`--expect-caller-account` を追加。
- アカウント ID を省略できるようにした（現在の認証情報のアカウントを調べる）。
- 特定の組織に固有のロール名・アカウント・プロファイルの既定値を削除し、調査する側の主体の区別を `--operator-pattern` に一般化した。
- AWS CloudShell での実行に対応（自動更新される認証情報の利用、結果の保存先についての警告、ダウンロードの案内）。
- macOS では `caffeinate` で自動的にスリープを防ぐようにした。
- API 呼び出しの User-Agent に `app/aws-credential-exposure-triage` を付けるようにした（対応する CLI のみ）。
- 必要な権限の一覧（`docs/permissions.md`）と IAM ポリシーの例を追加。
