# 変更履歴

## 1.0.0

公開版の最初のリリースです。

- 認証の方式を選べるようにした（現在の認証情報 / `--role-name` / `--role-arn`）。`--external-id`、`--session-name`、`--duration`、`--expect-caller-account` を追加。
- アカウント ID を省略できるようにした（現在の認証情報のアカウントを調べる）。
- 特定の組織に固有のロール名・アカウント・プロファイルの既定値を削除し、調査する側の主体の区別を `--operator-pattern` に一般化した。
- AWS CloudShell での実行に対応（自動更新される認証情報の利用、結果の保存先についての警告、ダウンロードの案内）。
- macOS では `caffeinate` で自動的にスリープを防ぐようにした。
- API 呼び出しの User-Agent に `app/aws-credential-exposure-triage` を付けるようにした（対応する CLI のみ）。
- 必要な権限の一覧（`docs/permissions.md`）と IAM ポリシーの例を追加。
