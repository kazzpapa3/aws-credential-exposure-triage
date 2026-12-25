#!/usr/bin/env bash
# shellcheck shell=bash
# 認証。次の 2 つの方式に対応する。
#
#   default : いま使える認証情報（環境変数、AWS_PROFILE / --profile、IAM Identity Center、
#             CloudShell のコンテナ認証情報など）をそのまま使う。対象は、その認証情報のアカウント。
#   assume  : --role-arn / --role-name で指定したロールへ AssumeRole し、その一時認証情報で調査する。
#             元の認証情報（ソース）は --profile、AWS_PROFILE、環境変数、既定のチェーンの順に決める。
#
# 一時認証情報は環境変数とプロセス内だけで保持し、ファイルには書き出さない。

AUTH_MODE="default"
SOURCE_PROFILE="${SOURCE_PROFILE:-}"
ROLE_ARN="${ROLE_ARN:-}"
ROLE_NAME="${ROLE_NAME:-}"
EXTERNAL_ID="${EXTERNAL_ID:-}"
ROLE_SESSION_NAME="${ROLE_SESSION_NAME:-}"
ROLE_DURATION="${ROLE_DURATION:-3600}"
CRED_EXPIRES_EPOCH=""
PARTITION="aws"

# ソースの認証情報（環境変数で渡された静的キー）を退避する変数。export しない。
_SRC_AK=""; _SRC_SK=""; _SRC_ST=""

# ソースの認証情報で aws を実行する（assume 方式の AssumeRole、ログイン確認に使う）
_src_aws() {
  if [ -n "$SOURCE_PROFILE" ]; then
    env -u AWS_ACCESS_KEY_ID -u AWS_SECRET_ACCESS_KEY -u AWS_SESSION_TOKEN -u AWS_PROFILE \
      aws --profile "$SOURCE_PROFILE" "$@"
  elif [ -n "$_SRC_AK" ]; then
    if [ -n "$_SRC_ST" ]; then
      env -u AWS_PROFILE AWS_ACCESS_KEY_ID="$_SRC_AK" AWS_SECRET_ACCESS_KEY="$_SRC_SK" AWS_SESSION_TOKEN="$_SRC_ST" aws "$@"
    else
      env -u AWS_PROFILE -u AWS_SESSION_TOKEN AWS_ACCESS_KEY_ID="$_SRC_AK" AWS_SECRET_ACCESS_KEY="$_SRC_SK" aws "$@"
    fi
  else
    env -u AWS_ACCESS_KEY_ID -u AWS_SECRET_ACCESS_KEY -u AWS_SESSION_TOKEN aws "$@"
  fi
}

# 起動時に 1 回だけ呼ぶ。方式を決め、ソースの認証情報を退避する。
auth_init() {
  if [ -n "$ROLE_ARN" ] || [ -n "$ROLE_NAME" ]; then AUTH_MODE="assume"; fi
  # AWS_PROFILE が設定されていれば、それをソースのプロファイルとして扱う
  if [ -z "$SOURCE_PROFILE" ] && [ -n "${AWS_PROFILE:-}" ]; then SOURCE_PROFILE="$AWS_PROFILE"; fi
  if [ -z "$SOURCE_PROFILE" ] && [ -n "${AWS_ACCESS_KEY_ID:-}" ]; then
    _SRC_AK="$AWS_ACCESS_KEY_ID"; _SRC_SK="${AWS_SECRET_ACCESS_KEY:-}"; _SRC_ST="${AWS_SESSION_TOKEN:-}"
  fi
  if [ "$AUTH_MODE" = "default" ]; then
    # 既定の方式では、CLI の認証情報チェーンをそのまま使う（CloudShell や SSO の自動更新が効く）
    if [ -n "$SOURCE_PROFILE" ]; then export AWS_PROFILE="$SOURCE_PROFILE"; fi
  fi
}

# ソースの認証情報を確認する。CALLER_ARN / CALLER_ACCOUNT / PARTITION を設定する。
auth_check_login() {
  local out
  out=$(_src_aws sts get-caller-identity --output json 2>&1) || { AUTH_ERROR="$out"; return 1; }
  CALLER_ARN=$(printf '%s' "$out" | jq -r '.Arn')
  CALLER_ACCOUNT=$(printf '%s' "$out" | jq -r '.Account')
  PARTITION=$(printf '%s' "$CALLER_ARN" | awk -F: '{print $2}')
  [ -n "$PARTITION" ] || PARTITION="aws"
  return 0
}

# assume 方式で使うロールの ARN（--role-arn をそのまま、または --role-name とアカウント ID から組み立てる）
auth_role_arn() {
  if [ -n "$ROLE_ARN" ]; then
    printf '%s' "$ROLE_ARN"
  else
    printf 'arn:%s:iam::%s:role/%s' "$PARTITION" "$ACCOUNT_ID" "${ROLE_NAME#/}"
  fi
}

# 対象アカウントへ AssumeRole し、認証情報を export する（assume 方式のみ）
auth_assume() {
  local out arn sess
  [ "$AUTH_MODE" = "assume" ] || return 0
  arn=$(auth_role_arn)
  sess="${ROLE_SESSION_NAME:-credential-triage-$(date +%s)}"
  set -- sts assume-role --role-arn "$arn" --role-session-name "$sess" \
    --duration-seconds "$ROLE_DURATION" --output json
  [ -n "$EXTERNAL_ID" ] && set -- "$@" --external-id "$EXTERNAL_ID"
  out=$(_src_aws "$@" 2>&1) || {
    log "AssumeRole に失敗: $(printf '%s' "$out" | head -n 2 | tr '\n' ' ')"
    return 1
  }
  # 一時認証情報を環境変数に置く。AWS_PROFILE が残っていると、環境変数の認証情報より優先されるため外す
  unset AWS_PROFILE AWS_DEFAULT_PROFILE
  AWS_ACCESS_KEY_ID=$(printf '%s' "$out" | jq -r '.Credentials.AccessKeyId')
  AWS_SECRET_ACCESS_KEY=$(printf '%s' "$out" | jq -r '.Credentials.SecretAccessKey')
  AWS_SESSION_TOKEN=$(printf '%s' "$out" | jq -r '.Credentials.SessionToken')
  export AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
  CRED_EXPIRES_EPOCH=$(printf '%s' "$out" | jq -r "$JQ_DEFS .Credentials.Expiration | ts | floor")
  return 0
}

# 残り有効時間が REFRESH_MARGIN 秒を下回っていたら再取得する。
# default 方式では、更新は CLI（CloudShell のコンテナ認証情報、SSO のキャッシュなど）に任せる。
auth_ensure_fresh() {
  local now remain
  [ "$AUTH_MODE" = "assume" ] || return 0
  [ -n "$CRED_EXPIRES_EPOCH" ] || return 0
  now=$(date +%s)
  remain=$((CRED_EXPIRES_EPOCH - now))
  if [ "$remain" -lt "$REFRESH_MARGIN" ]; then
    log "認証情報の残り ${remain} 秒のため再取得します"
    auth_assume || return 1
  fi
  return 0
}

# 認証切れのあとに呼ぶ。assume 方式は取り直し、default 方式は使えるかどうかだけ確認する。
auth_refresh() {
  if [ "$AUTH_MODE" = "assume" ]; then
    auth_assume
  else
    aws sts get-caller-identity --output json >/dev/null 2>&1
  fi
}

# 再ログインの案内（終了コード 2 の前に表示する）
auth_hint() {
  if [ -n "$SOURCE_PROFILE" ]; then
    log "  プロファイル '$SOURCE_PROFILE' の認証情報を更新してください（例: aws sso login --profile ${SOURCE_PROFILE}）"
  elif [ "${AWS_EXECUTION_ENV:-}" = "CloudShell" ]; then
    log "  CloudShell のセッションが切れた可能性があります。ブラウザを再読み込みしてから実行し直してください"
  else
    log "  AWS CLI の認証情報を設定してください（aws configure / aws sso login / 環境変数など）"
  fi
}
