#!/usr/bin/env bash
# shellcheck shell=bash
# CloudTrail（キー起点の追跡）。リージョンごとに実行する。
#  1. KEYS_FILE のアクセスキー ID（1 行 1 件）ごとに、AccessKeyId 属性で DAYS 日分を検索する。
#     結果は cloudtrail_key/<region>.ndjson に追記する（バッチ・再実行しても、レポート側でイベント ID により重複排除する）。
#  2. 1 で KEY_MAX_EVENTS 件の打ち切りが出た場合の補完取得は、common.sh の ct_lookup_deep が行う。
#  3. USERS_FILE の IAM ユーザー名ごとに、Username 属性で検索する（コンソールのセッションなど、
#     キー以外の経路による操作を拾う）。結果は cloudtrail_user/<region>.ndjson に追記する。

collect_cloudtrail_key() {
  local region="$1" d="$WORK_DIR/cloudtrail_key" du="$WORK_DIR/cloudtrail_user" kid usr
  mkdir -p "$d" "$du"

  if [ -s "${KEYS_FILE:-}" ]; then
    while IFS= read -r kid; do
      [ -n "$kid" ] || continue
      ct_lookup_deep "$region" AccessKeyId "$kid" "$d/$region.ndjson"
    done < "$KEYS_FILE"
  fi

  if [ -s "${USERS_FILE:-}" ]; then
    while IFS= read -r usr; do
      [ -n "$usr" ] || continue
      ct_lookup_attr "$region" Username "$usr" "$du/$region.ndjson" "${KEY_MAX_EVENTS:-1000}" "$START_EPOCH"
    done < "$USERS_FILE"
  fi
}
