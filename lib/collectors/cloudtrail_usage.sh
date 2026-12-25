#!/usr/bin/env bash
# shellcheck shell=bash
# CloudTrail（利用系・ログイン・証跡停止）。リージョンごとに実行する。
#  - <region>.named.ndjson : 指定イベント名の検索結果（DAYS 日分）
#  - <region>.recent.ndjson: 全イベントの直近サンプル（送信元 IP の集計用。件数上限あり）

collect_cloudtrail_usage() {
  local region="$1" d="$WORK_DIR/cloudtrail_usage" named recent n
  mkdir -p "$d"
  named="$d/$region.named.ndjson"
  recent="$d/$region.recent.ndjson"
  : > "$named"
  : > "$recent"
  for n in $CT_USAGE_EVENTS; do
    ct_lookup "$region" "$n" "$named" 500 "$START_EPOCH"
  done
  ct_lookup "$region" "" "$recent" 1000 "$RECENT_START_EPOCH"
}
