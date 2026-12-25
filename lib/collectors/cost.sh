#!/usr/bin/env bash
# shellcheck shell=bash
# Cost Explorer: 日次コストをリージョン別・サービス別・使用タイプ別に取得（us-east-1 エンドポイント）
# 結果が 1 ページに収まらない場合（NextPageToken あり）は TRUNCATED を記録する。

collect_cost() {
  local d="$WORK_DIR/cost" start end f label dim
  mkdir -p "$d"
  start=$(jq -n -r --argjson n "$NOW_EPOCH" '($n - 14*86400) | strftime("%Y-%m-%d")')
  end=$(jq -n -r --argjson n "$NOW_EPOCH" '($n + 86400) | strftime("%Y-%m-%d")')

  for dim in "region:REGION" "service:SERVICE" "usage:USAGE_TYPE"; do
    f="$d/${dim%%:*}.json"
    label="ce-${dim%%:*}"
    if aws_call "$label" "$f" ce get-cost-and-usage --region us-east-1 \
        --time-period "Start=$start,End=$end" --granularity DAILY \
        --metrics UnblendedCost --group-by "Type=DIMENSION,Key=${dim##*:}"; then
      if jq -e '.NextPageToken != null' "$f" >/dev/null 2>&1; then
        status_add "$label" TRUNCATED "結果が 1 ページを超えたため先頭のみ"
      fi
    fi
  done
}
