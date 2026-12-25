#!/usr/bin/env bash
# shellcheck shell=bash
# CloudTrail（IAM 変更系・アカウント系）。グローバルサービスのイベントは us-east-1 に記録される。

collect_cloudtrail_iam() {
  local region="$1" d="$WORK_DIR/cloudtrail_iam" out n
  mkdir -p "$d"
  out="$d/$region.ndjson"
  : > "$out"
  for n in $CT_IAM_EVENTS $CT_ACCOUNT_EVENTS; do
    ct_lookup "$region" "$n" "$out" 500 "$START_EPOCH"
  done
}
