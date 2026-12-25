#!/usr/bin/env bash
# shellcheck shell=bash
# CloudTrail（Bedrock の呼び出し元）。コストに Bedrock・Marketplace のトークン課金が現れたときだけ実行する。
# EventSource=bedrock.amazonaws.com で検索し、誰が（ユーザー・ロール・キー）、どこから、どのモデルを呼んだかを拾う。
# InvokeModel / Converse は管理イベントとして記録される（プロンプトや応答は含まれない）。

collect_cloudtrail_bedrock() {
  local region="$1" d="$WORK_DIR/cloudtrail_bedrock"
  mkdir -p "$d"
  ct_lookup_deep "$region" EventSource bedrock.amazonaws.com "$d/$region.ndjson"
}
