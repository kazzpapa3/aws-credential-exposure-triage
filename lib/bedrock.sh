#!/usr/bin/env bash
# shellcheck shell=bash
# Bedrock の呼び出し元の追加検索（LLMjacking の確認）。
# コストの使用タイプに BEDROCK_USAGE_PATTERN（Marketplace のトークン課金など）が現れたとき、
# その使用タイプの接頭辞（USE1 など）に対応するリージョンと、us-east-1 で、EventSource=bedrock.amazonaws.com を検索する。
# --bedrock 指定時は、コストに関係なく us-east-1 を検索する。
#   bedrock_usage.tsv   該当した使用タイプ（使用タイプ \t 14 日間の合計 USD \t リージョン）
#   bedrock_regions.txt 検索したリージョン

bedrock_decide() {
  local W="$WORK_DIR"
  : > "$W/bedrock_usage.tsv"; : > "$W/bedrock_regions.txt"
  if [ -s "$W/cost/usage.json" ]; then
    jq -r --arg pat "$BEDROCK_USAGE_PATTERN" '
      def reg: {"USE1":"us-east-1","USE2":"us-east-2","USW1":"us-west-1","USW2":"us-west-2","APN1":"ap-northeast-1","APN2":"ap-northeast-2",
                "APN3":"ap-northeast-3","APS1":"ap-southeast-1","APS2":"ap-southeast-2","APS3":"ap-south-1","EUC1":"eu-central-1","EUW1":"eu-west-1",
                "EUW2":"eu-west-2","EUW3":"eu-west-3","EUN1":"eu-north-1","CAN1":"ca-central-1","SAE1":"sa-east-1"};
      [.ResultsByTime[].Groups[]? | {k:.Keys[0], v:(.Metrics.UnblendedCost.Amount | tonumber)} | select(.v > 0 and (.k | test($pat)))]
      | group_by(.k) | map({k:.[0].k, v:(map(.v) | add)}) | sort_by(-.v)[]
      | [.k, (.v * 100 | round / 100), ((reg[(.k | capture("^(?<p>[A-Z]{3}[0-9])-")? | .p)] // "us-east-1"))] | @tsv' "$W/cost/usage.json" > "$W/bedrock_usage.tsv"
  fi
  # 該当する使用タイプがあれば、そのリージョンと us-east-1（Marketplace 経由の課金は USE1 になりやすい）を検索する
  if [ -s "$W/bedrock_usage.tsv" ]; then
    { cut -f3 "$W/bedrock_usage.tsv"; echo us-east-1; } > "$W/.br.raw"
  elif [ "${FORCE_BEDROCK:-0}" -eq 1 ]; then
    echo us-east-1 > "$W/.br.raw"
  else
    : > "$W/.br.raw"
  fi
  sort -u "$W/.br.raw" | grep -Fxf "$W/regions.txt" > "$W/bedrock_regions.txt" || true
  rm -f "$W/.br.raw"
}

bedrock_run() {
  bedrock_decide
  if [ ! -s "$WORK_DIR/bedrock_regions.txt" ]; then return 0; fi
  log "フェーズ 4c: Bedrock の呼び出し元の検索（$(tr '\n' ' ' < "$WORK_DIR/bedrock_regions.txt")）"
  auth_ensure_fresh || exit 2
  : > "$WORK_DIR/tasks_bedrock.txt"
  while IFS= read -r r; do printf 'cloudtrail_bedrock %s\n' "$r" >> "$WORK_DIR/tasks_bedrock.txt"; done < "$WORK_DIR/bedrock_regions.txt"
  run_tasks "$WORK_DIR/tasks_bedrock.txt"
}
