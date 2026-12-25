#!/usr/bin/env bash
# shellcheck shell=bash
# GuardDuty の有効状態と、未アーカイブの検出結果（新しい順に最大 50 件）。
# 出力: $WORK_DIR/detect/<region>.gd.json
#   {enabled: true|false|null, detector: ID|null, findings: [...]|null, truncated: bool}
# 取得できなかった場合はファイルを作らない（レポートで「取得不可」と表示する）。

collect_guardduty() {
  local region="$1" d="$WORK_DIR/detect" t1 t2 t3 t4 det st="null" ids trunc=false fj="null"
  mkdir -p "$d"
  t1="$WORK_DIR/.gd1.$$.$RANDOM.json"; t2="$WORK_DIR/.gd2.$$.$RANDOM.json"
  t3="$WORK_DIR/.gd3.$$.$RANDOM.json"; t4="$WORK_DIR/.gd4.$$.$RANDOM.json"

  if ! aws_call gd-detectors "$t1" guardduty list-detectors --region "$region"; then
    rm -f "$t1" "$t2" "$t3" "$t4"; return 0
  fi
  det=$(jq -r '.DetectorIds[0] // empty' "$t1")
  if [ -z "$det" ]; then
    echo '{"enabled":false,"detector":null,"findings":[],"truncated":false}' > "$d/$region.gd.json"
    rm -f "$t1" "$t2" "$t3" "$t4"; return 0
  fi

  if aws_call gd-detector "$t2" guardduty get-detector --region "$region" --detector-id "$det"; then
    st=$(jq '.Status == "ENABLED"' "$t2")
  fi

  if aws_call gd-list "$t3" guardduty list-findings --region "$region" --detector-id "$det" \
      --finding-criteria '{"Criterion":{"service.archived":{"Eq":["false"]}}}' \
      --sort-criteria '{"AttributeName":"updatedAt","OrderBy":"DESC"}' --max-items 50; then
    jq -e '.NextToken != null' "$t3" >/dev/null 2>&1 && trunc=true
    ids=$(jq -r '.FindingIds[]?' "$t3" | tr '\n' ' ')
    if [ -z "$ids" ]; then
      fj="[]"
    else
      # shellcheck disable=SC2086  # ID は空白を含まないため、意図的に分割する
      if aws_call gd-get "$t4" guardduty get-findings --region "$region" --detector-id "$det" --finding-ids $ids; then
        fj=$(jq -c '[.Findings[] | {id:.Id, type:.Type, sev:.Severity, title:.Title, updated:.UpdatedAt,
                                    count:(.Service.Count // 1), res:(.Resource.ResourceType // "-")}]' "$t4")
      fi
    fi
  fi

  jq -c -n --argjson en "$st" --arg det "$det" --argjson f "$fj" --argjson tr "$trunc" \
    '{enabled:$en, detector:$det, findings:$f, truncated:$tr}' > "$d/$region.gd.json"
  rm -f "$t1" "$t2" "$t3" "$t4"
}
