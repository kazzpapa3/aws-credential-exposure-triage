#!/usr/bin/env bash
# shellcheck shell=bash
# CloudTrail（利用系・ログイン・証跡停止）。リージョンごとに実行する。
#  - <region>.named.ndjson : 指定イベント名の検索結果（DAYS 日分）
#  - <region>.recent.ndjson: 全イベントの直近サンプル（送信元 IP の集計用。件数上限あり）
#
# 検索の回数を減らすため、まず ReadOnly=false（変更系のイベント）を 1 回の検索で取得し、
# CT_USAGE_EVENTS に含まれるものだけを手元で選び出す。
# 上限（USAGE_WRITE_MAX 件、既定 10000）で打ち切られたリージョンだけ、従来どおりイベント名ごとに検索する。
# 参照系として記録されるイベント（CT_USAGE_INDIVIDUAL）は、常にイベント名ごとに検索する。
# AWS CLI の起動回数が、リージョンあたり約 50 回から数回に減る（CPU の小さい CloudShell で効く）。
# ページ分けは 1 回の CLI の中で行われるため、上限を大きくしても起動回数は増えない（取得時間は件数に比例する）。

CT_USAGE_INDIVIDUAL="${CT_USAGE_INDIVIDUAL:-GetSessionToken GetFederationToken ConsoleLogin}"

collect_cloudtrail_usage() {
  local region="$1" d="$WORK_DIR/cloudtrail_usage" named recent writes n write_names=""
  mkdir -p "$d"
  named="$d/$region.named.ndjson"
  recent="$d/$region.recent.ndjson"
  writes="$d/.$region.writes.ndjson"
  : > "$named"; : > "$recent"; : > "$writes"

  for n in $CT_USAGE_EVENTS; do
    case " $CT_USAGE_INDIVIDUAL " in *" $n "*) ;; *) write_names="$write_names $n" ;; esac
  done

  CT_QUIET_TRUNC=1
  ct_lookup_attr "$region" ReadOnly false "$writes" "${USAGE_WRITE_MAX:-10000}" "$START_EPOCH"
  CT_QUIET_TRUNC=0
  if [ "$AWS_CALL_STATUS" = OK ]; then
    jq -c --arg l "$write_names" "$JQ_DEFS"'select((.name // "") | inl($l))' "$writes" >> "$named"
    if [ "$CT_TRUNC" = 1 ]; then
      # 変更系のイベントが多いリージョン: 取得しきれなかった期間を、イベント名ごとの検索で補う
      log "利用系の検索: ${region} は変更系のイベントが ${USAGE_WRITE_MAX:-10000} 件を超えたため、イベント名ごとに検索します"
      status_add "lookup:ReadOnly=false" TRUNCATED "変更系のイベントが ${USAGE_WRITE_MAX:-10000} 件を超えたため、イベント名ごとの検索に切り替え"
      for n in $write_names; do
        ct_lookup "$region" "$n" "$named" 500 "$START_EPOCH"
      done
    fi
  fi
  # ReadOnly=false が失敗した場合（権限不足など）は、同じ理由で失敗する検索を繰り返さない（失敗は status.tsv に記録済み）

  for n in $CT_USAGE_INDIVIDUAL; do
    case " $CT_USAGE_EVENTS " in *" $n "*) ct_lookup "$region" "$n" "$named" 500 "$START_EPOCH" ;; esac
  done
  ct_lookup "$region" "" "$recent" 1000 "$RECENT_START_EPOCH"
  rm -f "$writes"
}
