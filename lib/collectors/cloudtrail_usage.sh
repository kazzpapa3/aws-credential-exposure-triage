#!/usr/bin/env bash
# shellcheck shell=bash
# CloudTrail（利用系・ログイン・証跡停止）。リージョンごとに実行する。
#  - <region>.named.ndjson : 指定イベント名の検索結果（DAYS 日分）
#  - <region>.recent.ndjson: 全イベントの直近サンプル（送信元 IP の集計用。件数上限あり）
#
# 検索の回数を減らすため、ReadOnly=false（変更系のイベント）の件数を 50 件の取得から見積もり、
# 上限に収まる見込みなら 1 回の検索でまとめて取得し、
# CT_USAGE_EVENTS に含まれるものだけを手元で選び出す。
# 上限（USAGE_WRITE_MAX 件、既定 10000）を超える見込みのリージョンと、実際に超えたリージョンは、イベント名ごとに検索する。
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

  # まず 50 件だけ取得し、その時間幅から期間全体の件数を見積もる。
  # 上限に収まる見込みならまとめて取得し、収まらない見込みなら最初からイベント名ごとに検索する
  # （取得しても上限を超えて使えない、という無駄を避ける）。
  local mode="names" est="" span cap="${USAGE_WRITE_MAX:-10000}" sample="$d/.$region.sample.ndjson"
  : > "$sample"
  CT_QUIET_TRUNC=1
  ct_lookup_attr "$region" ReadOnly false "$sample" 50 "$START_EPOCH"
  CT_QUIET_TRUNC=0
  if [ "$AWS_CALL_STATUS" = OK ]; then
    if [ "$CT_TRUNC" = 0 ]; then
      mode="sample"                      # 期間内の変更系イベントが 50 件以下: これで全件
    elif [ -n "$CT_OLDEST" ]; then
      span=$(( NOW_EPOCH - CT_OLDEST )); [ "$span" -gt 0 ] || span=1
      est=$(( 50 * (NOW_EPOCH - START_EPOCH) / span ))
      if [ "$est" -le "$cap" ]; then mode="all"; fi
    fi
  else
    mode="failed"                        # 失敗は status.tsv に記録済み。同じ理由で失敗する検索は繰り返さない
  fi
  case "$mode" in
    sample)
      jq -c --arg l "$write_names" "$JQ_DEFS"'select((.name // "") | inl($l))' "$sample" >> "$named" ;;
    all)
      CT_QUIET_TRUNC=1
      ct_lookup_attr "$region" ReadOnly false "$writes" "$cap" "$START_EPOCH"
      CT_QUIET_TRUNC=0
      if [ "$AWS_CALL_STATUS" = OK ]; then
        jq -c --arg l "$write_names" "$JQ_DEFS"'select((.name // "") | inl($l))' "$writes" >> "$named"
        if [ "$CT_TRUNC" = 1 ]; then
          # 見積もりより多かった: 取得しきれなかった期間を、イベント名ごとの検索で補う
          log "利用系の検索: ${region} は変更系のイベントが ${cap} 件を超えたため、イベント名ごとに検索します"
          status_add "lookup:ReadOnly=false" TRUNCATED "変更系のイベントが ${cap} 件を超えたため、イベント名ごとの検索に切り替え"
          for n in $write_names; do ct_lookup "$region" "$n" "$named" 500 "$START_EPOCH"; done
        fi
      fi ;;
    names)
      log "利用系の検索: ${region} は変更系のイベントが上限（${cap} 件）を超える見込み${est:+（約 ${est} 件）}のため、イベント名ごとに検索します"
      for n in $write_names; do ct_lookup "$region" "$n" "$named" 500 "$START_EPOCH"; done ;;
  esac
  rm -f "$sample"
  # ReadOnly=false が失敗した場合（権限不足など）は、同じ理由で失敗する検索を繰り返さない（失敗は status.tsv に記録済み）

  for n in $CT_USAGE_INDIVIDUAL; do
    case " $CT_USAGE_EVENTS " in *" $n "*) ct_lookup "$region" "$n" "$named" 500 "$START_EPOCH" ;; esac
  done
  ct_lookup "$region" "" "$recent" 1000 "$RECENT_START_EPOCH"
  rm -f "$writes"
}
