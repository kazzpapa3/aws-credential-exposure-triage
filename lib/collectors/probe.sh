#!/usr/bin/env bash
# shellcheck shell=bash
# リージョンの利用可否の事前確認（フェーズ 2b）。
# SCP でリージョンを制限している組織では、拒否されたリージョンに対する呼び出しがすべて失敗し、
# 時間とレポートの紙面を無駄にする。各リージョンで lookup-events を 1 回だけ呼び、
# SCP による明示的な拒否なら、そのリージョンを調査対象から外す。
# 出力: $WORK_DIR/probe/<region>  （OK / SCP）。status.tsv には記録しない（取得不可に数えない）。

collect_probe() {
  local region="$1" d="$WORK_DIR/probe" errf rc res=OK attempt=0
  mkdir -p "$d"
  errf="$WORK_DIR/.probe.$$.$RANDOM"
  while :; do
    attempt=$((attempt + 1))
    aws cloudtrail lookup-events --region "$region" --max-items 1 --output json >/dev/null 2>"$errf"
    rc=$?
    [ "$rc" -ne 0 ] || break
    case "$(classify_error "$errf")" in
      THROTTLED|TRANSIENT) if [ "$attempt" -lt 5 ]; then sleep $((attempt * 2)); continue; fi ;;
    esac
    # 拒否の理由が SCP の場合だけ除外する（ほかの失敗は、各収集項目で改めて記録させる）
    if grep -qiE 'AccessDenied|not authorized|UnauthorizedOperation' "$errf" && grep -qi 'service control polic' "$errf"; then
      res=SCP
    fi
    break
  done
  printf '%s\t%s\t%s\t%s\t%s\n' "$(date +%s)" probe "$region" "$res" "cloudtrail lookup-events --region $region --max-items 1" >> "$WORK_DIR/calls.log"
  echo "$res" > "$d/$region"
  rm -f "$errf"
}
