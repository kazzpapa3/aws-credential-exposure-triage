#!/usr/bin/env bash
# shellcheck shell=bash
# CloudTrail（フェデレーションセッションの追跡）。リージョンごとに実行する。
#  GetFederationToken で発行された一時認証は、AWS のサインインエンドポイント（GetSigninToken）を経由して
#  コンソールのセッションに換えられ、以後の操作は、元のキーとは別のキー ID で記録される。
#  そのため AccessKeyId 属性では追えない。FederatedUser のセッション名（GetFederationToken の name）を
#  Username 属性で検索すると、コンソールでの操作を取得できる（実データで確認済み）。
#  FED_FILE のセッション名（1 行 1 件）ごとに、全リージョンを検索する。結果は cloudtrail_fed/<region>.ndjson。

collect_cloudtrail_fed() {
  local region="$1" d="$WORK_DIR/cloudtrail_fed" n
  mkdir -p "$d"
  [ -s "${FED_FILE:-}" ] || return 0
  while IFS= read -r n; do
    [ -n "$n" ] || continue
    ct_lookup_deep "$region" Username "$n" "$d/$region.ndjson"
  done < "$FED_FILE"
}
