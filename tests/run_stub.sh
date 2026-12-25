#!/usr/bin/env bash
# スタブの aws を使った通し実行（実アカウントには接続しない）。
# 使い方: tests/run_stub.sh [default|assume] [triage.sh のオプション...]
#   default : 現在の認証情報で調べる方式（既定）
#   assume  : 別アカウント（111111111111）から --role-name で AssumeRole する方式
#   例: tests/run_stub.sh
#       tests/run_stub.sh assume --key-batch 5
#       tests/run_stub.sh default --keys-only --access-key-id AKIATESTKEY000000011
# 出力先: STUB_OUT（既定 ${TMPDIR:-/tmp}/triage-stub。毎回作り直す）
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT="${STUB_OUT:-${TMPDIR:-/tmp}/triage-stub}"
MODE="default"
case "${1:-}" in default|assume) MODE="$1"; shift ;; esac
rm -rf "$OUT"
TARGET=111122223333
if [ "$MODE" = "assume" ]; then
  set -- --role-name TriageReadOnly "$@" "$TARGET"
  CALLER=111111111111
else
  set -- "$@"
  CALLER=$TARGET
fi
env -u AWS_PROFILE -u AWS_ACCESS_KEY_ID -u AWS_SECRET_ACCESS_KEY -u AWS_SESSION_TOKEN \
  AWSIP_URL="file://$ROOT/tests/stub/ip-ranges.json" PATH="$ROOT/tests/stub:$PATH" CT_INTERVAL=0 \
  STUB_TARGET=$TARGET STUB_CALLER=$CALLER TRIAGE_NO_CAFFEINATE=1 \
  "$ROOT/bin/triage.sh" --output-dir "$OUT" "$@"
rc=$?
echo "終了コード: $rc"
ls -d "$OUT"/*/report.md 2>/dev/null
exit "$rc"
