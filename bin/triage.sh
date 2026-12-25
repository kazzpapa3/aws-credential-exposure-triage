#!/usr/bin/env bash
# AWS アクセスキー流出（Credential Exposure）の初動調査スクリプト（読み取り専用）
# 使い方は --help を参照。
set -u
umask 077

TRIAGE_NAME="aws-credential-exposure-triage"
TRIAGE_VERSION="1.1.2"
ROOT_DIR=$(cd "$(dirname "$0")/.." && pwd)

# macOS では、実行中のスリープで署名が期限切れになるのを防ぐため、caffeinate の下で実行し直す
if [ -z "${TRIAGE_NO_CAFFEINATE:-}" ] && [ -z "${_TRIAGE_CAFFEINATED:-}" ] && command -v caffeinate >/dev/null 2>&1; then
  _TRIAGE_CAFFEINATED=1 exec caffeinate -i "$0" "$@"
fi

# shellcheck source=../lib/common.sh
. "$ROOT_DIR/lib/common.sh"
# shellcheck source=../lib/auth.sh
. "$ROOT_DIR/lib/auth.sh"
# shellcheck source=../lib/awsip.sh
. "$ROOT_DIR/lib/awsip.sh"
# shellcheck source=../lib/bedrock.sh
. "$ROOT_DIR/lib/bedrock.sh"
# shellcheck source=../lib/keytrace.sh
. "$ROOT_DIR/lib/keytrace.sh"
# shellcheck source=../lib/report.sh
. "$ROOT_DIR/lib/report.sh"

# --- 既定値 -------------------------------------------------------------------
DAYS=90
PARALLEL=8
OUTPUT_BASE="${TRIAGE_OUTPUT_DIR:-$ROOT_DIR/output}"
KNOWN_IPS_FILE=""
SAVE_RAW=0
EXPLICIT_KEYS=""
KEYS_ONLY=0
FORCE_BEDROCK=0
KEY_BATCH=10
KEY_BATCH_SET=0
OPERATOR_PATTERN="${OPERATOR_PATTERN:-}"
EXPECT_CALLER_ACCOUNT="${EXPECT_CALLER_ACCOUNT:-}"
KEY_MAX_EVENTS="${KEY_MAX_EVENTS:-1000}"
KEY_WINDOW_DAYS="${KEY_WINDOW_DAYS:-10}"
KEY_WINDOW_EVENTS="${KEY_WINDOW_EVENTS:-200}"
KEY_WINDOW_MAX="${KEY_WINDOW_MAX:-9}"
KEY_AGE_DAYS="${KEY_AGE_DAYS:-90}"
DORMANT_DAYS="${DORMANT_DAYS:-90}"
REFRESH_MARGIN="${REFRESH_MARGIN:-600}"
DEFAULT_REGIONS="ap-south-1 eu-north-1 eu-west-3 eu-west-2 eu-west-1 ap-northeast-3 ap-northeast-2 ap-northeast-1 ca-central-1 sa-east-1 ap-southeast-1 ap-southeast-2 eu-central-1 us-east-1 us-east-2 us-west-1 us-west-2"

usage() {
  cat <<USAGE
使い方: $(basename "$0") [オプション] [AWS アカウント ID]

AWS アカウントのアクセスキー流出（Credential Exposure）の初動調査を、読み取り専用で実施します。

認証（いずれか）:
  （指定なし）             いま使える認証情報（環境変数、AWS_PROFILE、SSO、CloudShell など）で、
                           そのアカウントを調べます。アカウント ID は省略できます
  --profile <名前>         使う AWS CLI のプロファイル。--role-* と併用すると、AssumeRole の元になります
  --role-name <名前>       対象アカウントのこのロールへ AssumeRole して調べます（アカウント ID が必須）
  --role-arn <ARN>         このロールへ AssumeRole して調べます（アカウント ID は ARN から決まります）
  --external-id <ID>       AssumeRole の外部 ID
  --session-name <名前>    AssumeRole のセッション名（既定 credential-triage-<時刻>）
  --duration <秒>          AssumeRole の有効期間（既定 3600）
  --expect-caller-account <ID>
                           元の認証情報のアカウント ID がこれと異なる場合に警告します

調査:
  --access-key-id <ID>     通知に記載された流出キーの ID。カンマ区切り、または複数回指定できます。
                           指定時はそのキーだけを追跡します。未指定の場合は、IAM にないがイベントに
                           現れるキーと、アクティブな全キーを追跡します
  --key-batch <N>          キー起点の追跡を N 本ずつ実行します（既定 ${KEY_BATCH}、0 は全件を一度に実行）
  --keys-only              キー起点の追跡だけを実行します（--access-key-id が必須。追加調査用）
  --bedrock                コストに関係なく、Bedrock の呼び出し元（us-east-1）を検索します
  --known-ips <ファイル>   既知の送信元 IP の一覧（1 行 1 IP）。一致しない IP を強調します
  --operator-pattern <正規表現>
                           調査・運用する側の主体名（ロール名など）。一致する操作に「（運用者）」と付けます。
                           --role-name / --role-arn 使用時は、そのロール名が既定で含まれます
  --days <N>               CloudTrail の遡り日数（既定 90、上限 90）

出力:
  --output-dir <パス>      出力先のベースディレクトリ（既定 ${OUTPUT_BASE}）
  --raw                    生データ（JSON）も保存します（既定: 保存しない）
  --parallel <N>           並列数（既定 ${PARALLEL}）
  -h, --help               このヘルプ
  --version                バージョンを表示します

例:
  $(basename "$0") --access-key-id AKIAXXXXXXXXXXXXXXXX
  $(basename "$0") --profile security-audit --role-name SecurityAuditRole --access-key-id AKIA... 123456789012

終了コード: 0=完了, 1=前提・引数エラー, 2=認証失敗, 3=完了（一部取得不可）
USAGE
}

# --- 引数解析 -----------------------------------------------------------------
ACCOUNT_RAW=""
need_arg() { [ "$1" -ge 2 ] || die 1 "$2 には値が必要です"; }
while [ $# -gt 0 ]; do
  case "$1" in
    --known-ips)  need_arg $# "$1"; KNOWN_IPS_FILE="$2"; shift 2 ;;
    --access-key-id) need_arg $# "$1"
                  EXPLICIT_KEYS="$EXPLICIT_KEYS $(printf '%s' "$2" | tr ',' ' ')"; shift 2 ;;
    --key-batch)  need_arg $# "$1"; KEY_BATCH="$2"; KEY_BATCH_SET=1; shift 2 ;;
    --keys-only)  KEYS_ONLY=1; shift ;;
    --bedrock)    FORCE_BEDROCK=1; shift ;;
    --raw)        SAVE_RAW=1; shift ;;
    --days)       need_arg $# "$1"; DAYS="$2"; shift 2 ;;
    --parallel)   need_arg $# "$1"; PARALLEL="$2"; shift 2 ;;
    --profile)    need_arg $# "$1"; SOURCE_PROFILE="$2"; shift 2 ;;
    --role-name)  need_arg $# "$1"; ROLE_NAME="$2"; shift 2 ;;
    --role-arn)   need_arg $# "$1"; ROLE_ARN="$2"; shift 2 ;;
    --external-id) need_arg $# "$1"; EXTERNAL_ID="$2"; shift 2 ;;
    --session-name) need_arg $# "$1"; ROLE_SESSION_NAME="$2"; shift 2 ;;
    --duration)   need_arg $# "$1"; ROLE_DURATION="$2"; shift 2 ;;
    --expect-caller-account) need_arg $# "$1"; EXPECT_CALLER_ACCOUNT="$2"; shift 2 ;;
    --operator-pattern) need_arg $# "$1"; OPERATOR_PATTERN="$2"; shift 2 ;;
    --output-dir) need_arg $# "$1"; OUTPUT_BASE="$2"; shift 2 ;;
    -h|--help)    usage; exit 0 ;;
    --version)    echo "$TRIAGE_NAME $TRIAGE_VERSION"; exit 0 ;;
    -*)           usage >&2; die 1 "不明なオプション: $1" ;;
    *)            [ -z "$ACCOUNT_RAW" ] || die 1 "アカウント ID は 1 つだけ指定してください"; ACCOUNT_RAW="$1"; shift ;;
  esac
done

is_account_id() {
  case "$1" in [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]) return 0 ;; *) return 1 ;; esac
}
ACCOUNT_ID=""
if [ -n "$ACCOUNT_RAW" ]; then
  ACCOUNT_ID=$(printf '%s' "$ACCOUNT_RAW" | tr -d '-')
  is_account_id "$ACCOUNT_ID" || die 1 "アカウント ID は 12 桁の数字で指定してください: $ACCOUNT_RAW"
fi
if [ -n "$ROLE_ARN" ] && [ -n "$ROLE_NAME" ]; then die 1 "--role-arn と --role-name は同時に指定できません"; fi
if [ -n "$ROLE_ARN" ]; then
  printf '%s' "$ROLE_ARN" | grep -Eq '^arn:aws[a-z-]*:iam::[0-9]{12}:role/.+' || die 1 "--role-arn の形式が正しくありません: $ROLE_ARN"
  ra=$(printf '%s' "$ROLE_ARN" | awk -F: '{print $5}')
  [ -z "$ACCOUNT_ID" ] || [ "$ACCOUNT_ID" = "$ra" ] || die 1 "アカウント ID（${ACCOUNT_ID}）が --role-arn のアカウント（${ra}）と一致しません"
  ACCOUNT_ID="$ra"
fi
if [ -n "$ROLE_NAME" ] && [ -z "$ACCOUNT_ID" ]; then die 1 "--role-name を使う場合は、対象のアカウント ID を指定してください"; fi
if [ -n "$EXPECT_CALLER_ACCOUNT" ]; then
  EXPECT_CALLER_ACCOUNT=$(printf '%s' "$EXPECT_CALLER_ACCOUNT" | tr -d '-')
  is_account_id "$EXPECT_CALLER_ACCOUNT" || die 1 "--expect-caller-account は 12 桁の数字で指定してください"
fi
case "$DAYS" in ''|*[!0-9]*) die 1 "--days は数値で指定してください" ;; esac
case "$PARALLEL" in ''|*[!0-9]*) die 1 "--parallel は数値で指定してください" ;; esac
case "$ROLE_DURATION" in ''|*[!0-9]*) die 1 "--duration は秒数で指定してください" ;; esac
[ "$DAYS" -ge 1 ] || die 1 "--days は 1 以上にしてください"
[ "$PARALLEL" -ge 1 ] || die 1 "--parallel は 1 以上にしてください"
case "$KEY_BATCH" in ''|*[!0-9]*) die 1 "--key-batch は 0 以上の数値で指定してください" ;; esac
case "$KEY_MAX_EVENTS" in ''|*[!0-9]*) die 1 "KEY_MAX_EVENTS は数値で指定してください" ;; esac
need_cmd aws jq xargs awk sort sed grep tr cut head wc mktemp
if [ -n "$OPERATOR_PATTERN" ]; then
  jq -n --arg p "$OPERATOR_PATTERN" '"x" | test($p)' >/dev/null 2>&1 || die 1 "--operator-pattern の正規表現が正しくありません: $OPERATOR_PATTERN"
fi
# キー ID の検証と重複排除（形式: AKIA / ASIA + 英大文字・数字 16 文字）
if [ -n "$EXPLICIT_KEYS" ]; then
  for k in $EXPLICIT_KEYS; do
    printf '%s' "$k" | grep -Eq '^(AKIA|ASIA)[A-Z0-9]{16}$' || die 1 "アクセスキー ID の形式が正しくありません: $k"
  done
  EXPLICIT_KEYS=$(printf '%s\n' $EXPLICIT_KEYS | awk '!seen[$0]++' | tr '\n' ' ')
fi
if [ "$KEYS_ONLY" -eq 1 ] && [ -z "$EXPLICIT_KEYS" ]; then die 1 "--keys-only には --access-key-id が必要です"; fi
if [ "$DAYS" -gt 90 ]; then warn "CloudTrail の検索は最大 90 日のため、--days を 90 に丸めます"; DAYS=90; fi
if [ -n "$KNOWN_IPS_FILE" ] && [ ! -f "$KNOWN_IPS_FILE" ]; then die 1 "既知 IP ファイルが見つかりません: $KNOWN_IPS_FILE"; fi

# --- 環境の初期化 ---------------------------------------------------------------
export AWS_PAGER=""
# lookup-events は上限が小さい（約 2 回/秒）ため、CLI 側の再試行を強める（指定済みならそれを尊重する）
export AWS_RETRY_MODE="${AWS_RETRY_MODE:-adaptive}" AWS_MAX_ATTEMPTS="${AWS_MAX_ATTEMPTS:-10}"
# このスクリプトによる API 呼び出しを、CloudTrail の User-Agent で見分けられるようにする（対応する CLI のみ）
export AWS_SDK_UA_APP_ID="${AWS_SDK_UA_APP_ID:-$TRIAGE_NAME}"
export AWS_DEFAULT_REGION="us-east-1"

NOW_EPOCH=$(date +%s)
TODAY=$(jq -n -r --argjson n "$NOW_EPOCH" '$n | strftime("%Y-%m-%d")')
START_EPOCH=$((NOW_EPOCH - DAYS * 86400))
RECENT_START_EPOCH=$((NOW_EPOCH - 7 * 86400))
STAMP=$(date +%Y%m%d-%H%M%S)

WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/triage.XXXXXX") || die 1 "作業ディレクトリを作成できません"
chmod 700 "$WORK_DIR"
: > "$WORK_DIR/status.tsv"
: > "$WORK_DIR/calls.log"

cleanup() { rm -rf "$WORK_DIR"; }
trap cleanup EXIT
trap 'log "中断されました"; exit 130' INT TERM

# --- フェーズ 0/1: 認証 ----------------------------------------------------------
T0=$(date +%s)
auth_init
if [ "${AWS_EXECUTION_ENV:-}" = "CloudShell" ]; then RUN_ENV="AWS CloudShell"; else RUN_ENV="ローカル端末など"; fi
if [ "$AUTH_MODE" = assume ]; then AUTH_DISPLAY="AssumeRole"; else AUTH_DISPLAY="現在の認証情報"; fi
log "フェーズ 0: 前提確認（認証方式: ${AUTH_DISPLAY}${SOURCE_PROFILE:+、プロファイル: $SOURCE_PROFILE}、実行環境: ${RUN_ENV}）"
if ! auth_check_login; then
  log "認証情報を確認できませんでした: $(printf '%s' "${AUTH_ERROR:-}" | head -n 2 | tr '\n' ' ')"
  auth_hint
  exit 2
fi
log "元の認証情報: $CALLER_ARN"
if [ -n "$EXPECT_CALLER_ACCOUNT" ] && [ "$CALLER_ACCOUNT" != "$EXPECT_CALLER_ACCOUNT" ]; then
  warn "元の認証情報のアカウント（${CALLER_ACCOUNT}）が、--expect-caller-account（${EXPECT_CALLER_ACCOUNT}）と異なります"
fi

if [ "$AUTH_MODE" = "assume" ]; then
  log "フェーズ 1: $(auth_role_arn) へ AssumeRole"
  auth_assume || { auth_hint; exit 2; }
  if ! aws sts get-caller-identity --output json 2>/dev/null | jq -e --arg a "$ACCOUNT_ID" '.Account == $a' >/dev/null; then
    die 2 "AssumeRole 後のアカウントが、対象（${ACCOUNT_ID}）と一致しません"
  fi
  # 調査に使うロールの操作は「運用者」として表示する
  rn=$(auth_role_arn | sed 's#.*:role/##; s#.*/##')
  OPERATOR_PATTERN="${OPERATOR_PATTERN:+$OPERATOR_PATTERN|}^${rn}\$"
  ROLE_DISPLAY="$(auth_role_arn)"
else
  if [ -z "$ACCOUNT_ID" ]; then
    ACCOUNT_ID="$CALLER_ACCOUNT"
  elif [ "$ACCOUNT_ID" != "$CALLER_ACCOUNT" ]; then
    die 1 "指定したアカウント（${ACCOUNT_ID}）が、現在の認証情報のアカウント（${CALLER_ACCOUNT}）と異なります。--role-name か --role-arn で AssumeRole してください"
  fi
  log "フェーズ 1: 現在の認証情報で、アカウント $ACCOUNT_ID を調べます（AssumeRole なし）"
  ROLE_DISPLAY="なし（現在の認証情報をそのまま使用）"
fi

# レポートに載せる再実行用コマンドの認証オプション（外部 ID は値を載せない）
RERUN_OPTS=""
[ -n "$SOURCE_PROFILE" ] && RERUN_OPTS="$RERUN_OPTS --profile $SOURCE_PROFILE"
[ -n "$ROLE_ARN" ] && RERUN_OPTS="$RERUN_OPTS --role-arn $ROLE_ARN"
[ -n "$ROLE_NAME" ] && RERUN_OPTS="$RERUN_OPTS --role-name $ROLE_NAME"
[ -n "$EXTERNAL_ID" ] && RERUN_OPTS="$RERUN_OPTS --external-id <外部ID>"

OUT_DIR="$OUTPUT_BASE/${ACCOUNT_ID}_${STAMP}"
REPORT_FILE="$OUT_DIR/report.md"
mkdir -p "$OUT_DIR" || die 1 "出力先を作成できません: $OUT_DIR"
chmod 700 "$OUTPUT_BASE" "$OUT_DIR" 2>/dev/null

if [ "$RUN_ENV" = "AWS CloudShell" ]; then
  warn "CloudShell は、キーボードやマウスの操作がないと 20〜30 分ほどでセッションが終了し、実行中の処理も止まります。完了まで、ときどき矢印キーなどを押してください"
  # 入力待ちの間にセッションが切れないよう、キー起点の追跡の継続確認をせず、全件を一度に追跡する
  if [ "$KEY_BATCH_SET" -eq 0 ]; then KEY_BATCH=0; fi
fi
if [ "$RUN_ENV" = "AWS CloudShell" ] && [ "$CALLER_ACCOUNT" = "$ACCOUNT_ID" ]; then
  warn "調査対象のアカウント自身の CloudShell で実行しています。結果（IP・ユーザー名・キー ID を含む）は、このアカウントの CloudShell のホームに残ります。ダウンロードしたら削除することを勧めます"
fi

export ROOT_DIR WORK_DIR ACCOUNT_ID DAYS START_EPOCH RECENT_START_EPOCH NOW_EPOCH TODAY OPERATOR_PATTERN
export BEDROCK_USAGE_PATTERN KEY_AGE_DAYS DORMANT_DAYS CT_INTERVAL KEY_MAX_EVENTS KEY_WINDOW_DAYS KEY_WINDOW_EVENTS KEY_WINDOW_MAX

# --- フェーズ 2: リージョン列挙 ---------------------------------------------------
log "フェーズ 2: 有効リージョンの列挙"
CUR_COLLECTOR=regions; CUR_REGION=us-east-1
if aws_call regions "$WORK_DIR/regions.json" ec2 describe-regions --all-regions; then
  jq -r '.Regions[] | select(.OptInStatus != "not-opted-in") | .RegionName' "$WORK_DIR/regions.json" | sort > "$WORK_DIR/regions.txt"
  jq -r '.Regions[] | select(.OptInStatus == "not-opted-in") | .RegionName' "$WORK_DIR/regions.json" | sort > "$WORK_DIR/regions_excluded.txt"
else
  warn "リージョン一覧を取得できないため、既定の 17 リージョンを使用します"
  printf '%s\n' $DEFAULT_REGIONS | sort > "$WORK_DIR/regions.txt"
fi
NREG=$(wc -l < "$WORK_DIR/regions.txt" | tr -d ' ')
log "対象リージョン: $NREG 件"

# --- タスク実行 -----------------------------------------------------------------
run_tasks() {
  local f="$1"
  [ -s "$f" ] || return 0
  xargs -n 2 -P "$PARALLEL" "$ROOT_DIR/libexec/task.sh" < "$f" || true
}

# --- フェーズ 2b: SCP によるリージョン制限の確認 -------------------------------------
log "フェーズ 2b: リージョンの利用可否の確認（SCP によるリージョン制限）"
: > "$WORK_DIR/tasks_probe.txt"
while IFS= read -r r; do printf 'probe %s\n' "$r" >> "$WORK_DIR/tasks_probe.txt"; done < "$WORK_DIR/regions.txt"
run_tasks "$WORK_DIR/tasks_probe.txt"
: > "$WORK_DIR/regions_scp.txt"
while IFS= read -r r; do
  [ "$(cat "$WORK_DIR/probe/$r" 2>/dev/null)" = SCP ] && echo "$r" >> "$WORK_DIR/regions_scp.txt"
done < "$WORK_DIR/regions.txt"
if [ -s "$WORK_DIR/regions_scp.txt" ]; then
  grep -vxF -f "$WORK_DIR/regions_scp.txt" "$WORK_DIR/regions.txt" > "$WORK_DIR/regions.new" || true
  mv "$WORK_DIR/regions.new" "$WORK_DIR/regions.txt"
  NREG=$(wc -l < "$WORK_DIR/regions.txt" | tr -d ' ')
  log "SCP で拒否されたため除外したリージョン: $(wc -l < "$WORK_DIR/regions_scp.txt" | tr -d ' ') 件。調査対象: ${NREG} 件"
  [ "$NREG" -gt 0 ] || warn "すべてのリージョンが SCP で拒否されました。リージョン別の調査はできません"
fi

if [ "$KEYS_ONLY" -eq 0 ]; then
  log "フェーズ 3: グローバル項目の収集（IAM / コスト / IAM 系 CloudTrail）"
  auth_ensure_fresh || exit 2
  printf '%s\n' "iam global" "cloudtrail_iam us-east-1" "cost us-east-1" > "$WORK_DIR/tasks_global.txt"
  run_tasks "$WORK_DIR/tasks_global.txt"

  log "フェーズ 4: リージョン別の収集（CloudTrail 利用系 / リソース / GuardDuty / 証跡）"
  auth_ensure_fresh || exit 2
  : > "$WORK_DIR/tasks_region.txt"
  while IFS= read -r r; do
    printf 'cloudtrail_usage %s\nresources %s\nguardduty %s\ntrails %s\n' "$r" "$r" "$r" "$r" >> "$WORK_DIR/tasks_region.txt"
  done < "$WORK_DIR/regions.txt"
  run_tasks "$WORK_DIR/tasks_region.txt"
fi

if [ "$KEYS_ONLY" -eq 0 ] || [ "$FORCE_BEDROCK" -eq 1 ]; then bedrock_run; fi

log "フェーズ 4b: キー起点の追跡（CloudTrail を AccessKeyId で検索）"
auth_ensure_fresh || exit 2
keytrace_run

# --- フェーズ 5: 認証切れタスクの再実行 ---------------------------------------------
awk -F'\t' '$4 == "EXPIRED" && $1 != "regions" && $1 != "keytrace" {print $1 " " $2}' "$WORK_DIR/status.tsv" | sort -u > "$WORK_DIR/tasks_retry.txt"
if [ -s "$WORK_DIR/tasks_retry.txt" ]; then
  log "フェーズ 5: 認証切れで失敗した $(wc -l < "$WORK_DIR/tasks_retry.txt" | tr -d ' ') タスクを再実行"
  if ! auth_refresh; then
    log "認証情報を更新できませんでした"
    auth_hint
    exit 2
  fi
  awk -F'\t' 'NR == FNR {split($0, a, " "); k[a[1] " " a[2]] = 1; next} !(($1 " " $2) in k)' \
    "$WORK_DIR/tasks_retry.txt" "$WORK_DIR/status.tsv" > "$WORK_DIR/status.new" && mv "$WORK_DIR/status.new" "$WORK_DIR/status.tsv"
  # キー起点の追跡を再実行する場合は、追跡済みの全キーを対象にする（イベントはレポート側で重複排除する）
  if [ -s "$WORK_DIR/keys_traced.txt" ]; then KEYS_FILE="$WORK_DIR/keys_traced.txt"; USERS_FILE="$WORK_DIR/users_traced.txt"; export KEYS_FILE USERS_FILE; fi
  if [ -s "$WORK_DIR/fed_names.txt" ]; then FED_FILE="$WORK_DIR/fed_names.txt"; export FED_FILE; fi
  run_tasks "$WORK_DIR/tasks_retry.txt"
fi

# --- フェーズ 6/7: レポートと後始末 -------------------------------------------------
log "フェーズ 6: レポート生成"
ELAPSED_SEC=$(( $(date +%s) - T0 ))
report_generate

[ -s "$WORK_DIR/report_stderr.log" ] && cp "$WORK_DIR/report_stderr.log" "$OUT_DIR/report_errors.log"
cp "$WORK_DIR/calls.log" "$OUT_DIR/execution.log"
cp "$WORK_DIR/status.tsv" "$OUT_DIR/status.tsv"
if [ "$SAVE_RAW" -eq 1 ]; then
  mkdir -p "$OUT_DIR/raw"
  for d in iam cost cloudtrail_iam cloudtrail_usage cloudtrail_key cloudtrail_user cloudtrail_fed cloudtrail_bedrock resources detect; do
    [ -d "$WORK_DIR/$d" ] && cp -R "$WORK_DIR/$d" "$OUT_DIR/raw/"
  done
  cp "$WORK_DIR/regions.txt" "$OUT_DIR/raw/"
  cp "$WORK_DIR"/keytargets.ndjson "$WORK_DIR"/derived.ndjson "$OUT_DIR/raw/" 2>/dev/null
  log "生データを保存しました: $OUT_DIR/raw（IP・ユーザー名を含むため取り扱いに注意）"
fi
find "$OUT_DIR" -type d -exec chmod 700 {} + 2>/dev/null
find "$OUT_DIR" -type f -exec chmod 600 {} + 2>/dev/null

[ "${REPORT_ERRORS:-0}" -eq 0 ] || NREPERR=1
NFAIL=$(awk -F'\t' '$4 == "DENIED" || $4 == "ERROR" || $4 == "THROTTLED" || $4 == "EXPIRED"' "$WORK_DIR/status.tsv" | wc -l | tr -d ' ')
log "完了（所要 ${ELAPSED_SEC} 秒）。レポート: $REPORT_FILE"
if [ "$RUN_ENV" = "AWS CloudShell" ]; then
  log "CloudShell では、[アクション] > [ファイルのダウンロード] にこのパスを指定すると取得できます"
fi
[ "$NFAIL" -eq 0 ] || warn "取得できなかった項目が ${NFAIL} 件あります（レポート 8 章を参照）"
if [ "$NFAIL" -gt 0 ] || [ "${NREPERR:-0}" -eq 1 ]; then
  exit 3
fi
exit 0
