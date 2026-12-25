#!/usr/bin/env bash
# shellcheck shell=bash
# 共通関数。bash 3.2 互換（連想配列・mapfile は使わない）。

# --- jq 共通定義 -------------------------------------------------------------
# ts   : AWS の日時文字列（Z / +09:00 などのオフセット付き）を epoch 秒にする
# dstr : 日付（YYYY-MM-DD）  dtstr: 日時（UTC）
JQ_DEFS='
def ts:
  if . == null then null
  else
    (try capture("^(?<d>[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(\\.[0-9]+)?(?<z>Z|[+-][0-9]{2}:[0-9]{2})$") catch null) as $m
    | if $m == null then null
      else (($m.d + "Z") | fromdateiso8601)
           - (if $m.z == "Z" then 0
              else (if ($m.z[0:1]) == "-" then -1 else 1 end)
                   * ((($m.z[1:3] | tonumber) * 3600) + (($m.z[4:6] | tonumber) * 60))
              end)
      end
  end;
def dstr: if . == null then "-" else (ts | if . == null then "-" else (floor | todate | .[0:10]) end) end;
def dtstr: if . == null then "-" else (ts | if . == null then "-" else (floor | todate | sub("T";" ") | sub("Z";" UTC")) end) end;
def inl($s): . as $n | (($s | split(" ")) | index($n)) != null;
def tgt: (((.p // {}) | to_entries | map("\(.key)=\(.value)") | join(" ")) as $a
    | [$a, (if .nk != null then "新キー=\(.nk)" else empty end), (if .doc != null then "doc=\(.doc)" else empty end)]
    | map(select(length > 0)) | join(" ") | gsub("\\|"; "/") | if length == 0 then "-" else .[0:200] end);
'

# CloudTrail イベントの縮約（必要なフィールドだけ残す）
#  p   : requestParameters のうち、対象の特定に使う文字列項目（ユーザー名、ロール名、ポリシー、インスタンスタイプなど）
#  msg : エラーメッセージ（200 文字まで。明示的な拒否か、許可がないだけかの区別に使う）
#  sess: FederatedUser・AssumedRole のセッション名（ARN の末尾。Username 属性で、そのセッションの操作を検索できる）
#  nk  : 応答に含まれる新しいキー ID（CreateAccessKey の新キー、GetSessionToken / AssumeRole の一時キー）
#  self: この調査ツール自身の呼び出し（User-Agent に app/aws-credential-exposure-triage を含む）
#  doc : ポリシー文書の要約（信頼ポリシーの Principal、または Effect と Action）。先頭 140 文字まで
CT_REDUCE='def pdoc: try (fromjson | [.Statement | (if type == "array" then . else [.] end)[]
      | (if .Principal != null then "P:\(.Principal | tostring)" else "\(.Effect // "") \(.Action // .NotAction | tostring)" end)]
      | join(";") | .[0:140]) catch null;
  .Events[]? | (.CloudTrailEvent | fromjson) as $e
  | ($e.requestParameters | if type == "object" then . else {} end) as $p
  | ($e.responseElements | if type == "object" then . else {} end) as $r
  | {id:$e.eventID, time:$e.eventTime, name:$e.eventName, src:$e.eventSource,
     user:($e.userIdentity.userName // $e.userIdentity.sessionContext.sessionIssuer.userName // $e.userIdentity.arn // $e.userIdentity.type),
     utype:$e.userIdentity.type, ip:$e.sourceIPAddress,
     ua:(($e.userAgent // "") | .[0:80]), region:$e.awsRegion,
     err:$e.errorCode, msg:(($e.errorMessage // null) | if type == "string" then .[0:200] else null end), key:$e.userIdentity.accessKeyId,
     sess:(if (($e.userIdentity.type // "") | IN("FederatedUser", "AssumedRole")) then (($e.userIdentity.arn // "") | split("/") | last) else null end),
     login:($e.responseElements.ConsoleLogin // null),
     self:(($e.userAgent // "") | test("app/aws-credential-exposure-triage")),
     p:($p | with_entries(.key as $k | select(((.value | type) == "string") and ((["userName","roleName","groupName","policyName","policyArn","accessKeyId","instanceType","bucketName","functionName","clusterName","status","detectorId","trailName","roleArn","modelId","name","identityName","emailIdentity","volumeId","snapshotId","imageId","instanceId","dBSnapshotIdentifier"] | index($k)) != null)))),
     nk:(try ($r.accessKey.accessKeyId // $r.credentials.accessKeyId // null) catch null),
     doc:(try (($p.policyDocument // $p.assumeRolePolicyDocument) | if type == "string" then pdoc else null end) catch null)}'

# 調査対象の CloudTrail イベント名
#  IAM 系・アカウント系は us-east-1 で検索（グローバルサービスのイベントは us-east-1 に記録される）。
#  それ以外は全有効リージョンで検索する。
CT_IAM_EVENTS="CreateUser DeleteUser CreateAccessKey UpdateAccessKey DeleteAccessKey CreateLoginProfile UpdateLoginProfile DeleteLoginProfile AttachUserPolicy DetachUserPolicy PutUserPolicy DeleteUserPolicy AttachRolePolicy DetachRolePolicy PutRolePolicy DeleteRolePolicy CreateRole UpdateAssumeRolePolicy CreateGroup AddUserToGroup RemoveUserFromGroup AttachGroupPolicy PutGroupPolicy CreatePolicy CreatePolicyVersion SetDefaultPolicyVersion CreateVirtualMFADevice EnableMFADevice DeactivateMFADevice CreateSAMLProvider CreateOpenIDConnectProvider"
CT_ACCOUNT_EVENTS="LeaveOrganization EnableRegion PutAlternateContact CreateCase"
CT_STS_EVENTS="GetSessionToken GetFederationToken"
CT_CREATE_EVENTS="RunInstances RequestSpotInstances RequestSpotFleet CreateFunction20150331 CreateCluster CreateDBInstance CreateAutoScalingGroup CreateLaunchTemplate CreateInstances CreateNotebookInstance CreateTrainingJob CreateComputeEnvironment RunJobFlow"
CT_DEFENSE_EVENTS="DeleteModelInvocationLoggingConfiguration StopLogging DeleteTrail UpdateTrail PutEventSelectors DeleteDetector UpdateDetector StopConfigurationRecorder DeleteConfigurationRecorder DisableSecurityHub DeleteFlowLogs"
CT_MISUSE_EVENTS="CreateKeyPair ImportKeyPair UpdateAccountSendingEnabled CreateEmailIdentity VerifyEmailIdentity PutAccountDetails RequestServiceQuotaIncrease PutUseCaseForModelAccess CreateFoundationModelAgreement UpdateFunctionCode20150331v2 ModifyInstanceAttribute PutBucketPolicy PutBucketAcl DeleteBucketPublicAccessBlock PutBucketPublicAccessBlock DeletePublicAccessBlock PutPublicAccessBlock ModifySnapshotAttribute ModifyImageAttribute ModifyDBSnapshotAttribute"
CT_USAGE_EVENTS="$CT_CREATE_EVENTS $CT_DEFENSE_EVENTS $CT_STS_EVENTS $CT_MISUSE_EVENTS ConsoleLogin"
CT_INTERVAL="${CT_INTERVAL:-0.6}"
# コストの使用タイプにこのパターンが現れたとき、Bedrock の呼び出し元を追加検索する（LLMjacking の確認用）
BEDROCK_USAGE_PATTERN="${BEDROCK_USAGE_PATTERN:-(^|-)MP:|_tokens|bedrock|Bedrock}"

# --- ログ ---------------------------------------------------------------------
log()  { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
warn() { log "WARN: $*"; }
die()  { local code="$1"; shift; log "ERROR: $*"; exit "$code"; }

need_cmd() {
  local c missing=""
  for c in "$@"; do
    command -v "$c" >/dev/null 2>&1 || missing="$missing $c"
  done
  [ -z "$missing" ] || die 1 "必要なコマンドがありません:$missing"
}

# --- 状態記録 -----------------------------------------------------------------
# status.tsv: collector \t region \t api \t status \t message
status_add() {
  local api="$1" st="$2" msg="${3:-}"
  printf '%s\t%s\t%s\t%s\t%s\n' "${CUR_COLLECTOR:-?}" "${CUR_REGION:-?}" "$api" "$st" "$msg" >> "$WORK_DIR/status.tsv"
}

classify_error() {
  local f="$1"
  if grep -qE 'NoSuchEntity|ReportNotPresent|ReportExpired' "$f"; then echo NOTFOUND
  # 認証情報の取得や通信の一時的な失敗（CloudShell のコンテナ認証情報の配布元が、並列の呼び出しで 500 を返すなど）
  elif grep -qiE 'Error when retrieving credentials|Error retrieving metadata|Unable to locate credentials|Could not connect to the endpoint URL|Connection was closed before|Read timeout on endpoint|Connect timeout on endpoint' "$f"; then echo TRANSIENT
  elif grep -qiE 'ExpiredToken|token.*(has )?expired|Signature expired|RequestExpired' "$f"; then echo EXPIRED
  elif grep -qiE 'Throttl|Rate exceeded|RequestLimitExceeded|TooManyRequests|SlowDown' "$f"; then echo THROTTLED
  elif grep -qiE 'AccessDenied|UnauthorizedOperation|not authorized|AuthFailure|OptInRequired|UnrecognizedClient|InvalidClientTokenId' "$f"; then echo DENIED
  else echo ERROR
  fi
}

# aws_call LABEL OUTFILE aws-args...
# 成功: 0（OUTFILE に JSON）。失敗: 1（OUTFILE は削除し、status.tsv に記録）。
# AWS_CALL_STATUS に OK / NOTFOUND / DENIED / EXPIRED / THROTTLED / ERROR を設定する。
aws_call() {
  local label="$1" out="$2"; shift 2
  local errf="$WORK_DIR/.err.$$.$RANDOM" attempt=0 rc cls msg
  while :; do
    attempt=$((attempt + 1))
    aws "$@" --output json >"$out" 2>"$errf"
    rc=$?
    if [ "$rc" -eq 0 ]; then
      AWS_CALL_STATUS=OK
      printf '%s\t%s\t%s\tOK\t%s\n' "$(date +%s)" "${CUR_COLLECTOR:-?}" "${CUR_REGION:-?}" "$*" >> "$WORK_DIR/calls.log"
      rm -f "$errf"
      return 0
    fi
    cls=$(classify_error "$errf")
    if { [ "$cls" = THROTTLED ] || [ "$cls" = TRANSIENT ]; } && [ "$attempt" -lt 5 ]; then
      sleep $((attempt * 2))
      continue
    fi
    break
  done
  # 再試行しても解消しない一時的な失敗は、その他のエラーとして記録する
  [ "$cls" != TRANSIENT ] || cls=ERROR
  AWS_CALL_STATUS="$cls"
  msg=$(head -n 3 "$errf" | tr '\t\n' '  ' | cut -c1-300)
  printf '%s\t%s\t%s\t%s\t%s\n' "$(date +%s)" "${CUR_COLLECTOR:-?}" "${CUR_REGION:-?}" "$cls" "$*" >> "$WORK_DIR/calls.log"
  if [ "$cls" != NOTFOUND ]; then
    status_add "$label" "$cls" "$msg"
  fi
  rm -f "$errf" "$out"
  return 1
}

# ct_lookup_attr REGION ATTRKEY ATTRVAL(空なら属性指定なし) OUTFILE(追記) MAX START_EPOCH [END_EPOCH]
#  ATTRKEY: EventName / AccessKeyId / Username など。結果は縮約して追記する。
#  MAX 件で打ち切った場合は status.tsv に TRUNCATED（取得できた最古の時刻つき）を記録する。
#  呼び出し後に、次の変数で結果を参照できる:
#    CT_TRUNC=1  打ち切りあり（新しい順に取得するため、古い側が欠ける）
#    CT_OLDEST   取得できた最古のイベントの epoch 秒（取得 0 件なら空）
#  CT_QUIET_TRUNC=1 を設定すると、TRUNCATED の記録を省略する（補完取得用）。
ct_lookup_attr() {
  local region="$1" key="$2" val="$3" out="$4" max="$5" start="$6" end="${7:-}" tmp label
  local -a extra=()
  tmp="$WORK_DIR/.ct.$$.$RANDOM.json"
  CT_TRUNC=0; CT_OLDEST=""
  if [ -n "$val" ]; then label="lookup:${key}=${val}"; else label="lookup:recent"; fi
  [ -z "$end" ] || extra=(--end-time "$end")
  if [ -n "$val" ]; then
    aws_call "$label" "$tmp" cloudtrail lookup-events --region "$region" \
      --lookup-attributes "AttributeKey=$key,AttributeValue=$val" \
      --start-time "$start" ${extra[@]+"${extra[@]}"} --max-items "$max"
  else
    aws_call "$label" "$tmp" cloudtrail lookup-events --region "$region" \
      --start-time "$start" ${extra[@]+"${extra[@]}"} --max-items "$max"
  fi
  if [ "$AWS_CALL_STATUS" = OK ]; then
    jq -c "$CT_REDUCE" "$tmp" >> "$out"
    CT_OLDEST=$(jq -r "$JQ_DEFS"'[.Events[]? | (.CloudTrailEvent | fromjson).eventTime | ts] | map(select(. != null)) | min // empty | floor' "$tmp")
    if jq -e '.NextToken != null' "$tmp" >/dev/null 2>&1; then
      CT_TRUNC=1
      if [ "${CT_QUIET_TRUNC:-0}" != 1 ]; then
        status_add "$label" TRUNCATED "先頭 ${max} 件で打ち切り。取得できた最古: $([ -n "$CT_OLDEST" ] && jq -n -r --argjson t "$CT_OLDEST" '$t | todate | sub("T";" ") | sub("Z";" UTC")' || echo 不明)"
      fi
    fi
  fi
  rm -f "$tmp"
  sleep "$CT_INTERVAL"
}

# ct_lookup REGION EVENTNAME(空なら全イベント) OUTFILE(追記) MAX START_EPOCH
ct_lookup() {
  local region="$1" name="$2" out="$3" max="$4" start="$5"
  ct_lookup_attr "$region" EventName "$name" "$out" "$max" "$start"
}

# ct_lookup_deep REGION ATTRKEY ATTRVAL OUTFILE
#  KEY_MAX_EVENTS 件まで取得し、打ち切りが出たら、取得できた最古より前を KEY_WINDOW_DAYS 日ごとの窓に区切って、
#  新しい窓から順に KEY_WINDOW_EVENTS 件まで補完する（最大 KEY_WINDOW_MAX 窓）。
#  常時使われるキーで古い時期の利用が欠けるのを減らすサンプリングであり、期間内の全イベントは保証しない。
ct_lookup_deep() {
  local region="$1" key="$2" val="$3" out="$4" oldest e s n=0 win
  win=$(( ${KEY_WINDOW_DAYS:-10} * 86400 ))
  ct_lookup_attr "$region" "$key" "$val" "$out" "${KEY_MAX_EVENTS:-1000}" "$START_EPOCH"
  if [ "$CT_TRUNC" = 1 ] && [ -n "$CT_OLDEST" ] && [ "$CT_OLDEST" -gt "$START_EPOCH" ]; then
    oldest="$CT_OLDEST"; e="$oldest"
    CT_QUIET_TRUNC=1; export CT_QUIET_TRUNC
    while [ "$e" -gt "$START_EPOCH" ] && [ "$n" -lt "${KEY_WINDOW_MAX:-9}" ]; do
      s=$(( e - win )); [ "$s" -ge "$START_EPOCH" ] || s="$START_EPOCH"
      ct_lookup_attr "$region" "$key" "$val" "$out" "${KEY_WINDOW_EVENTS:-200}" "$s" "$e"
      e="$s"; n=$((n + 1))
    done
    CT_QUIET_TRUNC=0; export CT_QUIET_TRUNC
    status_add "lookup:${key}=${val}" SAMPLED "最古 $(jq -n -r --argjson t "$oldest" '$t | todate | sub("T";" ") | sub("Z";" UTC")') より前を ${n} 窓（各 ${KEY_WINDOW_EVENTS:-200} 件まで）で補完。全イベントは網羅していません"
  fi
}
