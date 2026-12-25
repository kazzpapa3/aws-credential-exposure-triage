#!/usr/bin/env bash
# shellcheck shell=bash
# キー起点の追跡: 対象キーの選定、バッチ実行（既定 10 本ずつ）、継続確認、派生した一時キーの追跡。
#
# 作業ファイル（$WORK_DIR 配下）:
#   keytargets.ndjson  対象キーの一覧（優先順）{kid,user,status,created,lastused,iam,explicit,temp}
#   keys_queue.txt     追跡する順の ID 一覧
#   keys_current.txt   いま実行中のバッチ
#   keys_traced.txt    追跡済みの ID（派生した一時キーを含む）
#   keys_remaining.txt 未追跡の ID
#   users_traced.txt   Username 属性で検索済みの IAM ユーザー（キーの持ち主）
#   derived.ndjson     追跡した一時キー {kid,src,name,time}
#   derived_total      見つかった一時キーの総数（上限を超えた分の把握用）
#   fed_names.txt      フェデレーションセッション名（GetFederationToken の name、FederatedUser のセッション名）

KEY_BATCH="${KEY_BATCH:-10}"
DERIVED_CAP="${DERIVED_CAP:-20}"
FED_CAP="${FED_CAP:-10}"

# 明示指定されたキー 1 本の情報を API で取得し、ndjson 1 行を出力する
_keytrace_describe_api() {
  local kid="$1" t1 t2 u
  CUR_COLLECTOR=keytrace; CUR_REGION=global
  case "$kid" in
    ASIA*)
      jq -c -n --arg k "$kid" '{kid:$k, user:null, status:"一時認証キー", created:null, lastused:null, iam:false, explicit:true, temp:true}'
      return 0 ;;
  esac
  t1="$WORK_DIR/.kd1.$$.$RANDOM.json"; t2="$WORK_DIR/.kd2.$$.$RANDOM.json"
  if aws_call "keylast:$kid" "$t1" iam get-access-key-last-used --access-key-id "$kid"; then
    u=$(jq -r '.UserName' "$t1")
    if aws_call "keys:$u" "$t2" iam list-access-keys --user-name "$u"; then
      jq -c --arg k "$kid" --slurpfile l "$t1" '
        ((.AccessKeyMetadata[] | select(.AccessKeyId == $k)) // {UserName: $l[0].UserName}) as $m
        | {kid:$k, user:$m.UserName, status:($m.Status // null), created:($m.CreateDate // null),
           lastused:$l[0].AccessKeyLastUsed.LastUsedDate, iam:true, explicit:true}' "$t2"
    else
      jq -c -n --arg k "$kid" --arg u "$u" '{kid:$k, user:$u, status:null, created:null, lastused:null, iam:true, explicit:true}'
    fi
  elif [ "$AWS_CALL_STATUS" = NOTFOUND ]; then
    jq -c -n --arg k "$kid" '{kid:$k, user:null, status:null, created:null, lastused:null, iam:false, explicit:true}'
  else
    jq -c -n --arg k "$kid" '{kid:$k, user:null, status:null, created:null, lastused:null, iam:null, explicit:true}'
  fi
  rm -f "$t1" "$t2"
}

# 対象キーの一覧を作る。明示指定があればそれだけ、なければ IAM の全アクティブキーを
# 「最終使用が新しい順（未使用は最後）」で並べる。
keytrace_build_targets() {
  local out="$WORK_DIR/keytargets.ndjson" US="$WORK_DIR/iam/users.ndjson" kid line
  : > "$out"
  if [ -n "${EXPLICIT_KEYS:-}" ]; then
    for kid in $EXPLICIT_KEYS; do
      line=""
      if [ -s "$US" ]; then
        line=$(jq -c --arg k "$kid" 'select(any(.Keys[]?; .AccessKeyId == $k)) | .UserName as $u
          | (.Keys[] | select(.AccessKeyId == $k))
          | {kid:.AccessKeyId, user:$u, status:.Status, created:.CreateDate, lastused:.LastUsedDate, iam:true, explicit:true}' "$US")
      fi
      [ -n "$line" ] || line=$(_keytrace_describe_api "$kid")
      printf '%s\n' "$line" >> "$out"
    done
  elif [ -s "$US" ]; then
    # 1. IAM に存在しないが、イベントに現れるキー（削除・無効化されたもの、Bedrock などで使われたもの）を先頭に置く。
    #    流出したキーは、気づいた管理者が無効化・削除していることが多く、「アクティブな全キー」だけでは漏れるため。
    _keytrace_missing_keys | head -n "${EXTRA_KEY_CAP:-10}" >> "$out"
    # 2. IAM のアクティブな全キー（最終使用が新しい順）
    jq -c -s "$JQ_DEFS"'[.[] | .UserName as $u | .Keys[]? | select(.Status == "Active")
        | {kid:.AccessKeyId, user:$u, status:.Status, created:.CreateDate, lastused:.LastUsedDate, iam:true, explicit:false}]
      | sort_by(-((.lastused | ts) // 0)) | .[]' "$US" >> "$out"
  fi
}

# IAM に存在しない AKIA キーのうち、収集済みのイベントに現れるものを ndjson で出力する。
#  現れ方: イベントの実行キー（userIdentity.accessKeyId）、または UpdateAccessKey / DeleteAccessKey などの対象（requestParameters.accessKeyId）
_keytrace_missing_keys() {
  local W="$WORK_DIR" US="$WORK_DIR/iam/users.ndjson"
  jq -r '.Keys[]?.AccessKeyId' "$US" 2>/dev/null | sort -u > "$W/.iam_keys.txt"
  cat "$W"/cloudtrail_iam/*.ndjson "$W"/cloudtrail_usage/*.ndjson "$W"/cloudtrail_bedrock/*.ndjson 2>/dev/null \
    | jq -r '(select(.key != null and (.key | test("^AKIA"))) | [.key, (.user // "")] | @tsv),
             (select(.p.accessKeyId != null and (.p.accessKeyId | test("^AKIA"))) | [.p.accessKeyId, (.p.userName // "")] | @tsv)' \
    | sort -t "$(printf '\t')" -k1,1 -k2,2r \
    | awk -F'\t' '!seen[$1]++ {print $1 "\t" $2}' \
    | grep -vFf "$W/.iam_keys.txt" 2>/dev/null \
    | jq -R -c 'split("\t") | {kid:.[0], user:(if (.[1] // "") == "" then null else .[1] end), status:"IAM に存在しない（イベントで検出）", created:null, lastused:null, iam:false, explicit:false, found:true}'
  rm -f "$W/.iam_keys.txt"
}

# keys_current.txt のキーを全リージョンで検索し、keys_traced.txt に追記する
_keytrace_batch() {
  local r
  auth_ensure_fresh || exit 2
  : > "$WORK_DIR/tasks_key.txt"
  while IFS= read -r r; do
    printf 'cloudtrail_key %s\n' "$r" >> "$WORK_DIR/tasks_key.txt"
  done < "$WORK_DIR/regions.txt"
  # キーの持ち主（IAM ユーザー）。未追跡のユーザーだけを、Username 属性で検索する
  jq -r --rawfile c "$WORK_DIR/keys_current.txt" --rawfile t "$WORK_DIR/users_traced.txt" \
    'select(.user != null and .iam == true and (.kid as $k | (($c | split("\n")) | index($k)) != null)) | .user
     | select(. as $u | (($t | split("\n")) | index($u)) == null)' "$WORK_DIR/keytargets.ndjson" 2>/dev/null | sort -u > "$WORK_DIR/users_current.txt"
  KEYS_FILE="$WORK_DIR/keys_current.txt"; USERS_FILE="$WORK_DIR/users_current.txt"; export KEYS_FILE USERS_FILE
  run_tasks "$WORK_DIR/tasks_key.txt"
  cat "$WORK_DIR/keys_current.txt" >> "$WORK_DIR/keys_traced.txt"
  cat "$WORK_DIR/users_current.txt" >> "$WORK_DIR/users_traced.txt"
}

# 追跡済みキーが発行した一時認証キー（GetSessionToken / GetFederationToken / AssumeRole の応答）と、
# 追跡済みキーが新規作成したアクセスキー（CreateAccessKey の応答）を探し、DERIVED_CAP 本まで選ぶ。
# 派生キーは、MFA を使う通常の運用でも GetSessionToken の繰り返しで大量に出るため、新しい順だけで選ぶと
# 同じ種類の操作で枠が埋まる。そこで、半数を「発行元 IP が、元のキーの利用では稀なもの」から優先して選び、
# 残りを新しい順で選ぶ。
_keytrace_derive() {
  local all="$WORK_DIR/derived_all.json"
  cat "$WORK_DIR"/cloudtrail_key/*.ndjson 2>/dev/null | jq -s -c --rawfile t "$WORK_DIR/keys_traced.txt" --argjson cap "$DERIVED_CAP" '
    . as $all
    | ($t | split("\n") | map(select(length > 0))) as $tr
    | ($all | map(select(.key != null)) | group_by([.key, .ip]) | map({key:"\(.[0].key)|\(.[0].ip)", value:length}) | from_entries) as $f
    | ([$all[] | select(.nk != null and (.nk | test("^(AKIA|ASIA)")) and ((.key as $k | $tr | index($k)) != null) and ((.nk as $n | $tr | index($n)) == null))
        | {kid:.nk, src:.key, name:.name, time:.time, role:(.p.roleArn // null), ip:.ip, freq:($f["\(.key)|\(.ip)"] // 0)}]
       | group_by(.kid) | map(sort_by(.time) | reverse | .[0])) as $c
    | ($c | sort_by(.time) | reverse) as $recent
    | ($recent | sort_by(.freq)) as $rare
    | ($rare[0:(($cap / 2) | floor)] | map(. + {why:"発行元 IP の利用が少ない（元のキーで \(.freq) 件）"})) as $a
    | ($a | map(.kid)) as $ak
    | ($recent | map(select(.kid as $k | ($ak | index($k)) == null)) | .[0:($cap - ($a | length))] | map(. + {why:"新しい順"})) as $b
    | if ($c | length) <= $cap then {total:($c | length), picked:($recent | map(. + {why:"上限内（全件）"}))}
      else {total:($c | length), picked:($a + $b | sort_by(.time) | reverse)} end' > "$all"
  jq '.total' "$all" > "$WORK_DIR/derived_total"
  jq -c '.picked[]' "$all" > "$WORK_DIR/derived.ndjson"
  jq -r '.kid' "$WORK_DIR/derived.ndjson" > "$WORK_DIR/keys_current.txt"
}

# 対話実行（stdin と stderr が端末）かどうか
_is_interactive() { [ -t 0 ] && [ -t 2 ]; }

keytrace_run() {
  local total n=0 batch cnt remain ans
  : > "$WORK_DIR/fed_names.txt"
  : > "$WORK_DIR/keys_traced.txt"; : > "$WORK_DIR/keys_current.txt"; : > "$WORK_DIR/keys_remaining.txt"
  : > "$WORK_DIR/users_traced.txt"; : > "$WORK_DIR/users_current.txt"
  : > "$WORK_DIR/derived.ndjson"; echo 0 > "$WORK_DIR/derived_total"
  keytrace_build_targets
  jq -r '.kid' "$WORK_DIR/keytargets.ndjson" > "$WORK_DIR/keys_queue.txt"
  total=$(wc -l < "$WORK_DIR/keys_queue.txt" | tr -d ' ')
  if [ "$total" -eq 0 ]; then
    log "キー起点の追跡: 対象となるアクセスキーがありません"
    return 0
  fi
  batch="$KEY_BATCH"
  { [ "$batch" -eq 0 ] || [ "$batch" -gt "$total" ]; } && batch="$total"

  while [ "$n" -lt "$total" ]; do
    sed -n "$((n + 1)),$((n + batch))p" "$WORK_DIR/keys_queue.txt" > "$WORK_DIR/keys_current.txt"
    cnt=$(wc -l < "$WORK_DIR/keys_current.txt" | tr -d ' ')
    log "キー起点の追跡: $((n + 1))〜$((n + cnt)) 本目（全 $total 本）"
    _keytrace_batch
    n=$((n + cnt))
    [ "$n" -lt "$total" ] || break
    remain=$((total - n))
    if _is_interactive; then
      printf '\n追跡済み %s 本。未追跡のキーが %s 本あります。追加調査しますか？ [y/N]: ' "$n" "$remain" >&2
      ans=""
      read -r ans || ans=""
      case "$ans" in y|Y|yes|YES) continue ;; *) break ;; esac
    else
      break
    fi
  done
  sed -n "$((n + 1)),\$p" "$WORK_DIR/keys_queue.txt" > "$WORK_DIR/keys_remaining.txt"
  remain=$((total - n))
  if [ "$remain" -gt 0 ]; then
    warn "未追跡のキーが ${remain} 本あります（レポート 4.5 章に再実行用のコマンドを記載します）"
  fi

  _keytrace_derive
  if [ -s "$WORK_DIR/keys_current.txt" ]; then
    log "キー起点の追跡: 派生した一時認証キー $(wc -l < "$WORK_DIR/keys_current.txt" | tr -d ' ') 本"
    _keytrace_batch
  fi
  _keytrace_fed
}

# フェデレーションセッション（GetFederationToken → サインイン → コンソール）の追跡。
# セッション名は、GetFederationToken の name（requestParameters）と、FederatedUser のイベントのセッション名から集める。
_keytrace_fed() {
  : > "$WORK_DIR/fed_names.txt"
  cat "$WORK_DIR"/cloudtrail_key/*.ndjson "$WORK_DIR"/cloudtrail_usage/*.ndjson "$WORK_DIR"/cloudtrail_bedrock/*.ndjson "$WORK_DIR"/cloudtrail_user/*.ndjson 2>/dev/null \
    | jq -r '(select(.name == "GetFederationToken") | .p.name // empty), (select(.utype == "FederatedUser") | .sess // empty)' \
    | grep -E '^[A-Za-z0-9_+=,.@-]{1,64}$' | sort -u | head -n "$FED_CAP" > "$WORK_DIR/fed_names.txt"
  [ -s "$WORK_DIR/fed_names.txt" ] || return 0
  log "フェデレーションセッションの追跡: $(tr '\n' ' ' < "$WORK_DIR/fed_names.txt")"
  auth_ensure_fresh || exit 2
  : > "$WORK_DIR/tasks_fed.txt"
  while IFS= read -r r; do printf 'cloudtrail_fed %s\n' "$r" >> "$WORK_DIR/tasks_fed.txt"; done < "$WORK_DIR/regions.txt"
  FED_FILE="$WORK_DIR/fed_names.txt"; export FED_FILE
  run_tasks "$WORK_DIR/tasks_fed.txt"
}
