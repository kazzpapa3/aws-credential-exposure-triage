#!/usr/bin/env bash
# shellcheck shell=bash
# Markdown レポート生成。リスクスコアは出さず、客観的な事実のみを並べる。

_have() { [ -s "$1" ]; }
_row() { printf '| %s | %s | %s |\n' "$1" "$2" "$3"; }

# 時刻（epoch 秒）を "YYYY-MM-DD HH:MM:SS" にする jq 定義
JQ_TS='def tsf: if . == null then "-" else (floor | todate | sub("T";" ") | sub("Z";"")) end;
def denied: (.err != null) and (.err | test("AccessDenied|Unauthorized|Forbidden"; "i"));
def uaf: if ((. // "") | test("Headless|PhantomJS|Puppeteer|Playwright|Selenium"; "i")) then . + "【ヘッドレス】" else . end;
def who: ($ENV.OPERATOR_PATTERN // "") as $op | if ($op != "" and ((. // "") | test($op))) then . + "（運用者）" else . end;
'

# 件数の表示（ファイルなし=N/A、内容が null=対象外）
_cnt() {
  if _have "$1"; then jq -r 'if . == null then "対象外" else length end' "$1"; else echo "N/A"; fi
}

# 取得済みイベント（events_all.json）から、イベント名の一覧に該当するものを「名前 件数」で並べる
_ev_group() {
  jq -r --arg l "$1" "$JQ_DEFS"'[.[] | select(.name | inl($l))] | group_by(.name)
    | map("\(.[0].name) \(length)") | if length == 0 then "なし" else join("、") end' "$WORK_DIR/events_all.json"
}

# レポート生成中の標準エラーを report_stderr.log に記録する。jq の構文エラーは、表が黙って空になる原因になるため、
# 1 行でもあれば警告し、出力先に report_errors.log として残す。
report_generate() {
  local errlog="$WORK_DIR/report_stderr.log" rc
  : > "$errlog"
  exec 3>&2 2>>"$errlog"
  _report_build
  rc=$?
  exec 2>&3 3>&-
  if [ -s "$errlog" ]; then
    warn "レポート生成中にエラーが $(wc -l < "$errlog" | tr -d ' ') 行ありました。一部の表が空の可能性があります（report_errors.log を参照）"
    REPORT_ERRORS=1
  fi
  return "$rc"
}

_report_build() {
  local W="$WORK_DIR" R="$REPORT_FILE"
  local EV="$W/events_all.json" RC="$W/recent_all.json" IPS="$W/ipsrc.json" KEV="$W/key_events.json"

  # CloudTrail 結果の統合（イベント ID で重複排除）
  # この調査ツール自身の呼び出し（User-Agent の app/aws-credential-exposure-triage）は、件数を数えたうえで集計から外す
  cat "$W"/cloudtrail_*/*.ndjson 2>/dev/null | jq -s '[.[] | select(.self == true)] | unique_by(.id) | length' > "$W/self_count" || echo 0 > "$W/self_count"
  SELF_EXCLUDED=$(cat "$W/self_count")
  cat "$W"/cloudtrail_iam/*.ndjson "$W"/cloudtrail_usage/*.named.ndjson 2>/dev/null | jq -s 'map(select(.self != true)) | unique_by(.id)' > "$EV"
  cat "$W"/cloudtrail_usage/*.recent.ndjson 2>/dev/null | jq -s 'map(select(.self != true)) | unique_by(.id)' > "$RC"
  cat "$W"/cloudtrail_key/*.ndjson 2>/dev/null | jq -s 'map(select(.self != true)) | unique_by(.id)' > "$KEV"
  cat "$W"/cloudtrail_user/*.ndjson 2>/dev/null | jq -s 'map(select(.self != true)) | unique_by(.id)' > "$W/user_events.json"
  cat "$W"/cloudtrail_bedrock/*.ndjson 2>/dev/null | jq -s 'map(select(.self != true)) | unique_by(.id)' > "$W/bedrock_events.json"
  cat "$W"/cloudtrail_fed/*.ndjson 2>/dev/null | jq -s 'map(select(.self != true)) | unique_by(.id)' > "$W/fed_events.json"
  jq -s 'add | unique_by(.id)' "$EV" "$RC" "$KEV" "$W/user_events.json" "$W/bedrock_events.json" "$W/fed_events.json" > "$IPS"
  jq -r '[.[].ip | select(. != null)] | unique[]' "$IPS" > "$W/ips_all.txt"
  awsip_annotate "$W/ips_all.txt"
  _merge_own_ips

  : > "$R"
  _report_overview >> "$R"
  if [ "${KEYS_ONLY:-0}" -eq 1 ]; then
    {
      echo "## 4. CloudTrail の所見（キー起点の追跡のみ）"
      echo
      _report_keytrace
      _report_fed
      _report_bedrock
      _report_coverage
      _report_appendix
    } >> "$R"
    return 0
  fi
  _report_indicators >> "$R"
  _report_iam >> "$R"
  _report_cloudtrail >> "$R"
  _report_resources >> "$R"
  _report_cost >> "$R"
  _report_ips >> "$R"
  _report_coverage >> "$R"
  _report_questions >> "$R"
  _report_appendix >> "$R"
}

# このアカウント自身の公開 IP（ENI・Elastic IP）を、AWS 由来の照合結果に重ねる（自アカウントを優先して表示）
_merge_own_ips() {
  local W="$WORK_DIR" r a
  : > "$W/ownips.ndjson"
  while IFS= read -r r; do
    for a in enis eips; do
      [ -s "$W/resources/$r.$a.json" ] || continue
      jq -c --arg r "$r" '.[] | {key:.ip, value:"【自アカウント】\($r) / \(.kind) \(.desc) \(.id)"}' "$W/resources/$r.$a.json" >> "$W/ownips.ndjson"
    done
  done < "$W/regions.txt"
  jq -s 'from_entries' "$W/ownips.ndjson" > "$W/ownips.json"
  jq -s '.[0] + .[1]' "$W/awsip.json" "$W/ownips.json" > "$W/awsip.merged" && mv "$W/awsip.merged" "$W/awsip.json"
}

_report_overview() {
  local nreg
  nreg=$(wc -l < "$WORK_DIR/regions.txt" | tr -d ' ')
  cat <<EOF
# AWS アカウント初動調査レポート（Credential Exposure）

## 1. 調査概要

| 項目 | 内容 |
|---|---|
| 対象アカウント | $ACCOUNT_ID |
| 実施日時（UTC） | $(jq -n -r --argjson n "$NOW_EPOCH" '$n | todate | sub("T";" ") | sub("Z";" UTC")') |
| 実施者（元の認証情報の ARN） | ${CALLER_ARN:-不明} |
| 認証方式 | ${AUTH_DISPLAY:-不明} |
| 調査に使ったロール | ${ROLE_DISPLAY:-不明} |
| 実行環境 | ${RUN_ENV:-不明} |
| スクリプト版 | $TRIAGE_VERSION |
| 実行モード | $([ "${KEYS_ONLY:-0}" -eq 1 ] && echo 'キー起点の追跡のみ（--keys-only）' || echo '全項目') |
| 指定されたキー ID | $([ -n "${EXPLICIT_KEYS:-}" ] && echo "$EXPLICIT_KEYS" | tr -s ' ' | sed 's/^ //; s/ $//; s/ /, /g' || echo '指定なし（アクティブな全キーを対象）') |
| CloudTrail の遡り日数 | $DAYS 日 |
| 調査対象リージョン数 | $nreg$([ -s "$WORK_DIR/regions_scp.txt" ] && echo "（SCP で拒否された $(wc -l < "$WORK_DIR/regions_scp.txt" | tr -d ' ') リージョンを除外。8.3 章）") |
| 実行所要時間 | ${ELAPSED_SEC:-?} 秒（キー追跡の継続確認での待ち時間を含む） |

このレポートは事実の一覧であり、リスクの判定は含みません。

EOF
}

# 2.1 主な出来事の時系列（報告用）。キー追跡・フェデレーション・Bedrock・権限変更などを 1 つにまとめる。
_report_timeline() {
  local W="$WORK_DIR"
  echo "### 2.1 主な出来事の時系列（UTC、古い順）"
  echo
  echo "各章に散らばる出来事を、時刻順に 1 つにまとめた表です。追跡したキー、およびその持ち主のユーザーに関係する IAM 変更、一時認証の発行とサインイン、ルートの操作、防御機能とアカウントの操作、注意が必要なコンソールログイン（FederatedUser・ヘッドレスブラウザ）、Bedrock の最初の呼び出し、追跡したキーの初回と最終の利用を含みます。IAM 変更は、追跡したキーによるもの、または対象（ユーザー・キー）が追跡したキーの持ち主のものに限ります（実行者が持ち主というだけでは含めません）。Bedrock は、モデルを呼び出した主体の最初の呼び出し（実行者・キー・IP ごと）だけを示します。キーの初回と最終は、送信元 IP が 10 種類以上、またはエラーが 100 件以上のキーに限ります。全件ではなく、最新の 150 件までです。"
  echo
  echo "| 日時（UTC） | 区分 | 内容 | 実行者 | 送信元 IP | AWS 由来 |"
  echo "|---|---|---|---|---|---|"
  jq -s -r --rawfile tk "$W/keys_traced.txt" --rawfile ou "$W/users_traced.txt" --slurpfile aws "$W/awsip.json" --slurpfile b "$W/bedrock_events.json" --slurpfile kev "$W/key_events.json" \
    --arg life "CreateAccessKey UpdateAccessKey DeleteAccessKey CreateLoginProfile UpdateLoginProfile DeleteLoginProfile CreateUser DeleteUser DeactivateMFADevice EnableMFADevice DeleteVirtualMFADevice CreateVirtualMFADevice" \
    --arg perm "AttachUserPolicy DetachUserPolicy PutUserPolicy DeleteUserPolicy AttachRolePolicy DetachRolePolicy PutRolePolicy DeleteRolePolicy UpdateAssumeRolePolicy CreatePolicyVersion SetDefaultPolicyVersion AddUserToGroup RemoveUserFromGroup AttachGroupPolicy PutGroupPolicy CreateRole CreateGroup" \
    --arg sts "GetFederationToken GetSigninToken" --arg dfn "$CT_DEFENSE_EVENTS $CT_ACCOUNT_EVENTS" \
    "$JQ_DEFS$JQ_TS"'
    def rel($K; $U): (((.key // "") as $k | ($K | index($k)) != null)
        or ((.p.accessKeyId // "") as $k | ($K | index($k)) != null)
        or ((.p.userName // "") as $u | ($U | index($u)) != null));
    def row($cat): {t:(.time | ts), cat:$cat, txt:"\(.name)\(tgt | if . == "-" then "" else " " + . end)\(if .name == "ConsoleLogin" then " UA=" + ((.ua // "-") | .[0:40] | uaf) else "" end)\(if .err != null then " [" + .err + "]" else "" end)", who:((.user // "-") | who), ip:(.ip // "-")};
    ($tk | split("\n") | map(select(length > 0))) as $K
    | ($ou | split("\n") | map(select(length > 0))) as $U
    | (.[0]) as $all
    | ( [$all[] | select((.name | inl($life)) or (.name | inl($perm))) | select(rel($K; $U)) | row("IAM 変更")]
      + [$all[] | select(.name | inl($sts)) | row("一時認証・サインイン")]
      + [$all[] | select(.name | inl($dfn)) | row("防御機能・アカウント")]
      + [$all[] | select(.utype == "Root") | row("ルート")]
      + [$all[] | select(.name == "ConsoleLogin" and (.utype == "FederatedUser" or ((.ua // "") | test("Headless|PhantomJS|Puppeteer|Playwright|Selenium"; "i")))) | row("コンソールログイン（注意）")]
      + [$b[0] | map(select((.name | test("^(InvokeModel|Converse|Responses|ChatCompletions|StartAsyncInvoke)")) and ((.user // "") | test("^AWSServiceRole") | not))) | group_by([.user, .key, .ip]) | .[] | sort_by(.time | ts) | .[0] | row("Bedrock 初回の呼び出し")]
      + [$kev[0] | map(select(.key != null and (.key as $k | ($K | index($k)) != null))) | group_by(.key) | .[]
          | select(((map(.ip) | unique | length) >= 10) or ((map(select(.err != null)) | length) >= 100))
          | sort_by(.time | ts)
          | ((.[0] as $f | ($f | row("キー初回の観測") | .txt = "\($f.key) の最初の観測（\($f.name)）")),
             (.[-1] as $l | ($l | row("キー最終の観測") | .txt = "\($l.key) の最後の観測（\($l.name)）")))]
    ) | unique_by([.t, .txt, .who]) | sort_by(.t) | .[-150:][]
    | "| \(.t | tsf) | \(.cat) | \(.txt | gsub("\\|"; "/") | .[0:230]) | \(.who) | \(.ip) | \($aws[0][.ip] // "-") |"' "$W/ipsrc.json"
  echo
}

_report_indicators() {
  local W="$WORK_DIR" EV="$WORK_DIR/events_all.json" IPS="$WORK_DIR/ipsrc.json" KEV="$WORK_DIR/key_events.json"
  local US="$W/iam/users.ndjson" SUM="$W/iam/summary.json" ROLES="$W/iam/roles.json"
  local v

  echo "## 2. 判断材料の一覧"
  echo
  echo "| 指標 | 値 | 備考 |"
  echo "|---|---|---|"

  # キー起点の追跡
  if _have "$W/keytargets.ndjson"; then
    local nt rem ev nip den
    nt=$(jq -s 'length' "$W/keytargets.ndjson")
    rem=$(wc -l < "$W/keys_remaining.txt" | tr -d ' ')
    ev=$(jq 'length' "$KEV")
    nip=$(jq '[.[].ip] | unique | length' "$KEV")
    den=$(jq "$JQ_TS"'[.[] | select(denied)] | length' "$KEV")
    _row "キー起点の追跡" "対象 ${nt} 本中 $((nt - rem)) 本を調査、取得イベント ${ev} 件、送信元 IP ${nip} 種類、AccessDenied 系 ${den} 件" "$([ "$rem" -gt 0 ] && echo "未追跡 ${rem} 本（4.5 章）" || echo '詳細は 4.5 章')"
  else
    _row "キー起点の追跡" "対象となるアクセスキーなし" "-"
  fi

  # フェデレーション・ヘッドレス・IP の切り替わり・運用者の操作
  if [ -s "$W/fed_names.txt" ]; then
    n=$(jq '[.[] | select(.sess != null)] | length' "$W/fed_events.json")
    _row "フェデレーションセッション（GetFederationToken 経由）" "セッション $(wc -l < "$W/fed_names.txt" | tr -d ' ') 件（$(tr '\n' ' ' < "$W/fed_names.txt")）、そのセッションの操作 ${n} 件、ヘッドレスブラウザの User-Agent $(jq '[.[] | select((.ua // "") | test("Headless|PhantomJS|Puppeteer|Playwright|Selenium"; "i"))] | length' "$W/fed_events.json") 件" "4.5.1 章。元のキーを無効化しても、発行済みの一時認証は有効期限まで使えます"
  fi
  n=$(jq '[.[] | select(.name == "ConsoleLogin" and ((.ua // "") | test("Headless|PhantomJS|Puppeteer|Playwright|Selenium"; "i")))] | length' "$IPS")
  _row "ヘッドレスブラウザ（HeadlessChrome など）によるコンソールログイン" "${n} 件" "自動化されたログインの印。4.4 章"
  if _have "$KEV"; then
    v=$(jq -r "$JQ_DEFS"'[.[] | select(.key != null and (.time | ts) != null)] | group_by(.key) | map({k:.[0].key, m:(group_by((.time | ts | floor) / 600 | floor) | map(map(.ip) | unique | length) | max // 0), n:(map(.ip) | unique | length)})
      | sort_by(-.m) | .[0:3] | map("\(.k)（10 分あたり最大 \(.m) 種類、合計 \(.n) 種類）") | join("、")' "$KEV")
    _row "短時間での送信元 IP の切り替わり（追跡したキー、上位 3）" "${v:-なし}" "1 回の呼び出しごとに別の IP が使われる場合、プロキシの経由が考えられます。4.5 章"
  fi
  if [ -n "${OPERATOR_PATTERN:-}" ]; then
  n=$(jq --arg op "$OPERATOR_PATTERN" '[.[] | select((.user // "") | test($op))] | length' "$IPS")
  _row "運用者の操作（--operator-pattern に一致）" "${n} 件（取得できたイベントの範囲）" "調査・運用する側の操作です。対象アカウントの利用者の操作とは分けて読んでください。表では「（運用者）」と表示"
  fi

  # Bedrock
  if [ -s "$W/bedrock_regions.txt" ]; then
    n=$(jq 'length' "$W/bedrock_events.json")
    _row "Bedrock の呼び出し" "$([ -s "$W/bedrock_usage.tsv" ] && echo "コストにトークン課金あり（$(awk -F'\t' '{s += $2} END {printf "%.0f", s}' "$W/bedrock_usage.tsv") USD、14 日間）、" || true)管理イベント ${n} 件、実行者 $(jq '[.[].user] | unique | length' "$W/bedrock_events.json") 種類、送信元 IP $(jq '[.[].ip] | unique | length' "$W/bedrock_events.json") 種類" "4.7 章。利用開始が正規の作業か確認が必要"
  else
    _row "Bedrock の呼び出し" "検索対象外（コストにトークン課金なし）" "--bedrock で強制可能"
  fi

  # コスト
  if _have "$W/cost/region.json"; then
    v=$(jq -r --arg today "$TODAY" '
      [.ResultsByTime[] | {d:.TimePeriod.Start, v:([.Groups[]?.Metrics.UnblendedCost.Amount | tonumber] | add // 0)}] as $all
      | ($all | map(select(.d < $today))) as $c
      | ($c[-7:] | map(.v)) as $a | ($c[-14:-7] | map(.v)) as $b
      | ($a | if length > 0 then add / length else null end) as $ma
      | ($b | if length > 0 then add / length else null end) as $mb
      | def f: if . == null then "-" else (. * 100 | round / 100 | tostring) end;
        [($ma | f), ($mb | f),
         (if $ma != null and $mb != null and $mb > 0 then (($ma / $mb) | f) else "-" end),
         ($all | map(select(.d >= $today)) | if length > 0 then (.[0].v | f) else "-" end)] | @tsv' "$W/cost/region.json")
    _row "コスト（USD/日）" "直近7日平均 $(echo "$v" | cut -f1)、その前7日平均 $(echo "$v" | cut -f2)、比 $(echo "$v" | cut -f3)" "当日（集計途中）: $(echo "$v" | cut -f4)。Cost Explorer は反映に 24 時間程度の遅延あり"
  else
    _row "コスト（USD/日）" "取得不可" "Cost Explorer の権限または有効化を確認"
  fi

  # 稼働リソース
  local r ec2_run=0 ec2_all=0 ecs=0 ecs_task=0 rds=0 lam=0 spot=0 n lam_na=0 other_na=0 gpu=0
  while IFS= read -r r; do
    if _have "$W/resources/$r.ec2.json"; then
      n=$(jq '[.[] | select(.state == "running")] | length' "$W/resources/$r.ec2.json"); ec2_run=$((ec2_run + n))
      n=$(jq 'length' "$W/resources/$r.ec2.json"); ec2_all=$((ec2_all + n))
      n=$(jq '[.[] | select(.state == "running" and (.type | test("^(p|g)[0-9]")))] | length' "$W/resources/$r.ec2.json"); gpu=$((gpu + n))
    else other_na=1; fi
    if _have "$W/resources/$r.spot.json"; then n=$(jq 'length' "$W/resources/$r.spot.json"); spot=$((spot + n)); else other_na=1; fi
    if _have "$W/resources/$r.ecs.json"; then
      n=$(jq 'length' "$W/resources/$r.ecs.json"); ecs=$((ecs + n))
      n=$(jq '[.[].running // 0] | add // 0' "$W/resources/$r.ecs.json"); ecs_task=$((ecs_task + n))
    else other_na=1; fi
    if _have "$W/resources/$r.rds.json"; then n=$(jq 'length' "$W/resources/$r.rds.json"); rds=$((rds + n)); else other_na=1; fi
    if _have "$W/resources/$r.lambda.json"; then n=$(jq 'length' "$W/resources/$r.lambda.json"); lam=$((lam + n)); else lam_na=1; fi
  done < "$W/regions.txt"
  v="EC2 起動中 ${ec2_run}（停止中を含む ${ec2_all}、うち GPU 系 p/g ファミリーの起動中 ${gpu}）、スポット ${spot}、ECS クラスター ${ecs}（実行中タスク ${ecs_task}）、RDS $rds"
  if [ "$lam_na" -eq 1 ]; then
    n=$(jq '[.[] | select(.name == "CreateFunction20150331")] | length' "$EV")
    v="${v}、Lambda 取得不可（CloudTrail の CreateFunction は $n 件）"
  else
    v="${v}、Lambda $lam"
  fi
  _row "稼働リソース（全有効リージョン合計）" "$v" "$([ "$other_na" -eq 1 ] && echo '一部のリージョン・API は取得不可（8章参照）' || echo '-')"

  # その他のリソース（マイニング・機械学習・全開放に使われやすいもの）
  local eks=0 ls=0 smnb=0 smtr=0 asg=0 sf=0 kp=0 sg=0
  while IFS= read -r r; do
    for a in eks lightsail smnb smtrain asg spotfleet keypairs secgroups; do
      _have "$W/resources/$r.$a.json" || continue
      n=$(jq 'length' "$W/resources/$r.$a.json")
      case "$a" in
        eks) eks=$((eks + n)) ;; lightsail) ls=$((ls + n)) ;; smnb) smnb=$((smnb + n)) ;; smtrain) smtr=$((smtr + n)) ;;
        asg) asg=$((asg + n)) ;; spotfleet) sf=$((sf + n)) ;; keypairs) kp=$((kp + n)) ;; secgroups) sg=$((sg + n)) ;;
      esac
    done
  done < "$W/regions.txt"
  _row "その他のリソース（全有効リージョン合計）" "EKS ${eks}、Lightsail ${ls}、SageMaker ノートブック ${smnb}・実行中の学習ジョブ ${smtr}、Auto Scaling グループ ${asg}、スポットフリート ${sf}、EC2 キーペア ${kp}、0.0.0.0/0 または ::/0 に開いたセキュリティグループ ${sg}" "5.3 章"

  # IAM 変更イベント
  v=$(jq -r --arg l "$CT_IAM_EVENTS $CT_ACCOUNT_EVENTS" "$JQ_DEFS"'[.[] | select(.name | inl($l))] | "\(length) 件（うち失敗 \(map(select(.err != null)) | length) 件）"' "$EV")
  _row "IAM 変更・アカウント操作イベント（${DAYS}日以内）" "$v" "対象イベント名は 4 章"

  # 新規エンティティ
  if _have "$US"; then
    v=$(jq -s -r --argjson now "$NOW_EPOCH" "$JQ_DEFS"'
      (map(select((.CreateDate | ts) >= ($now - 30*86400))) | length) as $u
      | ([.[].Keys[]? | select((.CreateDate | ts) >= ($now - 30*86400))] | length) as $k
      | "ユーザー \($u)、アクセスキー \($k)"' "$US")
    if _have "$ROLES"; then
      v="${v}、ロール $(jq -r --argjson now "$NOW_EPOCH" "$JQ_DEFS"'[.Roles[] | select((.Path | startswith("/aws-service-role/") | not) and ((.CreateDate | ts) >= ($now - 30*86400)))] | length' "$ROLES")（サービスリンクトロールを除く）"
    fi
    _row "30日以内に作成された IAM エンティティ" "$v" "-"
  else
    _row "30日以内に作成された IAM エンティティ" "取得不可" "-"
  fi

  # 隔離ポリシー・外部信頼ロール
  if _have "$US"; then
    v=$(jq -s -r '[.[] | select(any(.Attached[]?; .n | startswith("AWSCompromisedKeyQuarantine"))) | .UserName]
      | if length == 0 then "なし" else "\(length) 名（\(join(", "))）" end' "$US")
    _row "AWS の隔離ポリシー（AWSCompromisedKeyQuarantine 系）が付いたユーザー" "$v" "3.4 章。付いている場合、AWS が流出を検知してアタッチしたものです"
  fi
  if _have "$ROLES"; then
    v=$(_external_roles | wc -l | tr -d ' ')
    _row "他アカウント・外部 IdP・ワイルドカードを信頼するロール" "${v} 件" "3.5 章"
  fi

  # ルート
  if _have "$SUM"; then
    v=$(jq -r '.SummaryMap | "MFA \(if .AccountMFAEnabled == 1 then "有効" else "未設定" end)、アクセスキー \(if .AccountAccessKeysPresent == 1 then "あり" else "なし" end)"' "$SUM")
  else
    v="取得不可"
  fi
  n=$(jq '[.[] | select(.name == "ConsoleLogin" and .utype == "Root")] | length' "$EV")
  _row "ルートユーザー" "${v}、ルートのコンソールログイン ${n} 件（${DAYS}日以内）" "-"
  if _have "$W/iam/credreport.json"; then
    v=$(jq -r "$JQ_DEFS"'"パスワード最終使用 \(.root_password_last_used | dtstr)（認証情報レポートの生成日時 \(.generated | dtstr)）"' "$W/iam/credreport.json")
    _row "ルートユーザー（認証情報レポート）" "$v" "生成済みのレポートを取得したもの。新たに生成はしていません"
  fi
  n=$(jq '[.[] | select(.utype == "Root")] | length' "$IPS")
  _row "ルートユーザーによる操作" "${n} 件" "取得できたイベントの範囲（4.6 章）"

  # ConsoleLogin 失敗
  n=$(jq '[.[] | select(.name == "ConsoleLogin" and .login == "Failure")] | length' "$EV")
  _row "コンソールログイン失敗" "${n} 件" "全有効リージョンの CloudTrail 合算"

  # 防御機能・一時認証・悪用されやすい操作・リソース作成
  _row "防御機能の停止・変更イベント（${DAYS}日以内）" "$(_ev_group "$CT_DEFENSE_EVENTS")" "CloudTrail・GuardDuty・Config・Security Hub・フローログ。4.3 章"
  _row "一時認証情報の発行（${DAYS}日以内）" "$(_ev_group "$CT_STS_EVENTS")" "元のキーを無効化しても、発行済みの一時認証情報は有効期限まで使えます。4.5 章"
  _row "悪用に使われやすい操作（${DAYS}日以内）" "$(_ev_group "$CT_MISUSE_EVENTS")" "SES・クォータ・Bedrock・公開設定・改ざんなど。4.3 章"
  _row "リソース作成系イベント（${DAYS}日以内）" "$(_ev_group "$CT_CREATE_EVENTS")" "-"

  # GuardDuty と証跡
  local gd_on=0 gd_off=0 gd_na=0 gd_f=0 f e
  while IFS= read -r r; do
    f="$W/detect/$r.gd.json"
    if _have "$f"; then
      e=$(jq -r '.enabled' "$f")
      case "$e" in true) gd_on=$((gd_on + 1)) ;; false) gd_off=$((gd_off + 1)) ;; *) gd_na=$((gd_na + 1)) ;; esac
      n=$(jq '(.findings // []) | length' "$f"); gd_f=$((gd_f + n))
    else
      gd_na=$((gd_na + 1))
    fi
  done < "$W/regions.txt"
  _row "GuardDuty" "有効 ${gd_on}、未設定または無効 ${gd_off}、取得不可 ${gd_na}（リージョン数）。未アーカイブの検出結果 ${gd_f} 件" "5.4 章"
  v=""
  if ls "$W"/detect/*.trails.json >/dev/null 2>&1; then
    v=$(cat "$W"/detect/*.trails.json | jq -s -r 'add // [] | "証跡 \(length) 本（ロギング中 \(map(select(.logging == true)) | length)、停止中 \(map(select(.logging == false)) | length)、状態不明 \(map(select(.logging == null)) | length)）"')
  fi
  _row "CloudTrail の証跡" "${v:-取得不可}" "証跡がなくても、管理イベントは 90 日分、イベント履歴から検索できます。5.5 章"

  if _have "$US"; then
    # MFA 未設定
    v=$(jq -s -r '[.[] | select(.HasLoginProfile == true and .MfaCount == 0) | .UserName] | if length == 0 then "なし" else "\(length) 名（\(join(", "))）" end' "$US")
    _row "MFA 未設定のコンソールユーザー" "$v" "-"

    # 長期キー
    v=$(jq -s -r --argjson now "$NOW_EPOCH" --argjson days "$KEY_AGE_DAYS" "$JQ_DEFS"'
      [.[] | .UserName as $u | .Keys[]? | select(.Status == "Active" and ((.CreateDate | ts) <= ($now - $days*86400))) | "\($u)/\(.AccessKeyId)"]
      | if length == 0 then "なし" else "\(length) 本（\(join(", "))）" end' "$US")
    _row "長期アクティブキー（作成から ${KEY_AGE_DAYS} 日以上）" "$v" "-"

    # 未使用アクティブキー
    v=$(jq -s -r --argjson now "$NOW_EPOCH" --argjson days "$DORMANT_DAYS" "$JQ_DEFS"'
      [.[] | .UserName as $u | .Keys[]? | select(.Status == "Active" and ((.LastUsedDate == null) or ((.LastUsedDate | ts) <= ($now - $days*86400)))) | "\($u)/\(.AccessKeyId)"]
      | if length == 0 then "なし" else "\(length) 本（\(join(", "))）" end' "$US")
    _row "未使用のアクティブキー（最終使用が ${DORMANT_DAYS} 日以上前または記録なし）" "$v" "-"

    # 休眠ユーザー（作成から閾値日数が経過していることも条件にする）
    v=$(jq -s -r --argjson now "$NOW_EPOCH" --argjson days "$DORMANT_DAYS" "$JQ_DEFS"'
      [.[] | . as $x
        | ([($x.PasswordLastUsed | ts)] + [$x.Keys[]? | (.LastUsedDate | ts)] | map(select(. != null)) | max) as $last
        | select((($x.CreateDate | ts) <= ($now - $days*86400)) and ($last == null or $last <= ($now - $days*86400))
                 and (([$x.ServiceCreds[]? | select(.status == "Active")] | length) == 0)) | .UserName]
      | if length == 0 then "なし" else "\(length) 名（\(join(", "))）" end' "$US")
    _row "休眠ユーザー（作成から ${DORMANT_DAYS} 日以上、ログイン・キー使用なし）" "$v" "作成から日が浅いユーザーと、有効なサービス固有の認証情報（Bedrock API キーなど）を持つユーザーは含めません"

    # サービス固有の認証情報（Bedrock API キーなど）
    v=$(jq -s -r '[.[] | .UserName as $u | .ServiceCreds[]? | select(.status == "Active") | "\($u)（\(.svc | sub("\\.amazonaws\\.com$"; ""))）"]
      | if length == 0 then "なし" else "\(length) 件（\(join(", "))）" end' "$US")
    _row "有効なサービス固有の認証情報（Bedrock API キーなど）" "$v" "最終使用日時は取得できません。流出の対象になり得るため、用途を確認してください。3.1 章"
  else
    _row "IAM ユーザー関連の指標" "取得不可" "-"
  fi
  echo
  _report_timeline
}

# 他アカウント・外部 IdP・ワイルドカードを信頼するロールを TSV で出力する（追加の API 呼び出しなし）
#  列: ロール名 \t 作成日 \t 種別 \t Principal \t 条件の有無
_external_roles() {
  jq -r --arg acct "$ACCOUNT_ID" "$JQ_DEFS"'
    .Roles[] | select(.Path | startswith("/aws-service-role/") | not) | . as $r
    | [($r.AssumeRolePolicyDocument.Statement | if type == "array" then . else [.] end)[]
        | select(.Effect == "Allow") | . as $s
        | (.Principal | if type == "string" then [{key:"AWS", value:.}] elif type == "object" then to_entries else [] end)[]
        | select(.key == "AWS" or .key == "Federated") | .key as $k
        | (.value | if type == "array" then . else [.] end)[]
        | {k:$k, v:., cond:($s.Condition != null)}
        | select(
            if .k == "Federated" then true
            elif .v == "*" then true
            else ((.v | capture("(?<a>[0-9]{12})") | .a) // "") as $a | ($a == "" or $a != $acct)
            end)]
    | .[] | [$r.RoleName, ($r.CreateDate | dstr), (if .k == "Federated" then "外部 IdP" elif .v == "*" then "ワイルドカード" else "他アカウント" end), .v, (if .cond then "あり" else "なし" end)] | @tsv' "$WORK_DIR/iam/roles.json"
}

_report_iam() {
  local W="$WORK_DIR" US="$WORK_DIR/iam/users.ndjson" ROLES="$WORK_DIR/iam/roles.json"
  echo "## 3. IAM の状況"
  echo
  if _have "$US"; then
    echo "### 3.1 ユーザー"
    echo
    echo "「サービス固有の認証情報」は、Bedrock の長期 API キーなど、アクセスキーとは別の認証情報です。利用しても、最終コンソールログインやアクセスキーの最終使用には反映されません。"
    echo
    echo "| ユーザー | 作成日 | 最終コンソールログイン | コンソール | MFA | アクティブキー数 | サービス固有の認証情報 |"
    echo "|---|---|---|---|---|---|---|"
    jq -s -r "$JQ_DEFS"'sort_by(.CreateDate | ts) | .[]
      | "| \(.UserName) | \(.CreateDate | dstr) | \(.PasswordLastUsed | dstr) | \(if .HasLoginProfile == null then "不明" elif .HasLoginProfile then "あり" else "なし" end) | \(if .MfaCount == null then "不明" else (.MfaCount | tostring) end) | \([.Keys[]? | select(.Status == "Active")] | length) | \(if .ServiceCreds == null then "不明" elif (.ServiceCreds | length) == 0 then "-" else (.ServiceCreds | map("\(.svc | sub("\\.amazonaws\\.com$"; "")) \(.status)（作成 \(.created | dstr)）") | join(", ")) end) |"' "$US"
    echo
    echo "### 3.2 アクセスキー"
    echo
    echo "| ユーザー | キー ID | 状態 | 作成日 | 最終使用 | サービス | リージョン |"
    echo "|---|---|---|---|---|---|---|"
    jq -s -r "$JQ_DEFS"'[.[] | .UserName as $u | .Keys[]? | {u:$u} + .] | sort_by(.CreateDate | ts) | .[]
      | "| \(.u) | \(.AccessKeyId) | \(.Status) | \(.CreateDate | dstr) | \(.LastUsedDate | dtstr) | \(.ServiceName // "-") | \(.Region // "-") |"' "$US"
    echo
  else
    echo "IAM ユーザーの情報は取得できませんでした（8 章を参照）。"
    echo
  fi
  if _have "$ROLES"; then
    echo "### 3.3 ロール（サービスリンクトロールを除く、作成日の新しい順に最大 20 件）"
    echo
    echo "| ロール | 作成日 |"
    echo "|---|---|"
    jq -r "$JQ_DEFS"'[.Roles[] | select(.Path | startswith("/aws-service-role/") | not)] | sort_by(.CreateDate | ts) | reverse | .[0:20][]
      | "| \(.RoleName) | \(.CreateDate | dstr) |"' "$ROLES"
    echo
  fi
  if _have "$US"; then
    echo "### 3.4 ユーザーの権限（流出したキーで何ができたか）"
    echo
    echo "アタッチ済みポリシー、インラインポリシー、所属グループ（グループのポリシーを含む）です。AdministratorAccess は、ユーザーに直接、またはグループ経由で付いているかを示します。"
    echo "隔離ポリシー（AWSCompromisedKeyQuarantine 系）は、AWS が流出を検知したときに自動でアタッチします。付いたまま残っているか、管理者が外していないかを確認できます。"
    echo
    echo "| ユーザー | アタッチ済みポリシー | インライン | グループ（ポリシー） | AdministratorAccess | 隔離ポリシー |"
    echo "|---|---|---|---|---|---|"
    jq -s -r --slurpfile g "$W/iam/groups.ndjson" '
      def names: if . == null then "取得不可" elif length == 0 then "-" else join(", ") end;
      def adm: any(.[]?; .a == "arn:aws:iam::aws:policy/AdministratorAccess");
      .[] | . as $u
      | (if $u.Groups == null then [] else [$u.Groups[] as $n | ([$g[] | select(.GroupName == $n)][0] // {})] end) as $gobj
      | ((($u.Attached | adm) or ([$gobj[] | .Attached | adm] | any))) as $isadm
      | (if $u.Groups == null then "取得不可" elif ($u.Groups | length) == 0 then "-"
         else ($u.Groups | map(. as $n | ([$g[] | select(.GroupName == $n)][0] // {}) as $gg
                | "\($n)（\(((($gg.Attached // []) | map(.n)) + (($gg.Inline // []) | map("inline:" + .))) | if length == 0 then "ポリシーなし" else join(", ") end)）") | join(" / ")) end) as $gtxt
      | "| \($u.UserName) | \(($u.Attached | if . == null then null else map(.n) end) | names) | \($u.Inline | names) | \($gtxt) | \(if $isadm then "あり" else "なし" end) | \(if any($u.Attached[]?; .n | startswith("AWSCompromisedKeyQuarantine")) then "あり" else "なし" end) |"' "$US"
    echo
  fi
  if _have "$ROLES"; then
    echo "### 3.5 他アカウント・外部 IdP・ワイルドカードを信頼するロール"
    echo
    echo "ロールの信頼ポリシーから抽出しています（自アカウントのみを信頼するロール、サービスリンクトロールは除外）。"
    echo
    if [ -n "$(_external_roles)" ]; then
      echo "| ロール | 作成日 | 種別 | Principal | Condition |"
      echo "|---|---|---|---|---|"
      _external_roles | awk -F'\t' '{printf "| %s | %s | %s | %s | %s |\n", $1, $2, $3, $4, $5}'
    else
      echo "該当するロールはありませんでした。"
    fi
    echo
  fi
}

_report_cloudtrail() {
  local EV="$WORK_DIR/events_all.json" IPS="$WORK_DIR/ipsrc.json" KEV="$WORK_DIR/key_events.json" cats
  cats="$CT_IAM_EVENTS $CT_ACCOUNT_EVENTS"
  echo "## 4. CloudTrail の所見（直近 ${DAYS} 日、管理イベントのみ）"
  echo
  echo "### 4.1 IAM 変更・アカウント操作イベント（イベント名別）"
  echo
  echo "| イベント名 | 件数 | うち失敗 |"
  echo "|---|---|---|"
  jq -r --arg l "$cats" "$JQ_DEFS"'[.[] | select(.name | inl($l))] | group_by(.name)[]
    | "| \(.[0].name) | \(length) | \(map(select(.err != null)) | length) |"' "$EV"
  echo
  echo "### 4.2 IAM 変更・アカウント操作イベント（新しい順、最大 50 件）"
  echo
  echo "「対象」は、リクエストの内容から対象を特定できる項目です（userName、roleName、policyArn など）。新キー=応答に含まれる新しいキー ID、doc=ポリシー文書の要約です。"
  echo
  echo "| 日時（UTC） | イベント | 実行者 | 対象 | 送信元 IP | User-Agent | 結果 |"
  echo "|---|---|---|---|---|---|---|"
  jq -r --arg l "$cats" "$JQ_DEFS"'[.[] | select(.name | inl($l))] | sort_by(.time | ts) | reverse | .[0:50][]
    | "| \(.time | dtstr) | \(.name) | \(.user) | \(tgt) | \(.ip) | \(.ua) | \(.err // "成功") |"' "$EV"
  echo
  if _have "$WORK_DIR/keys_traced.txt"; then
    echo "#### 4.2.1 追跡したキーによる IAM 変更・アカウント操作（全件、新しい順、最大 100 件）"
    echo
    echo "4.2 は新しい順に 50 件で打ち切るため、日常的に IAM 変更が多いアカウントでは、不審な操作が押し出されることがあります。ここには、4.5 章で追跡したキー（派生キーを含む）による操作だけを示します。"
    echo
    echo "| 日時（UTC） | イベント | キー ID | 実行者 | 対象 | 送信元 IP | 結果 |"
    echo "|---|---|---|---|---|---|---|"
    jq -r --arg l "$cats" --rawfile t "$WORK_DIR/keys_traced.txt" "$JQ_DEFS"'[.[] | select(.name | inl($l)) | select((.key // "") as $k | (($t | split("\n") | map(select(length > 0))) | index($k)) != null)]
      | sort_by(.time | ts) | reverse | .[0:100][]
      | "| \(.time | dtstr) | \(.name) | \(.key) | \(.user) | \(tgt) | \(.ip) | \(.err // "成功") |"' "$KEV"
    echo
  fi
  echo "### 4.3 リソース作成系・防御機能・一時認証・悪用されやすい操作（リージョン別）"
  echo
  echo "| 分類 | イベント | リージョン | 件数 | 最新（UTC） | 実行者の例 | 対象の例（最新） |"
  echo "|---|---|---|---|---|---|---|"
  jq -r --arg c "$CT_CREATE_EVENTS" --arg d "$CT_DEFENSE_EVENTS" --arg s "$CT_STS_EVENTS" --arg m "$CT_MISUSE_EVENTS" "$JQ_DEFS"'
    [.[] | select(.name | (inl($c) or inl($d) or inl($s) or inl($m)))]
    | group_by([.name, .region])[]
    | sort_by(.time | ts) | reverse
    | "| \(.[0].name | if inl($c) then "リソース作成" elif inl($d) then "防御機能" elif inl($s) then "一時認証" else "悪用されやすい操作" end) | \(.[0].name) | \(.[0].region) | \(length) | \(.[0].time | dtstr) | \([.[].user] | unique | .[0:3] | join(", ")) | \(.[0] | tgt) |"' "$EV"
  echo
  echo "### 4.4 コンソールログイン"
  echo
  echo "「AWS 以外の IP 数」は、AWS・自アカウントのアドレスと一致しなかった送信元 IP の種類数です。「ヘッドレス」は、User-Agent が HeadlessChrome などのヘッドレスブラウザのものです。実行者の種別 FederatedUser は、GetFederationToken で発行された一時認証によるログインです（4.5.1 章）。"
  echo
  echo "| 実行者 | 種別 | 成功 | 失敗 | 送信元 IP 数 | AWS 以外の IP 数 | ヘッドレスの件数 | 最新（UTC） |"
  echo "|---|---|---|---|---|---|---|---|"
  jq -r --slurpfile aws "$WORK_DIR/awsip.json" "$JQ_DEFS$JQ_TS"'[.[] | select(.name == "ConsoleLogin")] | group_by([.user, .utype])[]
    | sort_by(.time | ts) | reverse
    | "| \(.[0].user | who) | \(.[0].utype) | \(map(select(.login == "Success")) | length) | \(map(select(.login == "Failure")) | length) | \(map(.ip) | unique | length) | \(map(.ip) | unique | map(select(($aws[0][.] // null) == null)) | length) | \(map(select((.ua // "") | test("Headless|PhantomJS|Puppeteer|Playwright|Selenium"; "i"))) | length) | \(.[0].time | dtstr) |"' "$IPS"
  echo
  _report_keytrace
  _report_fed
  echo "### 4.6 ルートユーザーの操作（新しい順、最大 30 件）"
  echo
  echo "検索したイベントと、各リージョンの直近イベントのサンプルから、実行者の種別が Root のものを抜き出しています。サンプルは全イベントを網羅しません（7 章）。"
  echo
  echo "| 日時（UTC） | イベント | リージョン | 送信元 IP | User-Agent | 結果 |"
  echo "|---|---|---|---|---|---|"
  jq -r "$JQ_DEFS"'[.[] | select(.utype == "Root")] | sort_by(.time | ts) | reverse | .[0:30][]
    | "| \(.time | dtstr) | \(.name) | \(.region) | \(.ip) | \(.ua) | \(.err // (if .login != null then .login else "成功" end)) |"' "$IPS"
  echo
  _report_bedrock
}

# 4.5 キー起点の追跡
_report_keytrace() {
  local W="$WORK_DIR" T="$WORK_DIR/keytargets.ndjson" KEV="$WORK_DIR/key_events.json" KL="$WORK_DIR/key_list.ndjson"
  local line kid kind trunc known cnt dtot nrem usr
  known="${KNOWN_IPS_FILE:-/dev/null}"; [ -f "$known" ] || known=/dev/null
  echo "### 4.5 キー起点の追跡（AccessKeyId で CloudTrail を検索）"
  echo
  if ! _have "$T"; then
    echo "対象となるアクセスキーがありませんでした。"
    echo
    return 0
  fi
  echo "通知されたキー（または IAM 上のアクティブな全キー）ごとに、全有効リージョンで CloudTrail の AccessKeyId 属性による検索を行った結果です。"
  echo "「第三者による利用があったか」の判断材料として、イベント名、送信元 IP、User-Agent を並べています。IP の判定は、組織の拠点・VPN との照合が必要です。"
  echo

  # 追跡済みの対象キーと、派生したキーを 1 つの一覧にする
  jq -c --rawfile t "$W/keys_traced.txt" 'select(.kid as $k | (($t | split("\n") | map(select(length > 0))) | index($k)) != null) | . + {kind:"対象"}' "$T" > "$KL"
  jq -c '{kid, user:null, status:null, created:null, lastused:null, iam:null, kind:"派生", src, via:.name, role, why}' "$W/derived.ndjson" >> "$KL"

  echo "| 区分 | キー ID | ユーザー | 状態 | 作成日 | IAM 上の最終使用 | 取得イベント数 | 初回（UTC） | 最終（UTC） | 送信元 IP 数 | 10 分あたりの最大 IP 数 | リージョン数 | エラー（うち AccessDenied 系） | 打ち切ったリージョン（取得できた最古） |"
  echo "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"
  while IFS= read -r line; do
    kid=$(printf '%s' "$line" | jq -r '.kid')
    trunc=$(awk -F'\t' -v k="lookup:AccessKeyId=$kid" '
      $3 == k && $4 == "TRUNCATED" { t = $5; sub(/^.*最古: /, "", t); old[$2] = t; order[++n] = $2 }
      $3 == k && $4 == "SAMPLED" { samp[$2] = 1 }
      END { for (i = 1; i <= n; i++) { r = order[i]; printf "%s%s（最古 %s%s）", (i > 1 ? ", " : ""), r, old[r], (samp[r] ? "、補完あり" : "") } }' "$W/status.tsv")
    jq -r --argjson m "$line" --arg k "$kid" --arg tr "${trunc:--}" --arg acct "$ACCOUNT_ID" "$JQ_DEFS$JQ_TS"'
      [.[] | select(.key == $k)] as $e
      | ($e | map(.time | ts) | map(select(. != null))) as $t
      | "| \($m.kind) | \($k) | \($m.user // (if $m.kind == "派生" then "（\($m.src) が発行）" else "-" end))"
        + " | \(if $m.iam == false then "IAM に存在しない（削除済みの可能性）" elif $m.status != null then $m.status elif $m.kind == "派生" then "\($m.via) の応答（選定: \($m.why // "-")）" + (if ($m.role != null and ((($m.role | capture("::(?<a>[0-9]{12}):")? | .a) // $acct) != $acct)) then "（他アカウントのロール: \($m.role)。相手側アカウントの CloudTrail で確認が必要）" else "" end) else "-" end)"
        + " | \($m.created | dstr) | \($m.lastused | dtstr) | \($e | length) | \($t | min | tsf) | \($t | max | tsf)"
        + " | \($e | map(.ip) | unique | length) | \($e | map(select(.time | ts != null)) | group_by((.time | ts | floor) / 600 | floor) | map(map(.ip) | unique | length) | max // 0) | \($e | map(.region) | unique | length)"
        + " | \($e | map(select(.err != null)) | length)（\($e | map(select(denied)) | length)） | \($tr) |"' "$KEV"
  done < "$KL"
  echo
  echo "- 「取得イベント数」は、検索で取得できた件数です。キーとリージョンの組み合わせごとに ${KEY_MAX_EVENTS:-1000} 件で打ち切り、新しい側から取得します。打ち切りがあった組み合わせは、右端の列に「取得できた最古」を示しています。それより前は、${KEY_WINDOW_DAYS:-10} 日ごとの窓に区切り、窓ごとに ${KEY_WINDOW_EVENTS:-200} 件までを補完しています（「補完あり」）。補完した期間は全イベントを網羅していないため、「初回」は実際の初回より新しい可能性があります。"
  echo "- 区分「派生」は、追跡済みのキーが発行した一時認証キー（GetSessionToken / GetFederationToken / AssumeRole）、または新規作成したアクセスキー（CreateAccessKey）です。元のキーを無効化しても、一時認証キーは有効期限まで使えます。"
  echo "- AccessDenied 系は、エラーコードに AccessDenied / Unauthorized / Forbidden を含むものです。権限の探索（総当たり）のほか、MFA を必須にするポリシー、SCP、権限境界による明示的な拒否でも増えます。AdministratorAccess を持つユーザーで多い場合は、後者の可能性があります。各キーの「エラーの内訳」のメッセージで区別してください。"
  echo

  dtot=$(cat "$W/derived_total" 2>/dev/null || echo 0)
  if [ "$dtot" -gt "${DERIVED_CAP:-20}" ]; then
    echo "派生したキーが ${dtot} 本見つかりましたが、${DERIVED_CAP:-20} 本のみ追跡しています。半数は「発行元 IP が、元のキーの利用では稀なもの」から、残りは新しい順に選んでいます（表の「選定」を参照）。MFA を使う通常の運用でも GetSessionToken は繰り返し発行されるため、新しい順だけで選ぶと、同じ種類の操作で枠が埋まります。"
    echo
  fi

  # キーごとの詳細
  while IFS= read -r line; do
    kid=$(printf '%s' "$line" | jq -r '.kid')
    kind=$(printf '%s' "$line" | jq -r '.kind')
    cnt=$(jq --arg k "$kid" '[.[] | select(.key == $k)] | length' "$KEV")
    echo "#### ${kind}キー ${kid}"
    echo
    if [ "$cnt" -eq 0 ]; then
      echo "この期間（直近 ${DAYS} 日）の CloudTrail 管理イベントは見つかりませんでした。"
      echo
      continue
    fi
    echo "**イベント名（上位 20）**"
    echo
    echo "| イベント | 件数 | うちエラー | 主なリージョン | 最新（UTC） |"
    echo "|---|---|---|---|---|"
    jq -r --arg k "$kid" "$JQ_DEFS$JQ_TS"'[.[] | select(.key == $k)] | group_by(.name) | map({n:.[0].name, c:length, e:(map(select(.err != null)) | length),
        r:(group_by(.region) | map({r:.[0].region, c:length}) | sort_by(-.c) | .[0:3] | map(.r) | join(", ")), t:(map(.time | ts) | max)})
      | sort_by(-.c) | .[0:20][] | "| \(.n) | \(.c) | \(.e) | \(.r) | \(.t | tsf) |"' "$KEV"
    echo
    if [ "$(jq --arg k "$kid" '[.[] | select(.key == $k and .err != null)] | length' "$KEV")" -gt 0 ]; then
      echo "**エラーの内訳（上位 10）**"
      echo
      echo "メッセージから、明示的な拒否（explicit deny。SCP、権限境界、MFA 必須などのポリシー）か、許可するポリシーがないだけか、を区別できます。"
      echo
      echo "| エラー | メッセージ | 件数 | 主なイベント |"
      echo "|---|---|---|---|"
      jq -r --arg k "$kid" '[.[] | select(.key == $k and .err != null)]
        | group_by([.err, ((.msg // "") | gsub("arn:aws[^ ]*"; "<arn>") | gsub("[0-9]{12}"; "<account>") | .[0:150])])
        | map({e:.[0].err, m:((.[0].msg // "-") | gsub("arn:aws[^ ]*"; "<arn>") | gsub("[0-9]{12}"; "<account>") | gsub("\\|"; "/") | .[0:150]), c:length,
               n:(group_by(.name) | map({n:.[0].name, c:length}) | sort_by(-.c) | .[0:3] | map("\(.n) \(.c)") | join(", "))})
        | sort_by(-.c) | .[0:10][] | "| \(.e) | \(.m) | \(.c) | \(.n) |"' "$KEV"
      echo
    fi
    echo "**送信元 IP と User-Agent（上位 20）**"
    echo
    echo "| 送信元 IP | User-Agent | 件数 | 初回（UTC） | 最終（UTC） | リージョン数 | AWS 由来 | 既知 IP |"
    echo "|---|---|---|---|---|---|---|---|"
    jq -r --arg k "$kid" --rawfile kn "$known" --slurpfile aws "$W/awsip.json" "$JQ_DEFS$JQ_TS"'
      ($kn | split("\n") | map(gsub("\\s"; "")) | map(select(length > 0))) as $known
      | [.[] | select(.key == $k)] | group_by([.ip, .ua])
      | map({ip:.[0].ip, ua:.[0].ua, c:length, f:(map(.time | ts) | min), l:(map(.time | ts) | max), r:(map(.region) | unique | length)})
      | sort_by(-.c) | .[0:20][]
      | "| \(.ip) | \(.ua | uaf | gsub("\\|"; "/")) | \(.c) | \(.f | tsf) | \(.l | tsf) | \(.r) | \($aws[0][.ip] // "-") | \(if ($known | length) == 0 then "-" elif (.ip as $i | $known | index($i)) then "既知" else "要確認" end) |"' "$KEV"
    echo
  done < "$KL"

  # キーの持ち主（IAM ユーザー）の、追跡済みキー以外による操作
  if [ -s "$W/users_traced.txt" ]; then
    echo "#### キーの持ち主（IAM ユーザー）の、追跡済みキー以外による操作"
    echo
    echo "流出キーでパスワードを設定（CreateLoginProfile / UpdateLoginProfile）してコンソールにログインすると、その後の操作は別のセッションになり、キー起点の追跡では拾えません。そのため、キーの持ち主のユーザー名（Username 属性）でも全有効リージョンを検索し、追跡済みキーによるもの（上の表）を除いて示しています。"
    echo
    while IFS= read -r usr; do
      [ -n "$usr" ] || continue
      echo "**${usr}**"
      echo
      jq -r --arg u "$usr" --rawfile t "$W/keys_traced.txt" --rawfile kn "$known" --slurpfile aws "$W/awsip.json" "$JQ_DEFS$JQ_TS"'
        ($kn | split("\n") | map(gsub("\\s"; "")) | map(select(length > 0))) as $known
        | [.[] | select(.user == $u) | select(((.key // "") as $k | (($t | split("\n") | map(select(length > 0))) | index($k))) == null)] as $e
        | if ($e | length) == 0 then "追跡済みキー以外の操作は、取得できた範囲では見つかりませんでした。\n"
          else ("取得イベント \($e | length) 件、コンソールログイン 成功 \([$e[] | select(.name == "ConsoleLogin" and .login == "Success")] | length)・失敗 \([$e[] | select(.name == "ConsoleLogin" and .login == "Failure")] | length)\n\n"
            + "| 送信元 IP | User-Agent | 件数 | 主なイベント | 初回（UTC） | 最終（UTC） | AWS 由来 | 既知 IP |\n|---|---|---|---|---|---|---|---|\n"
            + ([$e | group_by([.ip, .ua])[]
                | {ip:.[0].ip, ua:.[0].ua, c:length, n:(group_by(.name) | map({n:.[0].name, c:length}) | sort_by(-.c) | .[0:3] | map("\(.n) \(.c)") | join(", ")),
                   f:(map(.time | ts) | min), l:(map(.time | ts) | max)}]
               | sort_by(-.c) | .[0:10]
               | map("| \(.ip) | \(.ua | uaf | gsub("\\|"; "/")) | \(.c) | \(.n) | \(.f | tsf) | \(.l | tsf) | \($aws[0][.ip] // "-") | \(if ($known | length) == 0 then "-" elif (.ip as $i | $known | index($i)) then "既知" else "要確認" end) |")
               | join("\n"))) end' "$W/user_events.json"
      echo
    done < "$W/users_traced.txt"
  fi

  # 未追跡のキー
  if [ -s "$W/keys_remaining.txt" ]; then
    nrem=$(wc -l < "$W/keys_remaining.txt" | tr -d ' ')
    echo "#### 未追跡のキー（${nrem} 本）"
    echo
    echo "キー数が上限（${KEY_BATCH:-10} 本）を超えたため、次のキーは追跡していません。追加調査する場合は、次のコマンドを実行してください（キー起点の追跡のみを実行します）。"
    echo
    echo '```'
    echo "bin/triage.sh${RERUN_OPTS:-} --keys-only --access-key-id $(tr '\n' ',' < "$W/keys_remaining.txt" | sed 's/,$//') ${ACCOUNT_ID}"
    echo '```'
    echo
    echo "| キー ID | ユーザー | 状態 | IAM 上の最終使用 |"
    echo "|---|---|---|---|"
    jq -r --rawfile r "$W/keys_remaining.txt" "$JQ_DEFS"'select(.kid as $k | (($r | split("\n")) | index($k)) != null)
      | "| \(.kid) | \(.user // "-") | \(.status // "-") | \(.lastused | dtstr) |"' "$T"
    echo
  fi
}

# 4.5.1 フェデレーションセッション（GetFederationToken → サインイン → コンソール）
_report_fed() {
  local W="$WORK_DIR" F="$WORK_DIR/fed_events.json" KEV="$WORK_DIR/key_events.json" nm known
  known="${KNOWN_IPS_FILE:-/dev/null}"; [ -f "$known" ] || known=/dev/null
  echo "### 4.5.1 フェデレーションセッション（GetFederationToken 経由のコンソール操作）"
  echo
  if [ ! -s "$W/fed_names.txt" ]; then
    echo "追跡したキーによる GetFederationToken、および FederatedUser のイベントは、見つかりませんでした。"
    echo
    return 0
  fi
  echo "GetFederationToken で発行された一時認証は、サインインエンドポイント（GetSigninToken）でコンソールのセッションに換えられます。以後の操作は元のキーとは別のキー ID で記録されるため、AccessKeyId 属性の追跡（4.5 章）では拾えません。フェデレーションユーザーのセッション名（GetFederationToken の name）を Username 属性で検索して、コンソールでの操作を取得しています。"
  echo
  while IFS= read -r nm; do
    [ -n "$nm" ] || continue
    echo "#### セッション ${nm}"
    echo
    echo "**発行（GetFederationToken）**"
    echo
    echo "| 日時（UTC） | 発行したキー | 実行者 | 送信元 IP | AWS 由来 | User-Agent | 結果 |"
    echo "|---|---|---|---|---|---|---|"
    jq -r --arg n "$nm" --slurpfile aws "$W/awsip.json" "$JQ_DEFS$JQ_TS"'[.[] | select(.name == "GetFederationToken" and .p.name == $n)] | sort_by(.time | ts)[]
      | "| \(.time | dtstr) | \(.key // "-") | \(.user | who) | \(.ip) | \($aws[0][.ip] // "-") | \(.ua | uaf | gsub("\\|"; "/")) | \(.err // "成功") |"' "$W/ipsrc.json"
    echo
    jq -r --arg n "$nm" "$JQ_DEFS$JQ_TS"'[.[] | select(.sess == $n)] as $e | ($e | map(.time | ts) | map(select(. != null))) as $t
      | if ($e | length) == 0 then "このセッション名の操作は、取得できた範囲では見つかりませんでした。\n"
        else "取得イベント \($e | length) 件、送信元 IP \($e | map(.ip) | unique | length) 種類、初回 \($t | min | tsf) UTC、最終 \($t | max | tsf) UTC、コンソールログイン 成功 \([$e[] | select(.name == "ConsoleLogin" and .login == "Success")] | length)・失敗 \([$e[] | select(.name == "ConsoleLogin" and .login == "Failure")] | length)、サインイントークン取得（GetSigninToken） \([$e[] | select(.name == "GetSigninToken")] | length) 件、ヘッドレスブラウザの User-Agent \([$e[] | select((.ua // "") | test("Headless|PhantomJS|Puppeteer|Playwright|Selenium"; "i"))] | length) 件、エラー \([$e[] | select(.err != null)] | length) 件\n" end' "$F"
    echo "**イベント名（上位 20）**"
    echo
    echo "| イベント | 件数 | うちエラー | 最新（UTC） |"
    echo "|---|---|---|---|"
    jq -r --arg n "$nm" "$JQ_DEFS$JQ_TS"'[.[] | select(.sess == $n)] | group_by(.name) | map({n:.[0].name, c:length, e:(map(select(.err != null)) | length), t:(map(.time | ts) | max)})
      | sort_by(-.c) | .[0:20][] | "| \(.n) | \(.c) | \(.e) | \(.t | tsf) |"' "$F"
    echo
    echo "**送信元 IP と User-Agent（上位 20）**"
    echo
    echo "| 送信元 IP | User-Agent | 件数 | 主なイベント | 初回（UTC） | 最終（UTC） | AWS 由来 | 既知 IP |"
    echo "|---|---|---|---|---|---|---|---|"
    jq -r --arg n "$nm" --rawfile kn "$known" --slurpfile aws "$W/awsip.json" "$JQ_DEFS$JQ_TS"'
      ($kn | split("\n") | map(gsub("\\s"; "")) | map(select(length > 0))) as $known
      | [.[] | select(.sess == $n)] | group_by([.ip, .ua])
      | map({ip:.[0].ip, ua:.[0].ua, c:length, n:(group_by(.name) | map({n:.[0].name, c:length}) | sort_by(-.c) | .[0:3] | map("\(.n) \(.c)") | join(", ")),
             f:(map(.time | ts) | min), l:(map(.time | ts) | max)})
      | sort_by(-.c) | .[0:20][]
      | "| \(.ip) | \(.ua | uaf | gsub("\\|"; "/")) | \(.c) | \(.n) | \(.f | tsf) | \(.l | tsf) | \($aws[0][.ip] // "-") | \(if ($known | length) == 0 then "-" elif (.ip as $i | $known | index($i)) then "既知" else "要確認" end) |"' "$F"
    echo
  done < "$W/fed_names.txt"
}

# 4.7 Bedrock の呼び出し元（LLMjacking の確認）
_report_bedrock() {
  local W="$WORK_DIR" B="$WORK_DIR/bedrock_events.json" n
  echo "### 4.7 Bedrock の呼び出し元（LLMjacking の確認）"
  echo
  if [ ! -s "$W/bedrock_regions.txt" ]; then
    echo "コストに Bedrock・Marketplace のトークン課金に該当する使用タイプがなかったため、検索していません（\`--bedrock\` で強制できます）。"
    echo
    return 0
  fi
  if [ -s "$W/bedrock_usage.tsv" ]; then
    echo "次の使用タイプがコストに現れたため、EventSource=bedrock.amazonaws.com を検索しました（検索したリージョン: $(tr '\n' ' ' < "$W/bedrock_regions.txt")）。"
    echo
    echo "| 使用タイプ | 直近 14 日の合計（USD） | リージョン |"
    echo "|---|---|---|"
    head -n 10 "$W/bedrock_usage.tsv" | awk -F'\t' '{printf "| %s | %s | %s |\n", $1, $2, $3}'
  else
    echo "\`--bedrock\` の指定により、EventSource=bedrock.amazonaws.com を検索しました（検索したリージョン: $(tr '\n' ' ' < "$W/bedrock_regions.txt")）。"
  fi
  echo
  n=$(jq 'length' "$B")
  if [ "$n" -eq 0 ]; then
    echo "直近 ${DAYS} 日に、Bedrock の管理イベントは見つかりませんでした。トークン課金があるのにイベントがない場合は、データイベントとして記録されている、別のアカウントから呼ばれている、などが考えられます。"
    echo
    return 0
  fi
  jq -r "$JQ_DEFS$JQ_TS"'. as $e | ($e | map(.time | ts) | map(select(. != null))) as $t
    | "取得イベント \($e | length) 件、実行者 \($e | map(.user) | unique | length) 種類、送信元 IP \($e | map(.ip) | unique | length) 種類、初回 \($t | min | tsf) UTC、最終 \($t | max | tsf) UTC、エラー \($e | map(select(.err != null)) | length) 件\n"' "$B"
  echo "**実行者・キー・送信元 IP 別（上位 20）**"
  echo
  echo "| 実行者 | 種別 | キー ID | 送信元 IP | AWS 由来 | User-Agent | イベント | モデル | 件数 | 初回（UTC） | 最終（UTC） | エラー |"
  echo "|---|---|---|---|---|---|---|---|---|---|---|---|"
  jq -r --slurpfile aws "$W/awsip.json" "$JQ_DEFS$JQ_TS"'group_by([.user, .utype, .key, .ip, .ua])
    | map({u:.[0].user, t:.[0].utype, k:(.[0].key // "-"), ip:.[0].ip, ua:(.[0].ua | .[0:60] | uaf | gsub("\\|"; "/")), c:length,
           n:(group_by(.name) | map({n:.[0].name, c:length}) | sort_by(-.c) | .[0:3] | map("\(.n) \(.c)") | join(", ")),
           m:(map(.p.modelId // empty) | group_by(.) | map({m:.[0], c:length}) | sort_by(-.c) | .[0:3] | map("\(.m) \(.c)") | join(", ")),
           f:(map(.time | ts) | min), l:(map(.time | ts) | max), e:(map(select(.err != null)) | length)})
    | sort_by(-.c) | .[0:20][]
    | "| \(.u | who) | \(.t) | \(.k) | \(.ip) | \($aws[0][.ip] // "-") | \(.ua) | \(.n) | \(if .m == "" then "-" else .m end) | \(.c) | \(.f | tsf) | \(.l | tsf) | \(.e) |"' "$B"
  echo
  echo "**モデル別の初回（UTC）**"
  echo
  echo "| モデル | 件数 | 初回（UTC） | 実行者の例 |"
  echo "|---|---|---|---|"
  jq -r "$JQ_DEFS$JQ_TS"'[.[] | select(.p.modelId != null)] | group_by(.p.modelId)
    | map({m:.[0].p.modelId, c:length, f:(map(.time | ts) | min), u:(map(.user) | unique | .[0:3] | join(", "))})
    | sort_by(.f) | .[0:20][] | "| \(.m) | \(.c) | \(.f | tsf) | \(.u) |"' "$B"
  echo
  echo "Bedrock の利用開始が、開発チームの作業として説明できるか（誰が、いつ、どのモデルを使い始めたか）を、アカウントの管理者に確認してください。この表だけでは、正規の利用かどうかは判断できません。"
  echo
}

_report_resources() {
  local W="$WORK_DIR" r a
  echo "## 5. リソースの状況（リージョン別）"
  echo
  echo "数値は件数、N/A は取得不可（権限・エラー）、対象外はそのリージョンにサービスがないものです。"
  echo
  echo "| リージョン | EC2（停止中を含む） | スポット | スポットフリート | ECS（クラスター / 実行中タスク） | RDS | Lambda |"
  echo "|---|---|---|---|---|---|---|"
  while IFS= read -r r; do
    printf '| %s' "$r"
    for a in ec2 spot spotfleet; do printf ' | %s' "$(_cnt "$W/resources/$r.$a.json")"; done
    if _have "$W/resources/$r.ecs.json"; then
      printf ' | %s' "$(jq -r '"\(length) / \([.[].running // 0] | add // 0)"' "$W/resources/$r.ecs.json")"
    else printf ' | N/A'; fi
    for a in rds lambda; do printf ' | %s' "$(_cnt "$W/resources/$r.$a.json")"; done
    echo ' |'
  done < "$W/regions.txt"
  echo
  echo "| リージョン | EKS | Lightsail | SageMaker ノートブック | SageMaker 実行中の学習 | Auto Scaling グループ | EC2 キーペア | 全開放のセキュリティグループ |"
  echo "|---|---|---|---|---|---|---|---|"
  while IFS= read -r r; do
    printf '| %s' "$r"
    for a in eks lightsail smnb smtrain asg keypairs secgroups; do printf ' | %s' "$(_cnt "$W/resources/$r.$a.json")"; done
    echo ' |'
  done < "$W/regions.txt"
  echo
  echo "### 5.1 EC2 インスタンス"
  echo
  echo "GPU 系は、インスタンスタイプが p または g ファミリー（p3、g5 など）のものです。"
  echo
  echo "| リージョン | ID | タイプ | 状態 | 起動日時 | Name タグ | 備考 |"
  echo "|---|---|---|---|---|---|---|"
  while IFS= read -r r; do
    _have "$W/resources/$r.ec2.json" || continue
    jq -r --arg r "$r" "$JQ_DEFS"'.[] | "| \($r) | \(.id) | \(.type) | \(.state) | \(.launch | dtstr) | \(.name | gsub("\\|"; "/")) | \(if (.type | test("^(p|g)[0-9]")) then "GPU 系" else "-" end) |"' "$W/resources/$r.ec2.json"
  done < "$W/regions.txt"
  echo
  echo "### 5.2 ECS クラスター"
  echo
  while IFS= read -r r; do
    _have "$W/resources/$r.ecs.json" || continue
    jq -r --arg r "$r" '.[] | "- \($r): \(.name)（実行中タスク \(.running // "?")、待機中 \(.pending // "?")、サービス \(.services // "?")、コンテナインスタンス \(.instances // "?")）"' "$W/resources/$r.ecs.json"
  done < "$W/regions.txt"
  echo
  echo "### 5.3 その他のリソースの内訳"
  echo
  while IFS= read -r r; do
    for a in eks lightsail smnb smtrain asg spotfleet; do
      _have "$W/resources/$r.$a.json" || continue
      jq -r --arg r "$r" --arg a "$a" '
        if . == null or length == 0 then empty
        else (if $a == "eks" then "EKS: \(join(", "))"
              elif $a == "lightsail" then "Lightsail: \(map("\(.name)（\(.bundle)、\(.state)）") | join(", "))"
              elif $a == "smnb" then "SageMaker ノートブック: \(map("\(.name)（\(.type)、\(.status)）") | join(", "))"
              elif $a == "smtrain" then "SageMaker 実行中の学習ジョブ: \(map(.name) | join(", "))"
              elif $a == "asg" then "Auto Scaling グループ: \(map("\(.name)（希望 \(.desired)、稼働 \(.instances)）") | join(", "))"
              else "スポットフリート: \(map("\(.id)（\(.state)、目標 \(.target)）") | join(", "))" end) | "- \($r) / " + . end' "$W/resources/$r.$a.json"
    done
  done < "$W/regions.txt"
  echo
  echo "**EC2 キーペア（作成日時つき）**"
  echo
  while IFS= read -r r; do
    _have "$W/resources/$r.keypairs.json" || continue
    jq -r --arg r "$r" "$JQ_DEFS"'if length == 0 then empty else "- \($r): \(map("\(.name)（\(.created | dtstr)）") | join(", "))" end' "$W/resources/$r.keypairs.json"
  done < "$W/regions.txt"
  echo
  echo "**0.0.0.0/0 または ::/0 に開いたセキュリティグループ**"
  echo
  while IFS= read -r r; do
    _have "$W/resources/$r.secgroups.json" || continue
    jq -r --arg r "$r" 'if length == 0 then empty else "- \($r): \(map("\(.id)（\(.name)）: \(.open | join(", "))") | join(" / "))" end' "$W/resources/$r.secgroups.json"
  done < "$W/regions.txt"
  echo
  _report_detect
}

# 5.4 GuardDuty、5.5 CloudTrail の証跡
_report_detect() {
  local W="$WORK_DIR" r f na_gd="" na_tr=""
  echo "### 5.4 GuardDuty"
  echo
  echo "| リージョン | 状態 | 未アーカイブの検出結果 | うち重大度 7 以上 | 備考 |"
  echo "|---|---|---|---|---|"
  while IFS= read -r r; do
    f="$W/detect/$r.gd.json"
    if _have "$f"; then
      jq -r --arg r "$r" '"| \($r) | \(if .enabled == true then "有効" elif .enabled == false then (if .detector == null then "未設定" else "無効" end) else "不明" end) | \((.findings // []) | length) | \([(.findings // [])[] | select(.sev >= 7)] | length) | \(if .truncated then "50 件で打ち切り" else "-" end) |"' "$f"
    else
      echo "| $r | N/A | N/A | N/A | 取得不可 |"
    fi
  done < "$W/regions.txt"
  echo
  echo "**検出結果（更新が新しい順、最大 20 件）**"
  echo
  if cat "$W"/detect/*.gd.json 2>/dev/null | jq -s -e '[.[].findings // [] | .[]] | length > 0' >/dev/null 2>&1; then
    echo "| 更新日時（UTC） | 種類 | 重大度 | 回数 | リソース | タイトル |"
    echo "|---|---|---|---|---|---|"
    for r in $(cat "$W/regions.txt"); do
      f="$W/detect/$r.gd.json"
      _have "$f" && jq -c --arg r "$r" '.findings // [] | .[] | . + {region:$r}' "$f"
    done | jq -s -r "$JQ_DEFS"'sort_by(.updated | ts) | reverse | .[0:20][]
      | "| \(.updated | dtstr) | \(.type) | \(.sev) | \(.count) | \(.res)（\(.region)） | \(.title | gsub("\\|"; "/")) |"'
  else
    echo "取得できた範囲に、未アーカイブの検出結果はありません。"
  fi
  echo
  echo "### 5.5 CloudTrail の証跡"
  echo
  while IFS= read -r r; do _have "$W/detect/$r.trails.json" || na_tr="$na_tr $r"; done < "$W/regions.txt"
  if cat "$W"/detect/*.trails.json 2>/dev/null | jq -s -e 'add // [] | length > 0' >/dev/null 2>&1; then
    echo "| 証跡 | home リージョン | 全リージョン | 組織 | S3 バケット | ロギング | 最終配信（UTC） | 配信エラー | 停止日時（UTC） |"
    echo "|---|---|---|---|---|---|---|---|---|"
    for r in $(cat "$W/regions.txt"); do
      f="$W/detect/$r.trails.json"
      _have "$f" && jq -c --arg r "$r" '.[] | . + {home:$r}' "$f"
    done | jq -s -r "$JQ_DEFS"'.[] | "| \(.name) | \(.home) | \(if .multi then "はい" else "いいえ" end) | \(if .org then "はい" else "いいえ" end) | \(.s3) | \(if .logging == true then "ロギング中" elif .logging == false then "停止中" else "不明" end) | \(.lastDelivery | dtstr) | \(.deliveryError // "-") | \(.stopTime | dtstr) |"'
  else
    echo "取得できた範囲に、このアカウントの証跡はありません。証跡がなくても、管理イベントは直近 90 日分をイベント履歴から検索できます。90 日より前のイベントと、データイベントは追えません。"
  fi
  if [ -n "$na_tr" ]; then
    echo
    echo "証跡の情報を取得できなかったリージョン:${na_tr}"
  fi
  echo
}

_report_cost() {
  local W="$WORK_DIR"
  echo "## 6. コストの推移（直近 14 日、UnblendedCost、USD）"
  echo
  echo "Cost Explorer の数値は、反映に 24 時間程度の遅延があります。直近の数時間に起きた変化は反映されていない場合があります。"
  echo
  if _have "$W/cost/region.json"; then
    echo "### 6.1 日次合計"
    echo
    echo "| 日付 | 金額 | 備考 |"
    echo "|---|---|---|"
    jq -r --arg today "$TODAY" '.ResultsByTime[]
      | {d:.TimePeriod.Start, v:([.Groups[]?.Metrics.UnblendedCost.Amount | tonumber] | add // 0)}
      | "| \(.d) | \(.v * 100 | round / 100) | \(if .d >= $today then "当日（集計途中）" else "" end) |"' "$W/cost/region.json"
    echo
    echo "### 6.2 リージョン別（期間合計、上位 10）"
    echo
    echo "| リージョン | 金額 |"
    echo "|---|---|"
    jq -r '[.ResultsByTime[].Groups[]?] | group_by(.Keys[0]) | map({k:.[0].Keys[0], v:(map(.Metrics.UnblendedCost.Amount | tonumber) | add)})
      | sort_by(-.v) | .[0:10][] | "| \(.k) | \(.v * 100 | round / 100) |"' "$W/cost/region.json"
    echo
  else
    echo "取得できませんでした（8 章を参照）。"
    echo
  fi
  if _have "$W/cost/service.json"; then
    echo "### 6.3 サービス別（期間合計、上位 10）"
    echo
    echo "| サービス | 金額 |"
    echo "|---|---|"
    jq -r '[.ResultsByTime[].Groups[]?] | group_by(.Keys[0]) | map({k:.[0].Keys[0], v:(map(.Metrics.UnblendedCost.Amount | tonumber) | add)})
      | sort_by(-.v) | .[0:10][] | "| \(.k) | \(.v * 100 | round / 100) |"' "$W/cost/service.json"
    echo
  fi
  if _have "$W/cost/usage.json"; then
    echo "### 6.4 使用タイプ別（直近 7 日と、その前 7 日の比較。増加額の大きい上位 10）"
    echo
    echo "GPU 系やリージョン外のインスタンスタイプ、データ転送、Bedrock・Marketplace のトークン課金の急増を確認するための表です。集計途中の当日分は含めません。"
    if [ -s "$W/bedrock_usage.tsv" ]; then
      echo
      echo "**Bedrock・Marketplace のトークン課金に該当する使用タイプが現れています（4.7 章）。**"
    fi
    echo
    echo "| 使用タイプ | その前 7 日（USD） | 直近 7 日（USD） | 増減（USD） |"
    echo "|---|---|---|---|"
    jq -r --arg today "$TODAY" '
      def r: (. * 100 | round / 100);
      ([.ResultsByTime[] | select(.TimePeriod.Start < $today) | .TimePeriod.Start] | sort) as $days
      | ($days[-7:]) as $a | ($days[-14:-7]) as $b
      | [.ResultsByTime[] | .TimePeriod.Start as $d | .Groups[]? | {k:.Keys[0], d:$d, v:(.Metrics.UnblendedCost.Amount | tonumber)}]
      | group_by(.k)
      | map({k:.[0].k,
             a:(map(select(.d as $x | ($a | index($x)) != null) | .v) | add // 0),
             b:(map(select(.d as $x | ($b | index($x)) != null) | .v) | add // 0)})
      | sort_by(-(.a - .b)) | .[0:10][]
      | "| \(.k) | \(.b | r) | \(.a | r) | \((.a - .b) | r) |"' "$W/cost/usage.json"
    echo
  fi
}

_report_ips() {
  local IPS="$WORK_DIR/ipsrc.json" kn="$KNOWN_IPS_FILE" trunc_regions
  trunc_regions=$(awk -F'\t' '$3 == "lookup:recent" && $4 == "TRUNCATED" {printf "%s%s", s, $2; s=", "}' "$WORK_DIR/status.tsv")
  echo "## 7. 送信元 IP の集計"
  echo
  echo "対象は、4 章で検索したイベント、4.5 章のキー起点の追跡で取得したイベント、各リージョンの直近 7 日のイベントのサンプル（最新 1000 件まで）です。"
  echo "サンプルは全イベントを網羅しません。キー単位の網羅的な集計は 4.5 章を参照してください。"
  if [ -n "$trunc_regions" ]; then
    echo
    echo "直近イベントのサンプルが 1000 件で打ち切られたリージョン（実際にはさらに多くのイベントがあり、数時間分しか見えていない可能性があります）: ${trunc_regions}"
  fi
  echo
  if [ -n "$kn" ] && [ -f "$kn" ]; then
    echo "既知 IP ファイル: \`$kn\`（一致しない IP に「要確認」を付けています）"
    echo
    echo "| 実行者 | 送信元 IP | 件数 | 初回（UTC） | 最終（UTC） | AWS 由来 | 既知 IP |"
    echo "|---|---|---|---|---|---|---|"
    jq -r --rawfile k "$kn" --slurpfile aws "$WORK_DIR/awsip.json" "$JQ_DEFS"'($k | split("\n") | map(gsub("\\s";"")) | map(select(length > 0))) as $known
      | [.[] | select(.ip != null and (.ip | (endswith(".amazonaws.com") or . == "AWS Internal") | not))]
      | group_by([.user, .ip]) | map({u:.[0].user, ip:.[0].ip, c:length, first:(map(.time | ts) | min), last:(map(.time | ts) | max)})
      | sort_by(-.c) | .[0:40][]
      | "| \(.u) | \(.ip) | \(.c) | \(.first | floor | todate | sub("T";" ") | sub("Z";"")) | \(.last | floor | todate | sub("T";" ") | sub("Z";"")) | \($aws[0][.ip] // "-") | \(if (.ip as $i | $known | index($i)) then "既知" else "要確認" end) |"' "$IPS"
  else
    echo "既知 IP は指定されていません。組織の拠点・VPN の IP と照合してください。"
    echo
    echo "| 実行者 | 送信元 IP | 件数 | 初回（UTC） | 最終（UTC） | AWS 由来 |"
    echo "|---|---|---|---|---|---|"
    jq -r --slurpfile aws "$WORK_DIR/awsip.json" "$JQ_DEFS"'[.[] | select(.ip != null and (.ip | (endswith(".amazonaws.com") or . == "AWS Internal") | not))]
      | group_by([.user, .ip]) | map({u:.[0].user, ip:.[0].ip, c:length, first:(map(.time | ts) | min), last:(map(.time | ts) | max)})
      | sort_by(-.c) | .[0:40][]
      | "| \(.u) | \(.ip) | \(.c) | \(.first | floor | todate | sub("T";" ") | sub("Z";"")) | \(.last | floor | todate | sub("T";" ") | sub("Z";"")) | \($aws[0][.ip] // "-") |"' "$IPS"
  fi
  if [ "$(cat "$WORK_DIR/awsip.status" 2>/dev/null)" = OK ]; then
    echo
    echo "「AWS 由来」は、AWS が公開しているアドレス範囲（ip-ranges.json、IPv4 のみ）との照合結果で、「リージョン / サービス」を示します。AWS 上の NAT・踏み台・VPN などの出口を見分けるための印で、組織の正規の出口かどうかは別に確認が必要です。「【自アカウント】」は、このアカウントの ENI・Elastic IP の公開 IP と一致したもの（調査時点の割り当て）で、AWS のアドレスであっても、他人の EC2 ではなく、このアカウント自身の資源です。過去に割り当てられて解放された IP は一致しません。IPv6 は照合していません。"
  else
    echo
    echo "AWS のアドレス範囲（ip-ranges.json）を取得できなかったため、「AWS 由来」は照合していません（すべて「-」）。"
  fi
  echo
  echo "AWS サービス由来（送信元が \`*.amazonaws.com\` または \`AWS Internal\`）のイベントは上表から除外しています。"
  echo
}

_report_coverage() {
  local W="$WORK_DIR"
  echo "## 8. 確認できなかった範囲"
  echo
  echo "### 8.1 取得に失敗・不完全だった項目"
  echo
  if awk -F'\t' '$4 != "OK"' "$W/status.tsv" | grep -q .; then
    if awk -F'\t' '$4 != "OK" && $4 != "TRUNCATED" && $4 != "SAMPLED"' "$W/status.tsv" | grep -q .; then
      echo "同じ理由の失敗は 1 行にまとめています。個々の呼び出しは \`status.tsv\` にあります。"
      echo
      echo "| 収集項目 | 状態 | 件数 | リージョン | API の例 | メッセージ（要約） |"
      echo "|---|---|---|---|---|---|"
      jq -R -s -r '
        split("\n") | map(select(length > 0) | split("\t")
          | {c:.[0], r:.[1], a:(.[2] | sub("[=:].*"; "")), s:.[3],
             m:((.[4] // "") | gsub("arn:[^ ]+"; "<ARN>") | gsub("(AKIA|ASIA)[A-Z0-9]{16}"; "<キー>")
                | sub("^ *aws: \\[ERROR\\]: "; "") | sub("^ *An error occurred "; "") | .[0:160])})
        | map(select(.s != "OK" and .s != "TRUNCATED" and .s != "SAMPLED"))
        | group_by([.c, .s, .m])
        | map({c:.[0].c, s:.[0].s, m:.[0].m, n:length, r:(map(.r) | unique), a:(map(.a) | unique)})
        | sort_by([.s, .c])[]
        | "| \(.c) | \(.s) | \(.n) | \(.r | if length > 6 then (.[0:6] | join(", ")) + " ほか \(length - 6)" else join(", ") end) | \(.a | if length > 3 then (.[0:3] | join(", ")) + " ほか" else join(", ") end) | \(.m | gsub("\\|"; "/")) |"' "$W/status.tsv"
      echo
    else
      echo "取得に失敗した項目はありませんでした。"
      echo
    fi
    if awk -F'\t' '$4 == "TRUNCATED" || $4 == "SAMPLED"' "$W/status.tsv" | grep -q .; then
      echo "**件数上限による打ち切りと補完**"
      echo
      echo "| 収集項目 | リージョン | API | 状態 | メッセージ |"
      echo "|---|---|---|---|---|"
      awk -F'\t' '$4 == "TRUNCATED" || $4 == "SAMPLED" {printf "| %s | %s | %s | %s | %s |\n", $1, $2, $3, $4, $5}' "$W/status.tsv" | sort -u
      echo
    fi
    echo "状態の意味: DENIED=権限不足（SCP や権限境界による拒否を含む）、EXPIRED=認証切れ（再試行後も失敗）、THROTTLED=スロットリング、ERROR=その他、TRUNCATED=件数上限で打ち切り、SAMPLED=打ち切りのため、古い期間を窓に区切って一部だけ補完"
  else
    echo "取得に失敗した項目はありませんでした。"
  fi
  echo
  echo "### 8.2 調査方法に由来する制約"
  echo
  echo "- CloudTrail の検索は管理イベントのみで、最大 90 日です。データイベントは対象外です。"
  echo "- CloudTrail のイベント履歴（lookup-events）は、証跡の有無に関係なく、管理イベントを直近 90 日分記録しています。証跡がない場合に追えなくなるのは、90 日より前のイベントとデータイベントです。"
  echo "- IAM のグローバルイベントは us-east-1 の記録を参照しています。"
  echo "- この調査ツール自身による API 呼び出し（User-Agent に \`app/aws-credential-exposure-triage\` を含むもの。以前の実行を含む）${SELF_EXCLUDED:-0} 件は、集計から除外しています。"
  echo "- 90 日より前に作成された Lambda などのリソースは、一覧 API が取得不可の場合、CloudTrail では把握できません。"
  echo "- 有効なリージョンのみを対象にしています。未オプトインのリージョンは除外しています。"
  echo "- キー起点の追跡は、キーとリージョンの組み合わせごとに ${KEY_MAX_EVENTS:-1000} 件で打ち切ります。打ち切りがあった場合は、それより古い期間を ${KEY_WINDOW_DAYS:-10} 日ごとの窓（最大 ${KEY_WINDOW_MAX:-9} 窓）に区切り、窓ごとに ${KEY_WINDOW_EVENTS:-200} 件までを補完しますが、全イベントは網羅しません（8.1 の TRUNCATED と SAMPLED を参照）。"
  echo "- 派生キーが他アカウントのロールへの AssumeRole で発行されたものである場合、その後の操作は相手側アカウントの CloudTrail に記録されるため、ここでは追跡できません。"
  echo "- キー起点の追跡で見つかる派生キー（一時認証キー）は、${DERIVED_CAP:-20} 本までを 1 段階だけ追跡しています（半数は発行元 IP が稀なものを優先、残りは新しい順）。"
  echo "- Cost Explorer は反映に 24 時間程度の遅延があります。"
  echo "- 認証情報の流出元や、第三者のアクセスが実際にあったかどうかは、このレポートだけでは断定できません。"
  echo
  echo "### 8.3 対象外としたリージョン"
  echo
  if _have "$W/regions_scp.txt"; then
    echo "**SCP で拒否されたリージョン**（事前の確認で、SCP による明示的な拒否を受けたため調査していません。同じ SCP の対象となる主体は、これらのリージョンを使えません）"
    echo
    sed 's/^/- /' "$W/regions_scp.txt"
    echo
  fi
  if _have "$W/regions_excluded.txt"; then
    echo "**未オプトインのリージョン**（このアカウントで有効になっていないため調査していません）"
    echo
    sed 's/^/- /' "$W/regions_excluded.txt"
  elif ! _have "$W/regions_scp.txt"; then
    echo "なし（またはリージョン一覧が取得できず、既定の 17 リージョンを使用）"
  fi
  echo
}

_report_questions() {
  cat <<'EOF'
## 9. アカウントの管理者への確認事項（定型）

1. 3.2 のアクセスキーは、すべて管理者が把握しており、現在も用途がありますか。使用していないキーはありますか。
2. 3.1 のユーザーに、退職者や用途不明のものはありますか。
3. 4.5 と 7 章の送信元 IP は、組織の拠点・VPN・クラウドサービスのものですか。
4. 5 章のリソース（特に EC2、ECS、Lambda、SageMaker）に、見覚えのないものはありますか。
5. 4 章のイベント（IAM 変更、リソース作成、防御機能の変更、一時認証の発行）に、組織の作業として説明できないものはありますか。
6. アクセスキーを、ソースコード、公開リポジトリ、共有ドライブ、チャットなどに記載した覚えはありますか。
7. ルートユーザーのパスワード変更と MFA 設定は完了していますか。AWS サポートケースへの返信（Step 1〜3 の完了報告）は、ルートまたは管理者権限で実施できますか。
8. 3.4 の権限（特に AdministratorAccess）は、各ユーザーの用途に見合っていますか。隔離ポリシーを管理者側で外していませんか。
9. 3.5 の外部アカウント・外部 IdP を信頼するロールは、管理者が把握している連携先ですか。
10. （コストに Bedrock・Marketplace のトークン課金がある場合）直近 1〜2 週間に、Bedrock（他社製モデルを含む）の利用を始めましたか。誰が、どのリージョンで、何の目的で使っていますか。4.7 章の実行者とキーに心当たりはありますか。
11. （GetFederationToken が見つかった場合）4.5.1 章のフェデレーショントークンの発行と、コンソールへのログインに心当たりはありますか。ヘッドレスブラウザの User-Agent や、AWS 以外の複数の IP からのログインは、組織の作業として説明できますか。
12. 3.1 のサービス固有の認証情報（Bedrock の API キーなど）は、管理者が把握しており、現在も用途がありますか。コードやチャットなどに記載した覚えはありますか。

EOF
}

_report_appendix() {
  local W="$WORK_DIR"
  echo "## 10. 付録: 実行ログの要約"
  echo
  echo "- API 呼び出し総数: $(wc -l < "$W/calls.log" | tr -d ' ')（詳細は \`execution.log\`）"
  echo "- 失敗した呼び出し: $(awk -F'\t' '$4 != "OK"' "$W/calls.log" | wc -l | tr -d ' ')"
  echo
}
