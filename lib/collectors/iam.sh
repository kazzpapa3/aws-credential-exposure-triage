#!/usr/bin/env bash
# shellcheck shell=bash
# IAM: アカウントサマリー、ユーザー（キー・MFA・ログインプロファイル・ポリシー・グループ）、
#      グループのポリシー、ロール（信頼ポリシーを含む）、認証情報レポート（生成済みの場合のみ）
#
# users.ndjson の追加項目:
#   Attached: [{n: ポリシー名, a: ARN}] / null（取得不可）、Inline: [ポリシー名] / null、Groups: [グループ名] / null
#   ServiceCreds: [{svc, status, created, id, expires}] / null（サービス固有の認証情報。Bedrock の API キーなど）

collect_iam() {
  local d="$WORK_DIR/iam" u kf mf lf kid lu keys_tmp mfa login ujson af nf gf sf ap inl grp g sc
  mkdir -p "$d"
  : > "$d/users.ndjson"
  : > "$d/groups.ndjson"

  aws_call summary "$d/summary.json" iam get-account-summary
  aws_call roles "$d/roles.json" iam list-roles
  _iam_credreport "$d"
  aws_call users "$d/users.raw.json" iam list-users || return 0

  jq -r '.Users[].UserName' "$d/users.raw.json" > "$d/.usernames"
  kf="$d/.keys.json"; mf="$d/.mfa.json"; lf="$d/.login.json"; lu="$d/.lastused.json"
  af="$d/.att.json"; nf="$d/.inl.json"; gf="$d/.grp.json"; sf="$d/.svc.json"
  keys_tmp="$d/.keys.ndjson"

  while IFS= read -r u; do
    [ -n "$u" ] || continue
    : > "$keys_tmp"

    # アクセスキーと最終使用
    if aws_call "keys:$u" "$kf" iam list-access-keys --user-name "$u"; then
      jq -r '.AccessKeyMetadata[]?.AccessKeyId' "$kf" > "$d/.kids"
      while IFS= read -r kid; do
        [ -n "$kid" ] || continue
        if ! aws_call "keylast:$kid" "$lu" iam get-access-key-last-used --access-key-id "$kid"; then
          echo '{"AccessKeyLastUsed":{}}' > "$lu"
        fi
        jq -c -n --slurpfile k "$kf" --slurpfile l "$lu" --arg id "$kid" '
          ($k[0].AccessKeyMetadata[] | select(.AccessKeyId == $id))
          + {LastUsedDate: $l[0].AccessKeyLastUsed.LastUsedDate,
             ServiceName:  $l[0].AccessKeyLastUsed.ServiceName,
             Region:       $l[0].AccessKeyLastUsed.Region}' >> "$keys_tmp"
      done < "$d/.kids"
    fi

    # MFA
    mfa=null
    if aws_call "mfa:$u" "$mf" iam list-mfa-devices --user-name "$u"; then
      mfa=$(jq '.MFADevices | length' "$mf")
    fi

    # ログインプロファイル（コンソールパスワードの有無）
    login=null
    if aws_call "login:$u" "$lf" iam get-login-profile --user-name "$u"; then
      login=true
    elif [ "$AWS_CALL_STATUS" = NOTFOUND ]; then
      login=false
    fi

    # 権限: アタッチ済みポリシー、インラインポリシー、所属グループ
    ap=null; inl=null; grp=null
    if aws_call "userpol:$u" "$af" iam list-attached-user-policies --user-name "$u"; then
      ap=$(jq -c '[.AttachedPolicies[] | {n:.PolicyName, a:.PolicyArn}]' "$af")
    fi
    if aws_call "userinline:$u" "$nf" iam list-user-policies --user-name "$u"; then
      inl=$(jq -c '.PolicyNames' "$nf")
    fi
    if aws_call "usergroups:$u" "$gf" iam list-groups-for-user --user-name "$u"; then
      grp=$(jq -c '[.Groups[].GroupName]' "$gf")
    fi

    # サービス固有の認証情報（Bedrock の長期 API キーなど）。アクセスキーとは別の認証情報で、
    # パスワードやアクセスキーの最終使用日時には利用が反映されない
    sc=null
    if aws_call "svccred:$u" "$sf" iam list-service-specific-credentials --user-name "$u"; then
      sc=$(jq -c '[.ServiceSpecificCredentials[]? | {svc:(.ServiceName // "-"), status:(.Status // "-"), created:(.CreateDate // null),
                   id:(.ServiceSpecificCredentialId // "-"), expires:(.ExpirationDate // null)}]' "$sf")
    fi

    ujson=$(jq -c --arg n "$u" '.Users[] | select(.UserName == $n)' "$d/users.raw.json")
    jq -c -n --argjson u "$ujson" --slurpfile keys "$keys_tmp" --argjson mfa "$mfa" --argjson login "$login" \
      --argjson ap "$ap" --argjson inl "$inl" --argjson grp "$grp" --argjson sc "$sc" \
      '$u + {HasLoginProfile: $login, MfaCount: $mfa, Keys: $keys, Attached: $ap, Inline: $inl, Groups: $grp, ServiceCreds: $sc}' >> "$d/users.ndjson"
  done < "$d/.usernames"

  # 所属ユーザーがいるグループのポリシー
  jq -r '.Groups[]?' "$d/users.ndjson" | sort -u > "$d/.groupnames"
  while IFS= read -r g; do
    [ -n "$g" ] || continue
    ap=null; inl=null
    if aws_call "grouppol:$g" "$af" iam list-attached-group-policies --group-name "$g"; then
      ap=$(jq -c '[.AttachedPolicies[] | {n:.PolicyName, a:.PolicyArn}]' "$af")
    fi
    if aws_call "groupinline:$g" "$nf" iam list-group-policies --group-name "$g"; then
      inl=$(jq -c '.PolicyNames' "$nf")
    fi
    jq -c -n --arg g "$g" --argjson ap "$ap" --argjson inl "$inl" '{GroupName:$g, Attached:$ap, Inline:$inl}' >> "$d/groups.ndjson"
  done < "$d/.groupnames"

  rm -f "$kf" "$mf" "$lf" "$lu" "$af" "$nf" "$gf" "$sf" "$keys_tmp" "$d/.kids" "$d/.usernames" "$d/.groupnames"
}

# 認証情報レポートは「すでに生成済みのものを取得できた場合のみ」使う（generate は実行しない）。
# ルートユーザー行から、パスワード最終使用日時とアクセスキーの有無だけを credreport.json に残す。
_iam_credreport() {
  local d="$1" raw b64 csv row
  raw="$d/.cr.json"; b64="$d/.cr.b64"; csv="$d/.cr.csv"
  if aws_call credreport "$raw" iam get-credential-report; then
    jq -r '.Content' "$raw" > "$b64"
    base64 -d < "$b64" > "$csv" 2>/dev/null || base64 -D < "$b64" > "$csv" 2>/dev/null
    row=$(awk -F, '$1 == "<root_account>" {print $5 "," $9 "," $14}' "$csv" | head -n 1)
    if [ -n "$row" ]; then
      jq -c -n --argjson gen "$(jq '.GeneratedTime' "$raw")" --arg row "$row" \
        '($row | split(",")) as $f
         | {generated:$gen, root_password_last_used:$f[0], root_key1_active:($f[1] == "true"), root_key2_active:($f[2] == "true")}' \
        > "$d/credreport.json"
    fi
  fi
  rm -f "$raw" "$b64" "$csv"
}
