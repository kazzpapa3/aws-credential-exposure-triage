#!/usr/bin/env bash
# shellcheck shell=bash
# 送信元 IP が AWS の公開アドレス範囲（ip-ranges.json）に含まれるかの照合。
# 「日本国内の IP」などの印象に頼らず、AWS 上の出口（NAT・踏み台・VPN など）かどうかを機械的に示すために使う。
#  - https://ip-ranges.amazonaws.com/ip-ranges.json を取得できた場合のみ照合する（取得できなければ「未照合」と表示）。
#  - IPv4 のみ照合する（IPv6 は照合しない）。
#  - 結果は $WORK_DIR/awsip.json（{"IP": "リージョン / サービス"}）と $WORK_DIR/awsip.status（OK / FAIL）に書く。
#  - 一致は「AWS のアドレスである」ことを示すだけで、組織の正規の出口かどうかは別に確認が必要。

AWSIP_URL="${AWSIP_URL:-https://ip-ranges.amazonaws.com/ip-ranges.json}"

# awsip_annotate IPFILE(1 行 1 IP)
awsip_annotate() {
  local ipfile="$1" W="$WORK_DIR"
  echo '{}' > "$W/awsip.json"; echo FAIL > "$W/awsip.status"
  command -v curl >/dev/null 2>&1 || return 0
  # 認証情報（AWS_*）を送らないよう、公開 URL への取得は環境変数を渡さずに行う
  env -u AWS_ACCESS_KEY_ID -u AWS_SECRET_ACCESS_KEY -u AWS_SESSION_TOKEN \
    curl -fsS --max-time 30 -o "$W/ip-ranges.json" "$AWSIP_URL" 2>/dev/null || return 0
  jq -r '.prefixes[] | [.ip_prefix, .region, .service] | @tsv' "$W/ip-ranges.json" > "$W/ip-ranges.tsv" 2>/dev/null || return 0
  [ -s "$W/ip-ranges.tsv" ] || return 0
  awk -F'\t' '
    function toint(ip,   a) { split(ip, a, "."); return ((a[1] * 256 + a[2]) * 256 + a[3]) * 256 + a[4] }
    NR == FNR {
      split($1, p, "/"); len = p[2] + 0; size = 2 ^ (32 - len); st = int(toint(p[1]) / size) * size
      n++; S[n] = st; E[n] = st + size - 1; L[n] = len; R[n] = $2; V[n] = $3; next
    }
    $0 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ {
      v = toint($0); best = -1
      for (i = 1; i <= n; i++) if (v >= S[i] && v <= E[i] && L[i] > best) best = L[i]
      if (best < 0) next
      delete seen; svc = ""; reg = ""
      for (i = 1; i <= n; i++) if (L[i] == best && v >= S[i] && v <= E[i] && !(V[i] in seen)) { seen[V[i]] = 1; svc = svc (svc == "" ? "" : ",") V[i]; reg = R[i] }
      print $0 "\t" reg " / " svc
    }' "$W/ip-ranges.tsv" "$ipfile" > "$W/awsip.tsv"
  jq -R -s 'split("\n") | map(select(length > 0) | split("\t")) | map({(.[0]): .[1]}) | add // {}' "$W/awsip.tsv" > "$W/awsip.json"
  echo OK > "$W/awsip.status"
}
