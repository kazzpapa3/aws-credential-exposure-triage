#!/usr/bin/env bash
# shellcheck shell=bash
# CloudTrail の証跡とロギング状態（そのリージョンを home とする証跡のみ）。
# 出力: $WORK_DIR/detect/<region>.trails.json  [{name, multi, org, s3, logging, lastDelivery, deliveryError, stopTime}]
# 他アカウントの組織証跡は状態を取得せず、org=true・logging=null とする。

collect_trails() {
  local region="$1" d="$WORK_DIR/detect" t1 t2 line arn name own out="[]"
  mkdir -p "$d"
  t1="$WORK_DIR/.tr1.$$.$RANDOM.json"; t2="$WORK_DIR/.tr2.$$.$RANDOM.json"
  if ! aws_call trails "$t1" cloudtrail describe-trails --region "$region" --include-shadow-trails; then
    rm -f "$t1" "$t2"; return 0
  fi
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    arn=$(printf '%s' "$line" | jq -r '.arn')
    name=$(printf '%s' "$line" | jq -r '.name')
    own=$(printf '%s' "$arn" | awk -F: '{print $5}')
    if [ "$own" = "$ACCOUNT_ID" ] && aws_call "trailstatus:$name" "$t2" cloudtrail get-trail-status --region "$region" --name "$arn"; then
      line=$(printf '%s' "$line" | jq -c --slurpfile s "$t2" \
        '. + {logging:$s[0].IsLogging, lastDelivery:$s[0].LatestDeliveryTime, deliveryError:$s[0].LatestDeliveryError, stopTime:$s[0].StopLoggingTime}')
    else
      line=$(printf '%s' "$line" | jq -c '. + {logging:null, lastDelivery:null, deliveryError:null, stopTime:null}')
    fi
    out=$(printf '%s' "$out" | jq -c --argjson l "$line" '. + [$l]')
  done < <(jq -c --arg r "$region" '.trailList[] | select(.HomeRegion == $r)
            | {name:.Name, arn:.TrailARN, multi:(.IsMultiRegionTrail // false), org:(.IsOrganizationTrail // false), s3:(.S3BucketName // "-")}' "$t1")
  printf '%s\n' "$out" > "$d/$region.trails.json"
  rm -f "$t1" "$t2"
}
