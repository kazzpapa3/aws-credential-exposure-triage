#!/usr/bin/env bash
# shellcheck shell=bash
# リソース棚卸し（リージョンごと）:
#   EC2 / スポット / スポットフリート / ECS（クラスターごとのタスク数）/ EKS / RDS / Lambda /
#   Lightsail / SageMaker / Auto Scaling / EC2 キーペア / 全開放（0.0.0.0/0, ::/0）のセキュリティグループ
# 取得できなかった API はファイルを作らない（レポートで「取得不可」と表示する）。
# Lightsail が使えないリージョンは、内容が null のファイルを作る（レポートで「対象外」と表示する）。

LIGHTSAIL_REGIONS=" us-east-1 us-east-2 us-west-2 ap-south-1 ap-northeast-1 ap-northeast-2 ap-southeast-1 ap-southeast-2 ca-central-1 eu-central-1 eu-west-1 eu-west-2 eu-west-3 eu-north-1 "

collect_resources() {
  local region="$1" d="$WORK_DIR/resources" tmp tmp2 arns ecs_ok
  mkdir -p "$d"
  tmp="$WORK_DIR/.res.$$.$RANDOM.json"
  tmp2="$WORK_DIR/.res2.$$.$RANDOM.json"

  if aws_call ec2 "$tmp" ec2 describe-instances --region "$region" \
      --filters "Name=instance-state-name,Values=pending,running,stopping,stopped"; then
    jq '[.Reservations[].Instances[]
         | {id:.InstanceId, type:.InstanceType, state:.State.Name, launch:.LaunchTime,
            name:(((.Tags // []) | map(select(.Key == "Name")) | .[0].Value) // "-")}]' \
      "$tmp" > "$d/$region.ec2.json"
  fi

  if aws_call spot "$tmp" ec2 describe-spot-instance-requests --region "$region" \
      --filters "Name=state,Values=open,active"; then
    jq '[.SpotInstanceRequests[] | {id:.SpotInstanceRequestId, state:.State}]' "$tmp" > "$d/$region.spot.json"
  fi

  if aws_call spotfleet "$tmp" ec2 describe-spot-fleet-requests --region "$region"; then
    jq '[.SpotFleetRequestConfigs[]
         | select(.SpotFleetRequestState | IN("submitted","active","modifying"))
         | {id:.SpotFleetRequestId, state:.SpotFleetRequestState, target:.SpotFleetRequestConfig.TargetCapacity}]' \
      "$tmp" > "$d/$region.spotfleet.json"
  fi

  if aws_call keypairs "$tmp" ec2 describe-key-pairs --region "$region"; then
    jq '[.KeyPairs[] | {name:.KeyName, created:.CreateTime}]' "$tmp" > "$d/$region.keypairs.json"
  fi

  if aws_call secgroups "$tmp" ec2 describe-security-groups --region "$region"; then
    jq '[.SecurityGroups[]
         | . as $g
         | [.IpPermissions[]?
            | select((any(.IpRanges[]?; .CidrIp == "0.0.0.0/0")) or (any(.Ipv6Ranges[]?; .CidrIpv6 == "::/0")))
            | (if .IpProtocol == "-1" then "全ポート"
               else "\(.IpProtocol)/\(if .FromPort == .ToPort then (.FromPort | tostring) else "\(.FromPort)-\(.ToPort)" end)" end)] as $open
         | select(($open | length) > 0)
         | {id:$g.GroupId, name:$g.GroupName, open:($open | unique)}]' "$tmp" > "$d/$region.secgroups.json"
  fi

  if aws_call ecs "$tmp" ecs list-clusters --region "$region"; then
    # describe-clusters は 1 回 100 件までのため、100 件ずつに分けて取得する
    jq -r '.clusterArns | if length == 0 then empty else . as $a | range(0; length; 100) | $a[.:(. + 100)] | join(" ") end' "$tmp" > "$d/.ecs.chunks.$region"
    echo '[]' > "$d/$region.ecs.json"
    ecs_ok=1
    while IFS= read -r arns; do
      [ -n "$arns" ] || continue
      # shellcheck disable=SC2086  # ARN は空白を含まないため、意図的に分割する
      if aws_call ecs-describe "$tmp2" ecs describe-clusters --region "$region" --clusters $arns; then
        jq -c --slurpfile prev "$d/$region.ecs.json" '$prev[0] + [.clusters[] | {name:.clusterName, running:.runningTasksCount, pending:.pendingTasksCount,
            services:.activeServicesCount, instances:.registeredContainerInstancesCount}]' "$tmp2" > "$d/.ecs.new.$region" \
          && mv "$d/.ecs.new.$region" "$d/$region.ecs.json"
      else
        ecs_ok=0
      fi
    done < "$d/.ecs.chunks.$region"
    if [ "$ecs_ok" -eq 0 ]; then
      # 詳細を取得できなかった分は、名前だけを残す（タスク数は不明）
      jq '[.clusterArns[] | {name:(sub(".*/"; "")), running:null, pending:null, services:null, instances:null}]' "$tmp" > "$d/$region.ecs.json"
    fi
    rm -f "$d/.ecs.chunks.$region"
  fi

  if aws_call eks "$tmp" eks list-clusters --region "$region"; then
    jq '[.clusters[]]' "$tmp" > "$d/$region.eks.json"
  fi

  if aws_call rds "$tmp" rds describe-db-instances --region "$region"; then
    jq '[.DBInstances[] | {id:.DBInstanceIdentifier, class:.DBInstanceClass, engine:.Engine, status:.DBInstanceStatus}]' \
      "$tmp" > "$d/$region.rds.json"
  fi

  if aws_call lambda "$tmp" lambda list-functions --region "$region"; then
    jq '[.Functions[] | {name:.FunctionName, runtime:.Runtime, modified:.LastModified}]' "$tmp" > "$d/$region.lambda.json"
  fi

  case "$LIGHTSAIL_REGIONS" in
    *" $region "*)
      if aws_call lightsail "$tmp" lightsail get-instances --region "$region"; then
        jq '[.instances[] | {name:.name, bundle:.bundleId, state:.state.name, created:.createdAt}]' "$tmp" > "$d/$region.lightsail.json"
      fi ;;
    *) echo 'null' > "$d/$region.lightsail.json" ;;
  esac

  if aws_call sagemaker-nb "$tmp" sagemaker list-notebook-instances --region "$region"; then
    jq '[.NotebookInstances[] | {name:.NotebookInstanceName, type:.InstanceType, status:.NotebookInstanceStatus}]' "$tmp" > "$d/$region.smnb.json"
  fi
  if aws_call sagemaker-train "$tmp" sagemaker list-training-jobs --region "$region" --status-equals InProgress; then
    jq '[.TrainingJobSummaries[] | {name:.TrainingJobName, created:.CreationTime}]' "$tmp" > "$d/$region.smtrain.json"
  fi

  if aws_call asg "$tmp" autoscaling describe-auto-scaling-groups --region "$region"; then
    jq '[.AutoScalingGroups[] | {name:.AutoScalingGroupName, min:.MinSize, max:.MaxSize, desired:.DesiredCapacity, instances:(.Instances | length)}]' \
      "$tmp" > "$d/$region.asg.json"
  fi

  # このアカウント自身の公開 IP（ENI の関連付け、Elastic IP）。送信元 IP が自アカウントの資源か（他人の EC2 ではないか）を、
  # 「AWS 由来」とは別に示すために使う。取得時点の割り当てのみで、過去に割り当てられ解放された IP は含まれない。
  if aws_call enis "$tmp" ec2 describe-network-interfaces --region "$region"; then
    jq '[.NetworkInterfaces[] | select(.Association.PublicIp != null)
         | {ip:.Association.PublicIp, kind:(.InterfaceType // "interface"), desc:((.Description // "") | .[0:60]), id:.NetworkInterfaceId}]' \
      "$tmp" > "$d/$region.enis.json"
  fi
  if aws_call eips "$tmp" ec2 describe-addresses --region "$region"; then
    jq '[.Addresses[] | {ip:.PublicIp, kind:"elastic-ip", desc:(.AllocationId // ""), id:(.InstanceId // .NetworkInterfaceId // "-")}]' \
      "$tmp" > "$d/$region.eips.json"
  fi

  rm -f "$tmp" "$tmp2"
}
