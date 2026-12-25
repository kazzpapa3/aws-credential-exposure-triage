#!/usr/bin/env bash
# 並列実行される 1 タスク。使い方: task.sh <collector> <region>
# 必要な環境変数: ROOT_DIR WORK_DIR START_EPOCH RECENT_START_EPOCH ほか（triage.sh が export する）
set -u

collector="${1:?collector}"
region="${2:?region}"

# shellcheck source=../lib/common.sh
. "$ROOT_DIR/lib/common.sh"
# shellcheck source=/dev/null
. "$ROOT_DIR/lib/collectors/${collector}.sh"

CUR_COLLECTOR="$collector"
CUR_REGION="$region"

"collect_${collector}" "$region"
exit 0
