#!/usr/bin/env bash
set -euo pipefail

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

[[ $# == 2 ]] || fail "usage: sync-deploy.sh ARTIFACT_DIRECTORY SOURCE_COMMIT"
artifact_dir=$1
source_commit=$2
[[ $source_commit =~ ^[0-9a-f]{40}$ ]] || fail "SOURCE_COMMIT must be a complete Git commit SHA"
[[ -f "$artifact_dir/meter" && -s "$artifact_dir/meter" && ! -L "$artifact_dir/meter" ]] || fail "meter artifact is missing"
[[ -f "$artifact_dir/REVISION" && $(cat "$artifact_dir/REVISION") == "$source_commit" ]] || fail "artifact revision does not match SOURCE_COMMIT"
[[ $(git rev-parse HEAD) == "$source_commit" ]] || fail "deploy script checkout does not match SOURCE_COMMIT"

: "${DEPLOY_SSH_TARGET:?set DEPLOY_SSH_TARGET}"
: "${DEPLOY_PATH:?set DEPLOY_PATH}"
: "${DEPLOY_SERVICE:?set DEPLOY_SERVICE}"
: "${DEPLOY_HEALTH_URL:?set DEPLOY_HEALTH_URL}"
: "${DEPLOY_SSH_KEY:?set DEPLOY_SSH_KEY}"
: "${DEPLOY_KNOWN_HOSTS:?set DEPLOY_KNOWN_HOSTS}"
deploy_port=${DEPLOY_SSH_PORT:-22}

[[ $DEPLOY_SSH_TARGET =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*@[A-Za-z0-9][A-Za-z0-9.-]*$ ]] || fail "DEPLOY_SSH_TARGET must be user@hostname or user@IPv4"
[[ $deploy_port =~ ^[0-9]{1,5}$ ]] && ((10#$deploy_port >= 1 && 10#$deploy_port <= 65535)) || fail "invalid SSH port"
deploy_port=$((10#$deploy_port))
[[ $DEPLOY_PATH =~ ^/[A-Za-z0-9_./-]+$ && $DEPLOY_PATH != / && $DEPLOY_PATH != */ ]] || fail "DEPLOY_PATH must be an absolute install directory without spaces or a trailing slash"
case "/${DEPLOY_PATH#/}/" in
    *'/../'*|*'/./'*|*'//'*) fail "DEPLOY_PATH must not contain empty, . or .. segments" ;;
esac
[[ $DEPLOY_SERVICE =~ ^[A-Za-z0-9][A-Za-z0-9_.@-]*\.service$ ]] || fail "DEPLOY_SERVICE must name one systemd service"
[[ $DEPLOY_HEALTH_URL =~ ^https?://[^[:space:]]+$ ]] || fail "DEPLOY_HEALTH_URL must be an HTTP(S) URL"

deploy_tmp=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/meter-deploy.XXXXXX")
remote_stage=
ssh_options=()

remote_command() {
    local command
    printf -v command '%q ' bash -s -- "$@"
    ssh "${ssh_options[@]}" -p "$deploy_port" "$DEPLOY_SSH_TARGET" "$command"
}

cleanup() {
    local status=$?
    trap - EXIT
    if [[ $remote_stage == "$DEPLOY_PATH"/.deploy-"${source_commit:0:12}".?????? ]]; then
        remote_command "$remote_stage" <<'REMOTE_CLEANUP' || true
set -euo pipefail
rm -rf -- "$1"
REMOTE_CLEANUP
    fi
    rm -rf -- "$deploy_tmp"
    exit "$status"
}
trap cleanup EXIT

umask 077
printf '%s\n' "$DEPLOY_SSH_KEY" > "$deploy_tmp/key"
printf '%s\n' "$DEPLOY_KNOWN_HOSTS" > "$deploy_tmp/known_hosts"
unset DEPLOY_SSH_KEY DEPLOY_KNOWN_HOSTS
ssh_options=(
    -i "$deploy_tmp/key"
    -o BatchMode=yes
    -o IdentitiesOnly=yes
    -o StrictHostKeyChecking=yes
    -o "UserKnownHostsFile=$deploy_tmp/known_hosts"
    -o GlobalKnownHostsFile=/dev/null
    -o ConnectTimeout=15
    -o ServerAliveInterval=15
    -o ServerAliveCountMax=2
)
host_pattern=${DEPLOY_SSH_TARGET#*@}
if [[ $deploy_port != 22 ]]; then
    host_pattern="[$host_pattern]:$deploy_port"
fi
ssh-keygen -F "$host_pattern" -f "$deploy_tmp/known_hosts" >/dev/null || fail "DEPLOY_KNOWN_HOSTS has no pinned key for the target"

remote_stage=$(remote_command "$DEPLOY_PATH" "$source_commit" <<'REMOTE_STAGE'
set -euo pipefail
deploy_dir=$1
source_commit=$2
[[ -d $deploy_dir && -w $deploy_dir ]] || { printf '%s\n' "install directory is missing or not writable" >&2; exit 1; }
[[ ! -L $deploy_dir/meter && ! -d $deploy_dir/meter ]] || { printf '%s\n' "meter destination must be a regular file or absent" >&2; exit 1; }
mktemp -d "$deploy_dir/.deploy-${source_commit:0:12}.XXXXXX"
REMOTE_STAGE
)
[[ $remote_stage == "$DEPLOY_PATH"/.deploy-"${source_commit:0:12}".?????? ]] || fail "unexpected remote staging directory"

scp "${ssh_options[@]}" -P "$deploy_port" "$artifact_dir/meter" "$artifact_dir/REVISION" "$DEPLOY_SSH_TARGET:$remote_stage/"

remote_command "$remote_stage" "$DEPLOY_PATH" "$DEPLOY_SERVICE" "$DEPLOY_HEALTH_URL" "$source_commit" <<'REMOTE_INSTALL'
set -euo pipefail
stage=$1
deploy_dir=$2
service=$3
health_url=$4
source_commit=$5

exec 9>"$deploy_dir/.deploy.lock"
flock -n 9 || { printf '%s\n' "another deployment is updating this directory" >&2; exit 1; }
[[ $(cat "$stage/REVISION") == "$source_commit" ]] || { printf '%s\n' "uploaded revision mismatch" >&2; exit 1; }
[[ -f $stage/meter && -s $stage/meter && ! -L $stage/meter ]] || exit 1
[[ ! -L $deploy_dir/meter && ! -d $deploy_dir/meter ]] || exit 1
chmod 0755 "$stage/meter"
chmod 0644 "$stage/REVISION"
mv -T -- "$stage/meter" "$deploy_dir/meter"
mv -T -- "$stage/REVISION" "$deploy_dir/REVISION"

if ((EUID == 0)); then
    systemctl restart "$service"
else
    sudo -n systemctl restart "$service"
fi

for attempt in 1 2 3 4 5 6; do
    status=$(curl --silent --show-error --connect-timeout 3 --max-time 5 --max-filesize 1024 --proto '=http,https' --output "$stage/health" --write-out '%{http_code}' "$health_url") || status=
    if [[ $status == 200 && $(cat "$stage/health") == ok ]] && systemctl is-active --quiet "$service"; then
        printf 'Deployed %s; service and health check passed.\n' "$source_commit"
        exit 0
    fi
    if ((attempt < 6)); then
        sleep 2
    fi
done
printf 'Health check failed after installing %s. Inspect the service before redeploying.\n' "$source_commit" >&2
exit 1
REMOTE_INSTALL
