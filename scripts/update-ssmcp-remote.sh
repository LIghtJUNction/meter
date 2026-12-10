#!/usr/bin/env bash
set -euo pipefail

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

[[ $# == 0 ]] || fail "this command accepts no remote path, URL or release arguments"
: "${DEPLOY_SSH_TARGET:?set DEPLOY_SSH_TARGET}"
: "${DEPLOY_SSH_KEY:?set DEPLOY_SSH_KEY}"
: "${DEPLOY_KNOWN_HOSTS:?set DEPLOY_KNOWN_HOSTS}"
deploy_port=${DEPLOY_SSH_PORT:-22}
[[ $DEPLOY_SSH_TARGET =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*@[A-Za-z0-9][A-Za-z0-9.-]*$ ]] ||
    fail "DEPLOY_SSH_TARGET must be user@hostname or user@IPv4"
[[ $deploy_port =~ ^[0-9]{1,5}$ ]] && ((10#$deploy_port >= 1 && 10#$deploy_port <= 65535)) ||
    fail "invalid SSH port"
deploy_port=$((10#$deploy_port))

umask 077
deploy_tmp=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/meter-ssmcp-update.XXXXXX")
trap 'rm -rf -- "$deploy_tmp"' EXIT
printf '%s\n' "$DEPLOY_SSH_KEY" > "$deploy_tmp/key"
printf '%s\n' "$DEPLOY_KNOWN_HOSTS" > "$deploy_tmp/known_hosts"
unset DEPLOY_SSH_KEY DEPLOY_KNOWN_HOSTS

host_pattern=${DEPLOY_SSH_TARGET#*@}
if [[ $deploy_port != 22 ]]; then
    host_pattern="[$host_pattern]:$deploy_port"
fi
ssh-keygen -F "$host_pattern" -f "$deploy_tmp/known_hosts" >/dev/null ||
    fail "DEPLOY_KNOWN_HOSTS has no pinned key for the target"

python3 -I scripts/ssmcp-rollout.py before
ssh -T -F /dev/null -i "$deploy_tmp/key" \
    -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes \
    -o "UserKnownHostsFile=$deploy_tmp/known_hosts" -o GlobalKnownHostsFile=/dev/null \
    -o ConnectTimeout=15 -o ServerAliveInterval=15 -o ServerAliveCountMax=2 \
    -p "$deploy_port" "$DEPLOY_SSH_TARGET" \
    'sudo -n /usr/bin/python3 -I /usr/local/libexec/meter-ssmcp-update.py --apply' \
    <<< "$SSMCP_MANIFEST_SHA256" | python3 -I scripts/ssmcp-rollout.py after
