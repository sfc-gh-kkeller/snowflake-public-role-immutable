#!/usr/bin/env bash
# End-to-end deploy into the orchestration account.
# Config comes from config.env (gitignored); see config.env.example.
set -euo pipefail
cd "$(dirname "$0")/.."
source config.env

: "${SNOWFLAKE_CONNECTION:?}" "${DEPLOYER_USER:?}" "${SELF_NAME:?}"
export SNOWFLAKE_CONNECTION
SQL="snow sql -c $SNOWFLAKE_CONNECTION"

echo "== 1. orchestration objects"
$SQL -f sql/01_orchestration.sql -D "deployer_user=$DEPLOYER_USER" >/dev/null
# Optional: grantor roles whose account-level grants the enforcer must be able to revoke (README).
for R in ${GRANTOR_ROLES:-}; do $SQL -q "GRANT ROLE $R TO ROLE PRG_ENFORCER_ROLE" >/dev/null; done

echo "== 2. register SELF target"
python scripts/fleet.py register-self "$SELF_NAME"

echo "== 3. register REMOTE targets (REMOTE_TARGETS='NAME|ORG-ACCT|url|target_conn ...')"
HOSTS=()
CIDRS=$($SQL --format json -q "SELECT SYSTEM\$GET_SNOWFLAKE_EGRESS_IP_RANGES() r" \
  | python -c "import json,sys; print(','.join(\"'%s'\" % x['ipv4_prefix'] for x in json.loads(json.load(sys.stdin)[0]['R'])))")
echo "   orchestration SPCS egress: $CIDRS"
for spec in ${REMOTE_TARGETS:-}; do
  IFS='|' read -r NAME IDENT URL TCONN <<<"$spec"
  PUB=$(python scripts/fleet.py keygen "$NAME")
  snow sql -c "$TCONN" -f sql/02_target.sql -D "public_key=$PUB" -D "egress_cidrs=$CIDRS" >/dev/null
  python scripts/fleet.py register-remote "$NAME" --identifier "$IDENT" --url "$URL"
  for R in ${GRANTOR_ROLES:-}; do snow sql -c "$TCONN" -q "GRANT ROLE $R TO ROLE PRG_TARGET_ENFORCER" >/dev/null; done
  HOSTS+=("'$URL:443'")
done
[ ${#HOSTS[@]} -eq 0 ] && HOSTS=("'localhost:443'")

echo "== 4. build + push image (linux/amd64)"
REPO_URL=$($SQL --format json -q "SHOW IMAGE REPOSITORIES IN SCHEMA PUBLIC_ROLE_GOV.CORE" \
  | python -c "import json,sys; print([r['repository_url'] for r in json.load(sys.stdin) if r['name']=='IMAGES'][0])")
snow spcs image-registry login -c "$SNOWFLAKE_CONNECTION"
docker build --platform linux/amd64 -t "$REPO_URL/public-role-enforcer:latest" .
docker push "$REPO_URL/public-role-enforcer:latest"

echo "== 5. spec + service + functions + task"
mkdir -p build
python scripts/fleet.py render-spec > build/enforcer.yaml
$SQL --role PRG_ADMIN_ROLE -q "PUT file://build/enforcer.yaml @PUBLIC_ROLE_GOV.CORE.SPECS AUTO_COMPRESS=FALSE OVERWRITE=TRUE" >/dev/null
$SQL -f sql/03_service.sql -D "target_hosts=$(IFS=,; echo "${HOSTS[*]}")"
echo "done. SELECT SYSTEM\$GET_SERVICE_STATUS('PUBLIC_ROLE_GOV.CORE.ENFORCER_SVC');"
