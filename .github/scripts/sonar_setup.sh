#!/usr/bin/env bash
# Prepare the throwaway SonarQube server started by sonarqube-oss.yml: wait for it, replace the default admin
# password, create the project, an analysis token and the CI quality gate. Exports SONAR_TOKEN to later steps.
set -euo pipefail

HOST="${SONAR_HOST_URL:-http://localhost:9000}"
KEY="${SONAR_PROJECT_KEY:?}"
GATE="CI"
# Space-separated metric:operator:threshold conditions on overall code (the server is new every run, so
# "new code" conditions would never trigger). Ratings run from 1 (A) to 5 (E).
CONDITIONS="${SONAR_GATE_CONDITIONS:-security_rating:GT:1 reliability_rating:GT:3}"

echo "Waiting for SonarQube at $HOST ..."
STATUS=""
for _ in $(seq 1 90); do
  STATUS="$(curl -fsS "$HOST/api/system/status" 2>/dev/null || true)"
  [[ "$STATUS" == *'"status":"UP"'* ]] && break
  sleep 5
done
[[ "$STATUS" == *'"status":"UP"'* ]] || { echo "::error::SonarQube did not start"; exit 1; }

PASS="Ci#$(openssl rand -hex 12)Aa1"
echo "::add-mask::$PASS"
curl -fsS -u admin:admin -X POST "$HOST/api/users/change_password" \
  --data-urlencode login=admin --data-urlencode previousPassword=admin --data-urlencode "password=$PASS"
AUTH=(-u "admin:$PASS")

# Classic issue types and severities (bug, vulnerability, code smell), which the report is grouped by.
curl -fsS "${AUTH[@]}" -X PATCH "$HOST/api/v2/clean-code-policy/mode" \
  -H 'Content-Type: application/json' -d '{"mode":"STANDARD_EXPERIENCE"}' > /dev/null \
  || echo "::warning::Could not switch SonarQube to classic severities; the report may group issues differently"

curl -fsS "${AUTH[@]}" -X POST "$HOST/api/projects/create" \
  --data-urlencode "project=$KEY" --data-urlencode "name=$KEY" > /dev/null

TOKEN=$(curl -fsS "${AUTH[@]}" -X POST "$HOST/api/user_tokens/generate" -d name=ci | jq -r .token)
echo "::add-mask::$TOKEN"
echo "SONAR_TOKEN=$TOKEN" >> "$GITHUB_ENV"

curl -fsS "${AUTH[@]}" -X POST "$HOST/api/qualitygates/create" --data-urlencode "name=$GATE" > /dev/null
for cond in $CONDITIONS; do
  IFS=: read -r metric op error <<< "$cond"
  curl -fsS "${AUTH[@]}" -X POST "$HOST/api/qualitygates/create_condition" \
    --data-urlencode "gateName=$GATE" -d "metric=$metric" -d "op=$op" -d "error=$error" > /dev/null
  echo "Gate condition: $metric $op $error"
done
curl -fsS "${AUTH[@]}" -X POST "$HOST/api/qualitygates/select" \
  --data-urlencode "gateName=$GATE" --data-urlencode "projectKey=$KEY"
echo "SonarQube ready: project $KEY, gate $GATE"
