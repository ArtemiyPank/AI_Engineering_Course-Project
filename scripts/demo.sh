#!/usr/bin/env bash
# Vulnerability Analyzer — sanity demo.
#
# Runs a short end-to-end scenario on top of an already running docker-compose
# stack:
#   1. ping /healthz
#   2. POST /v1/sync/osv?ecosystem=PyPI&max_records=20
#   3. register a test project from fixtures/sample_projects/vulnerable_npm
#   4. trigger a scan
#   5. print a summary: the first 5 vulnerabilities + the project's findings
#
# The script does not abort on every error: it highlights the failure and
# continues — this is a demo tool, not a CI check. For strict verification
# use pytest.
#
# Dependencies: bash, curl, jq.
# Run:
#   bash scripts/demo.sh
# or:
#   make demo

set -u

API_BASE="${API_BASE:-http://localhost:8000}"
PROJECT_NAME="${PROJECT_NAME:-demo-vulnerable-npm}"
# Path INSIDE the worker container (the `projects_workspace` volume is mounted at /workspace).
# If /workspace inside the container does not contain these files, the clone phase
# will fail, but that's expected for a mirror of the repo. The demo will still
# show that the pipeline reaches the exposure analysis phase.
PROJECT_LOCATION="${PROJECT_LOCATION:-/workspace/vulnerable_npm}"

note() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
warn() { printf '\033[1;33m!! %s\033[0m\n' "$*"; }
ok()   { printf '\033[1;32mOK\033[0m %s\n' "$*"; }
fail() { printf '\033[1;31mFAIL\033[0m %s\n' "$*"; }

require_bin() {
    if ! command -v "$1" >/dev/null 2>&1; then
        fail "binary '$1' not found in PATH"
        exit 1
    fi
}

require_bin curl
require_bin jq

# ---------------------------------------------------------------------------
# 1. /healthz
# ---------------------------------------------------------------------------
note "1/5  Checking api_gateway: GET ${API_BASE}/healthz"
if curl -fsS "${API_BASE}/healthz" >/dev/null; then
    ok "api_gateway is responding"
else
    fail "api_gateway is unreachable at ${API_BASE}. Bring up the stack: make up"
    exit 1
fi

# ---------------------------------------------------------------------------
# 2. POST /v1/sync/osv
# ---------------------------------------------------------------------------
note "2/5  POST ${API_BASE}/v1/sync/osv?ecosystem=PyPI&max_records=20"
SYNC_RESP=$(curl -fsS -X POST "${API_BASE}/v1/sync/osv?ecosystem=PyPI&max_records=20" || true)
if [ -n "${SYNC_RESP}" ]; then
    echo "${SYNC_RESP}" | jq .
    JOB_ID=$(echo "${SYNC_RESP}" | jq -r '.job_id // empty')
    if [ -n "${JOB_ID}" ]; then
        ok "OSV sync queued, job_id=${JOB_ID}"
    else
        warn "sync responded without job_id (possibly 503 — no Redis pool)"
    fi
else
    warn "sync endpoint did not respond"
fi

note "Waiting 10 seconds so the worker can process the first records..."
sleep 10

# ---------------------------------------------------------------------------
# 3. POST /v1/projects (register the demo project)
# ---------------------------------------------------------------------------
note "3/5  Registering project '${PROJECT_NAME}' (source=local, location=${PROJECT_LOCATION})"
CREATE_PAYLOAD=$(jq -n \
    --arg name "${PROJECT_NAME}" \
    --arg loc "${PROJECT_LOCATION}" \
    '{name: $name, source_type: "local", location: $loc}')

CREATE_RESP=$(curl -sS -X POST "${API_BASE}/v1/projects" \
    -H 'Content-Type: application/json' \
    -d "${CREATE_PAYLOAD}" -w '\n%{http_code}')

CREATE_BODY=$(printf '%s' "${CREATE_RESP}" | sed '$d')
CREATE_CODE=$(printf '%s' "${CREATE_RESP}" | tail -n1)

case "${CREATE_CODE}" in
    201)
        echo "${CREATE_BODY}" | jq .
        PROJECT_ID=$(echo "${CREATE_BODY}" | jq -r '.id')
        ok "project created, id=${PROJECT_ID}"
        ;;
    409)
        warn "a project named '${PROJECT_NAME}' already exists — reusing its id"
        PROJECT_ID=$(curl -fsS "${API_BASE}/v1/projects?limit=200" \
            | jq -r --arg n "${PROJECT_NAME}" '.items[] | select(.name == $n) | .id' \
            | head -n1)
        if [ -z "${PROJECT_ID}" ]; then
            fail "could not find project '${PROJECT_NAME}' in GET /v1/projects"
            exit 1
        fi
        ok "using existing project_id=${PROJECT_ID}"
        ;;
    *)
        fail "project creation returned HTTP ${CREATE_CODE}"
        printf '%s\n' "${CREATE_BODY}"
        exit 1
        ;;
esac

# ---------------------------------------------------------------------------
# 4. POST /v1/projects/{id}/scan
# ---------------------------------------------------------------------------
note "4/5  POST ${API_BASE}/v1/projects/${PROJECT_ID}/scan"
SCAN_RESP=$(curl -sS -X POST "${API_BASE}/v1/projects/${PROJECT_ID}/scan" -w '\n%{http_code}')
SCAN_BODY=$(printf '%s' "${SCAN_RESP}" | sed '$d')
SCAN_CODE=$(printf '%s' "${SCAN_RESP}" | tail -n1)

if [ "${SCAN_CODE}" = "200" ]; then
    echo "${SCAN_BODY}" | jq .
    ok "scan queued"
else
    warn "scan returned HTTP ${SCAN_CODE} (503 = no arq pool, 404 = no such project)"
    printf '%s\n' "${SCAN_BODY}"
fi

note "Waiting 15 seconds so the worker can clone/link and run Trivy..."
sleep 15

# ---------------------------------------------------------------------------
# 5. Summary: vulnerabilities + findings
# ---------------------------------------------------------------------------
note "5/5  Summary: top 5 vulnerabilities"
curl -fsS "${API_BASE}/v1/vulnerabilities?limit=5&order_by=priority" \
    | jq '{total, items: [.items[] | {id, priority_score, severity_raw, summary}]}'

note "Findings for project id=${PROJECT_ID}"
curl -fsS "${API_BASE}/v1/projects/${PROJECT_ID}/findings?limit=10" \
    | jq '{total, items: [.items[] | {id, vuln_id, status, package, version, vuln_severity}]}' \
    || warn "could not fetch findings (the scan may not have finished yet)"

note "Done. Open the dashboard: http://localhost:8501"
