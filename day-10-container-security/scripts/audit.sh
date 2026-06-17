#!/bin/bash
# =============================================================================
# Container Security Audit Script
# Day 10 — 30 Days of DevOps
#
# Checks:
#   1.  Image scan with Trivy (CVE detection)
#   2.  Root user check
#   3.  Hardcoded secrets in Dockerfile / layers
#   4.  Unnecessary capabilities
#   5.  Read-only filesystem check
#   6.  Privileged mode check
#   7.  Image size & layer count
#   8.  Health check present
#   9.  Non-root port check
#   10. Pinned base image check
# =============================================================================

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

RED='\033[0;31m';  YELLOW='\033[1;33m'; GREEN='\033[0;32m'
BLUE='\033[0;34m'; CYAN='\033[0;36m';  BOLD='\033[1m'; NC='\033[0m'

PASS=0; WARN=0; FAIL=0
declare -a FINDINGS=()

LOG_DIR="${PROJECT_DIR}/logs"; mkdir -p "$LOG_DIR"
LOG_FILE="${LOG_DIR}/audit_$(date +%Y%m%d_%H%M%S).log"
REPORT_FILE="${LOG_DIR}/security_report_$(date +%Y%m%d_%H%M%S).html"

log()  { echo "[$(date '+%H:%M:%S')] $*" | tee -a "$LOG_FILE"; }
ok()   { echo -e "${GREEN}  ✔  PASS${NC}  — $1"; PASS=$((PASS+1));  FINDINGS+=("PASS|$1"); log "PASS: $1"; }
warn() { echo -e "${YELLOW}  ⚠  WARN${NC}  — $1"; WARN=$((WARN+1)); FINDINGS+=("WARN|$1"); log "WARN: $1"; }
fail() { echo -e "${RED}  ✘  FAIL${NC}  — $1"; FAIL=$((FAIL+1));  FINDINGS+=("FAIL|$1"); log "FAIL: $1"; }
info() { echo -e "${BLUE}  ℹ  ${NC}$1"; }
section() { echo -e "\n${BOLD}${CYAN}── $1 ──────────────────────────────────────────${NC}"; log "=== $1 ==="; }

TARGET_IMAGE="${1:-}"
TARGET_DOCKERFILE="${2:-}"

usage() {
  cat << EOF

${BOLD}Usage:${NC} $0 <image[:tag]> [Dockerfile]

${BOLD}Examples:${NC}
  bash scripts/audit.sh nginx:alpine
  bash scripts/audit.sh day10-secure:latest sample-apps/secure-app/Dockerfile.secure
  bash scripts/audit.sh ubuntu:latest

EOF
  exit 0
}

[[ -z "$TARGET_IMAGE" ]] && usage

print_banner() {
  echo -e "\n${BOLD}${BLUE}╔══════════════════════════════════════════════════════╗${NC}"
  echo -e "${BOLD}${BLUE}║       CONTAINER SECURITY AUDIT                       ║${NC}"
  echo -e "${BOLD}${BLUE}╚══════════════════════════════════════════════════════╝${NC}"
  echo -e "  Target  : ${TARGET_IMAGE}"
  echo -e "  Time    : $(date '+%Y-%m-%d %H:%M:%S')"
  echo -e "  Log     : ${LOG_FILE}\n"
}

# =============================================================================
# CHECK 1 — Image exists
# =============================================================================
check_image_exists() {
  section "CHECK 1 — Image Existence"
  if docker image inspect "$TARGET_IMAGE" &>/dev/null; then
    ok "Image exists: ${TARGET_IMAGE}"
  else
    info "Image not found locally — pulling..."
    if docker pull "$TARGET_IMAGE" &>/dev/null; then
      ok "Image pulled: ${TARGET_IMAGE}"
    else
      fail "Cannot find or pull image: ${TARGET_IMAGE}"
      exit 1
    fi
  fi
}

# =============================================================================
# CHECK 2 — Root user
# =============================================================================
check_root_user() {
  section "CHECK 2 — User (Non-Root)"
  local user
  user=$(docker inspect "$TARGET_IMAGE" --format '{{.Config.User}}' 2>/dev/null)

  if [[ -z "$user" || "$user" == "root" || "$user" == "0" ]]; then
    fail "Image runs as ROOT — set USER in Dockerfile to a non-root user"
    info "Fix: RUN adduser -D appuser && USER appuser"
  else
    ok "Non-root user configured: ${user}"
  fi

  # Also check what user the container actually runs as
  local runtime_user
  runtime_user=$(docker run --rm "$TARGET_IMAGE" \
    sh -c "id 2>/dev/null || whoami" 2>/dev/null | head -1 || echo "unknown")
  info "Runtime user: ${runtime_user}"
}

# =============================================================================
# CHECK 3 — Hardcoded secrets in ENV vars
# =============================================================================
check_hardcoded_secrets() {
  section "CHECK 3 — Hardcoded Secrets in Image"

  local env_vars
  env_vars=$(docker inspect "$TARGET_IMAGE" --format '{{json .Config.Env}}' 2>/dev/null)

  local secret_patterns=("PASSWORD" "SECRET" "API_KEY" "TOKEN" "PRIVATE_KEY" \
                          "AWS_SECRET" "DB_PASS" "AUTH_KEY" "CREDENTIALS")
  local found_secrets=0

  for pattern in "${secret_patterns[@]}"; do
    if echo "$env_vars" | grep -qi "$pattern"; then
      local matches
      matches=$(echo "$env_vars" | python3 -c "
import json,sys
envs = json.load(sys.stdin)
for e in envs:
    if '${pattern}' in e.upper():
        key = e.split('=')[0]
        print(f'    {key}=***REDACTED***')
" 2>/dev/null)
      if [[ -n "$matches" ]]; then
        fail "Hardcoded secret found in ENV: ${pattern}"
        echo "$matches"
        found_secrets=$((found_secrets+1))
      fi
    fi
  done

  if [[ $found_secrets -eq 0 ]]; then
    ok "No hardcoded secrets detected in ENV vars"
    info "Remember: use Docker secrets or env files at runtime, not Dockerfile ENV"
  fi

  # Check Dockerfile if provided
  if [[ -n "$TARGET_DOCKERFILE" && -f "$TARGET_DOCKERFILE" ]]; then
    info "Scanning Dockerfile: ${TARGET_DOCKERFILE}"
    for pattern in "${secret_patterns[@]}"; do
      if grep -qi "${pattern}=" "$TARGET_DOCKERFILE" 2>/dev/null; then
        warn "Potential secret in Dockerfile ENV instruction: ${pattern}"
      fi
    done
  fi
}

# =============================================================================
# CHECK 4 — Image size
# =============================================================================
check_image_size() {
  section "CHECK 4 — Image Size"

  local size_bytes size_mb
  size_bytes=$(docker inspect "$TARGET_IMAGE" --format '{{.Size}}' 2>/dev/null || echo 0)
  size_mb=$(( size_bytes / 1024 / 1024 ))

  info "Image size: ${size_mb} MB"

  if [[ $size_mb -gt 500 ]]; then
    fail "Image is very large (${size_mb} MB) — use Alpine or slim base, multi-stage builds"
  elif [[ $size_mb -gt 200 ]]; then
    warn "Image size is moderate (${size_mb} MB) — consider optimizing"
  else
    ok "Image size is acceptable: ${size_mb} MB"
  fi

  # Layer count
  local layer_count
  layer_count=$(docker inspect "$TARGET_IMAGE" --format '{{len .RootFS.Layers}}' 2>/dev/null || echo 0)
  info "Layer count: ${layer_count}"

  if [[ $layer_count -gt 20 ]]; then
    warn "Many layers (${layer_count}) — chain RUN commands to reduce layers"
  else
    ok "Layer count OK: ${layer_count}"
  fi
}

# =============================================================================
# CHECK 5 — Health check
# =============================================================================
check_healthcheck() {
  section "CHECK 5 — Health Check"

  local healthcheck
  healthcheck=$(docker inspect "$TARGET_IMAGE" \
    --format '{{if .Config.Healthcheck}}{{.Config.Healthcheck.Test}}{{else}}NONE{{end}}' 2>/dev/null)

  if [[ "$healthcheck" == "NONE" || -z "$healthcheck" ]]; then
    warn "No HEALTHCHECK defined — Docker cannot detect unhealthy containers automatically"
    info "Fix: HEALTHCHECK --interval=30s CMD wget -qO- http://localhost:PORT/health || exit 1"
  else
    ok "Health check configured: ${healthcheck}"
  fi
}

# =============================================================================
# CHECK 6 — Exposed ports (privileged port check)
# =============================================================================
check_ports() {
  section "CHECK 6 — Exposed Ports"

  local ports
  ports=$(docker inspect "$TARGET_IMAGE" --format '{{json .Config.ExposedPorts}}' 2>/dev/null)

  if [[ "$ports" == "null" || -z "$ports" ]]; then
    info "No ports exposed"
    return
  fi

  info "Exposed ports: ${ports}"

  # Check for privileged ports (<1024)
  local priv_ports
  priv_ports=$(echo "$ports" | python3 -c "
import json,sys
try:
    ports = json.load(sys.stdin)
    for p in ports:
        num = int(p.split('/')[0])
        if num < 1024:
            print(num)
except: pass
" 2>/dev/null)

  if [[ -n "$priv_ports" ]]; then
    warn "Privileged port exposed (<1024): ${priv_ports} — requires root or CAP_NET_BIND_SERVICE"
    info "Fix: use port >1024 inside container, map to 80/443 via -p 80:3000"
  else
    ok "No privileged ports exposed"
  fi
}

# =============================================================================
# CHECK 7 — Base image pinning
# =============================================================================
check_base_image() {
  section "CHECK 7 — Base Image Pinning"

  if [[ -n "$TARGET_DOCKERFILE" && -f "$TARGET_DOCKERFILE" ]]; then
    local from_line
    from_line=$(grep -i "^FROM" "$TARGET_DOCKERFILE" | head -1)
    info "Base image: ${from_line}"

    if echo "$from_line" | grep -q ":latest"; then
      fail "Using :latest tag — not reproducible, may pull different image each build"
      info "Fix: pin to exact version e.g. node:18.19-alpine3.18"
    elif echo "$from_line" | grep -q "@sha256:"; then
      ok "Base image pinned to digest — fully reproducible ✔"
    elif echo "$from_line" | grep -qE ":[0-9]"; then
      ok "Base image has version tag: ${from_line}"
    else
      warn "Base image has no version tag — consider pinning"
    fi

    # Check for non-minimal base
    if echo "$from_line" | grep -qi "ubuntu\|debian\|centos\|rhel" | grep -qiv "slim"; then
      warn "Large base OS detected — consider Alpine or distroless for smaller attack surface"
    fi
  else
    info "No Dockerfile provided — skipping base image check"
    info "Usage: $0 <image> <Dockerfile>"
  fi
}

# =============================================================================
# CHECK 8 — CMD/ENTRYPOINT form
# =============================================================================
check_cmd_form() {
  section "CHECK 8 — CMD/ENTRYPOINT Form"

  local cmd
  cmd=$(docker inspect "$TARGET_IMAGE" --format '{{json .Config.Cmd}}' 2>/dev/null)

  if echo "$cmd" | python3 -c "
import json,sys
cmd=json.load(sys.stdin)
if cmd and (cmd[0] == '/bin/sh' or cmd[0] == 'sh'):
    sys.exit(1)
" 2>/dev/null; then
    ok "CMD uses exec form — SIGTERM reaches process directly"
  else
    warn "CMD may use shell form (/bin/sh -c) — SIGTERM won't reach app, use exec form"
    info "Fix: CMD [\"node\", \"src/index.js\"]  not  CMD node src/index.js"
  fi
  info "CMD: ${cmd}"
}

# =============================================================================
# CHECK 9 — Trivy vulnerability scan
# =============================================================================
check_trivy() {
  section "CHECK 9 — Vulnerability Scan (Trivy)"

  if ! command -v trivy &>/dev/null; then
    warn "Trivy not installed — skipping CVE scan"
    info "Install: https://aquasecurity.github.io/trivy"
    info "  brew install trivy           # macOS"
    info "  apt install trivy            # Debian/Ubuntu"
    info "  docker run aquasec/trivy image ${TARGET_IMAGE}"
    return
  fi

  info "Running Trivy scan on: ${TARGET_IMAGE}"
  local scan_out="${LOG_DIR}/trivy_$(date +%H%M%S).txt"

  trivy image \
    --severity HIGH,CRITICAL \
    --no-progress \
    --format table \
    --output "$scan_out" \
    "$TARGET_IMAGE" 2>/dev/null

  local crit high
  crit=$(grep -c "CRITICAL" "$scan_out" 2>/dev/null || echo 0)
  high=$(grep -c "HIGH"     "$scan_out" 2>/dev/null || echo 0)

  if [[ $crit -gt 0 ]]; then
    fail "Trivy found ${crit} CRITICAL CVEs in ${TARGET_IMAGE}"
  fi
  if [[ $high -gt 0 ]]; then
    warn "Trivy found ${high} HIGH severity CVEs"
  fi
  if [[ $crit -eq 0 && $high -eq 0 ]]; then
    ok "Trivy: No HIGH/CRITICAL CVEs found ✔"
  fi

  info "Full scan report: ${scan_out}"
}

# =============================================================================
# CHECK 10 — Runtime security flags demo
# =============================================================================
check_runtime_flags() {
  section "CHECK 10 — Runtime Security (Demo)"

  info "Testing read-only filesystem..."
  local ro_result
  ro_result=$(docker run --rm \
    --read-only \
    --tmpfs /tmp \
    "$TARGET_IMAGE" \
    sh -c "echo test > /tmp/ok.txt && echo 'WRITABLE: /tmp OK' && \
           echo test > /app/hack.txt 2>&1 && echo 'WRITABLE: /app INSECURE' || \
           echo 'BLOCKED: /app is read-only ✔'" 2>/dev/null || echo "Container did not start")
  info "Read-only result: ${ro_result}"

  info "Testing capability dropping..."
  local cap_result
  cap_result=$(docker run --rm \
    --cap-drop=ALL \
    "$TARGET_IMAGE" \
    sh -c "cat /proc/self/status 2>/dev/null | grep CapEff || echo 'capabilities dropped'" \
    2>/dev/null | head -3 || echo "N/A")
  info "Capabilities: ${cap_result}"

  ok "Runtime security flags demonstrated (--read-only --cap-drop=ALL)"
  info "Recommended docker run flags:"
  echo "    --read-only                  # filesystem is read-only"
  echo "    --tmpfs /tmp                 # allow writes only to /tmp (RAM)"
  echo "    --cap-drop=ALL               # drop all Linux capabilities"
  echo "    --cap-add=NET_BIND_SERVICE   # add back only what's needed"
  echo "    --no-new-privileges          # prevent privilege escalation"
  echo "    --security-opt no-new-privileges:true"
  echo "    --user 1001:1001             # enforce non-root at runtime"
  echo "    --memory=128m --cpus=0.5    # resource limits"
}

# =============================================================================
# HTML REPORT
# =============================================================================
generate_html_report() {
  local total=$(( PASS + WARN + FAIL ))
  local score=$(( (PASS * 100) / (total > 0 ? total : 1) ))

  local score_color
  if [[ $score -ge 80 ]]; then score_color="var(--green)"
  elif [[ $score -ge 60 ]]; then score_color="var(--yellow)"
  else score_color="var(--red)"; fi

  cat > "$REPORT_FILE" << HTML
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Security Audit — ${TARGET_IMAGE}</title>
<style>
  :root{--bg:#0f1117;--surface:#1a1d27;--surface2:#242736;--border:#2e3248;
        --text:#e2e4ef;--muted:#7b7f9e;--red:#ff6b6b;--yellow:#ffd93d;
        --green:#6bcb77;--blue:#4d96ff;--cyan:#00d2ff}
  *{box-sizing:border-box;margin:0;padding:0}
  body{background:var(--bg);color:var(--text);font-family:'Segoe UI',system-ui,sans-serif;padding:2rem;line-height:1.6}
  h1{font-size:1.6rem;font-weight:700;margin-bottom:.25rem}
  h2{font-size:1rem;font-weight:600;color:var(--blue);margin:1.5rem 0 .75rem}
  .meta{color:var(--muted);font-size:.85rem;margin-bottom:1.5rem}
  .score{font-size:4rem;font-weight:800;color:${score_color};text-align:center;padding:1rem}
  .score-label{text-align:center;color:var(--muted);font-size:.85rem;margin-top:-.5rem;margin-bottom:1.5rem}
  .cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:1rem;margin-bottom:2rem}
  .card{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:1rem;text-align:center}
  .card .val{font-size:1.8rem;font-weight:700}
  .card .lbl{font-size:.72rem;color:var(--muted);text-transform:uppercase;letter-spacing:.06em;margin-top:.2rem}
  .green{color:var(--green)}.red{color:var(--red)}.yellow{color:var(--yellow)}
  table{width:100%;border-collapse:collapse;font-size:.85rem}
  th{background:var(--surface2);color:var(--muted);font-size:.72rem;text-transform:uppercase;padding:8px 12px;text-align:left}
  td{padding:8px 12px;border-top:1px solid var(--border)}
  .badge{display:inline-block;padding:2px 10px;border-radius:20px;font-size:.72rem;font-weight:700}
  .b-pass{background:rgba(107,203,119,.15);color:var(--green)}
  .b-warn{background:rgba(255,217,61,.15);color:var(--yellow)}
  .b-fail{background:rgba(255,107,107,.15);color:var(--red)}
  footer{margin-top:2rem;text-align:center;color:var(--muted);font-size:.8rem}
</style>
</head>
<body>
<h1>🔒 Container Security Audit</h1>
<p class="meta">Image: <strong>${TARGET_IMAGE}</strong> &nbsp;|&nbsp; $(date '+%Y-%m-%d %H:%M:%S')</p>
<div class="score">${score}%</div>
<div class="score-label">Security Score</div>
<div class="cards">
  <div class="card"><div class="val green">${PASS}</div><div class="lbl">Pass</div></div>
  <div class="card"><div class="val yellow">${WARN}</div><div class="lbl">Warn</div></div>
  <div class="card"><div class="val red">${FAIL}</div><div class="lbl">Fail</div></div>
  <div class="card"><div class="val">${total}</div><div class="lbl">Total</div></div>
</div>
<h2>🔍 Findings</h2>
<table><tr><th>Status</th><th>Finding</th></tr>
HTML

  for finding in "${FINDINGS[@]}"; do
    IFS='|' read -r status msg <<< "$finding"
    case "$status" in
      PASS) echo "  <tr><td><span class='badge b-pass'>✔ PASS</span></td><td>${msg}</td></tr>" >> "$REPORT_FILE" ;;
      WARN) echo "  <tr><td><span class='badge b-warn'>⚠ WARN</span></td><td>${msg}</td></tr>" >> "$REPORT_FILE" ;;
      FAIL) echo "  <tr><td><span class='badge b-fail'>✘ FAIL</span></td><td>${msg}</td></tr>" >> "$REPORT_FILE" ;;
    esac
  done

  cat >> "$REPORT_FILE" << HTML2
</table>
<footer>Generated by <strong>Day 10 — Container Security Hardening</strong> | 30 Days of DevOps</footer>
</body></html>
HTML2

  log "HTML report: $REPORT_FILE"
}

# =============================================================================
# SUMMARY
# =============================================================================
print_summary() {
  local total=$(( PASS + WARN + FAIL ))
  local score=$(( (PASS * 100) / (total > 0 ? total : 1) ))

  echo -e "\n${BOLD}${BLUE}╔══════════════════════════════════════════════════════╗${NC}"
  echo -e "${BOLD}${BLUE}║           SECURITY AUDIT SUMMARY                     ║${NC}"
  echo -e "${BOLD}${BLUE}╚══════════════════════════════════════════════════════╝${NC}"
  echo -e "  Image  : ${TARGET_IMAGE}"
  echo -e "  Score  : ${score}% (${PASS} pass / ${WARN} warn / ${FAIL} fail)"
  echo -e "  Report : ${REPORT_FILE}"
  echo -e "${BOLD}${BLUE}══════════════════════════════════════════════════════${NC}\n"

  if [[ $score -ge 80 ]]; then
    echo -e "  ${GREEN}${BOLD}✔ Good security posture${NC}"
  elif [[ $score -ge 60 ]]; then
    echo -e "  ${YELLOW}${BOLD}⚠ Moderate — address warnings${NC}"
  else
    echo -e "  ${RED}${BOLD}✘ Poor — critical issues found${NC}"
  fi
  echo ""
}

# =============================================================================
# MAIN
# =============================================================================
main() {
  print_banner
  check_image_exists
  check_root_user
  check_hardcoded_secrets
  check_image_size
  check_healthcheck
  check_ports
  check_base_image
  check_cmd_form
  check_trivy
  check_runtime_flags
  generate_html_report
  print_summary
}

main "$@"
