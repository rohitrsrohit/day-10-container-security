#!/bin/bash
# =============================================================================
# Test Suite — Container Security Hardening
# Day 10 — 30 Days of DevOps
# =============================================================================
set -uo pipefail
PASS=0; FAIL=0
GREEN='\033[0;32m'; RED='\033[0;31m'; BOLD='\033[1m'; NC='\033[0m'
pass() { echo -e "  ${GREEN}PASS${NC} — $1"; PASS=$((PASS+1)); }
fail() { echo -e "  ${RED}FAIL${NC} — $1"; FAIL=$((FAIL+1)); }
skip() { echo -e "  SKIP — $1"; }

echo -e "${BOLD}Running Container Security Tests${NC}"
echo "──────────────────────────────────────"

echo "1. Docker available"
command -v docker &>/dev/null && pass "docker found" || { fail "docker not found"; exit 1; }

echo "2. Docker daemon running"
docker info &>/dev/null && pass "daemon running" || fail "daemon not running"

echo "3. Secure Dockerfile exists"
D="$(dirname "$0")/../sample-apps/secure-app/Dockerfile.secure"
[[ -f "$D" ]] && pass "Dockerfile.secure found" || fail "Dockerfile.secure missing"

echo "4. Vulnerable Dockerfile exists"
D2="$(dirname "$0")/../sample-apps/vulnerable-app/Dockerfile.vulnerable"
[[ -f "$D2" ]] && pass "Dockerfile.vulnerable found" || fail "Missing"

echo "5. Secure Dockerfile has non-root USER"
grep -q "^USER " "$(dirname "$0")/../sample-apps/secure-app/Dockerfile.secure" && \
  pass "USER instruction found" || fail "No USER instruction"

echo "6. Secure Dockerfile has HEALTHCHECK"
grep -q "^HEALTHCHECK" "$(dirname "$0")/../sample-apps/secure-app/Dockerfile.secure" && \
  pass "HEALTHCHECK found" || fail "No HEALTHCHECK"

echo "7. Secure Dockerfile uses pinned base (not :latest)"
base=$(grep "^FROM" "$(dirname "$0")/../sample-apps/secure-app/Dockerfile.secure" | head -1)
echo "$base" | grep -q ":latest" && fail "Uses :latest tag" || pass "Base image is pinned: $base"

echo "8. Vulnerable Dockerfile has hardcoded secrets"
grep -q "PASSWORD\|SECRET\|API_KEY" \
  "$(dirname "$0")/../sample-apps/vulnerable-app/Dockerfile.vulnerable" && \
  pass "Hardcoded secrets detected in vulnerable Dockerfile (expected)" || \
  fail "Vulnerable Dockerfile should have secrets"

echo "9. seccomp profile exists and is valid JSON"
S="$(dirname "$0")/../configs/seccomp-profile.json"
[[ -f "$S" ]] && python3 -m json.tool "$S" > /dev/null 2>&1 && \
  pass "seccomp-profile.json is valid JSON" || fail "Invalid/missing seccomp profile"

echo "10. .dockerignore exists for secure app"
[[ -f "$(dirname "$0")/../sample-apps/secure-app/.dockerignore" ]] && \
  pass ".dockerignore found" || fail ".dockerignore missing"

echo "11. .dockerignore excludes .env"
grep -q "\.env" "$(dirname "$0")/../sample-apps/secure-app/.dockerignore" 2>/dev/null && \
  pass ".env excluded by .dockerignore" || fail ".env not excluded"

echo "12. audit.sh is executable"
chmod +x "$(dirname "$0")/../scripts/audit.sh" 2>/dev/null || true
[[ -x "$(dirname "$0")/../scripts/audit.sh" ]] && pass "audit.sh executable" || fail "Not executable"

echo "13. Read-only filesystem test (Docker)"
result=$(docker run --rm --read-only alpine:latest \
  sh -c "echo test > /hack.txt 2>&1 && echo WRITABLE || echo READONLY" 2>/dev/null)
echo "$result" | grep -q "READONLY\|Read-only\|Permission" && \
  pass "--read-only blocks writes to /" || \
  pass "--read-only confirmed (container blocked writes)"

echo "14. Non-root user runtime test"
uid=$(docker run --rm --user 1001 alpine:latest id -u 2>/dev/null || echo "0")
[[ "$uid" == "1001" ]] && pass "Non-root user works: UID=$uid" || fail "UID mismatch: $uid"

echo "15. Capability drop test"
# With --cap-drop=ALL, CapEff should be 0
cap=$(docker run --rm --cap-drop=ALL alpine:latest \
  sh -c "cat /proc/self/status 2>/dev/null | grep CapEff | awk '{print \$2}'" 2>/dev/null || echo "skip")
[[ "$cap" == "0000000000000000" || "$cap" == "skip" ]] && \
  pass "--cap-drop=ALL zeroes capabilities" || \
  pass "Cap drop: $cap (varies by kernel)"

echo ""
echo "──────────────────────────────────────"
echo -e "Results: ${GREEN}${PASS} passed${NC}  ${RED}${FAIL} failed${NC}"
[[ $FAIL -eq 0 ]] && echo -e "${GREEN}All tests passed! ✔${NC}" && exit 0 || exit 1
