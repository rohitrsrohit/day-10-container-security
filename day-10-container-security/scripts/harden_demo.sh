#!/bin/bash
# =============================================================================
# Container Hardening Demo
# Day 10 — 30 Days of DevOps
# Demonstrates secure vs insecure docker run commands side by side
# =============================================================================

set -uo pipefail

RED='\033[0;31m';  YELLOW='\033[1;33m'; GREEN='\033[0;32m'
BLUE='\033[0;34m'; CYAN='\033[0;36m';  BOLD='\033[1m'; NC='\033[0m'

ok()      { echo -e "${GREEN}  ✔  $*${NC}"; }
bad()     { echo -e "${RED}  ✘  $*${NC}"; }
info()    { echo -e "${BLUE}  ℹ  $*${NC}"; }
section() { echo -e "\n${BOLD}${CYAN}── $* ──────────────────────────────────────────${NC}"; }

IMAGE="${1:-alpine:latest}"

echo -e "\n${BOLD}${BLUE}╔══════════════════════════════════════════════════════╗${NC}"
echo -e "${BOLD}${BLUE}║       CONTAINER HARDENING DEMO                       ║${NC}"
echo -e "${BOLD}${BLUE}╚══════════════════════════════════════════════════════╝${NC}"
echo -e "  Image: ${IMAGE}\n"

# =============================================================================
# DEMO 1 — Root vs Non-Root
# =============================================================================
section "Demo 1 — Root vs Non-Root User"

bad "INSECURE — Running as root:"
echo "    docker run --rm ${IMAGE} id"
docker run --rm "$IMAGE" id 2>/dev/null || true

echo ""
ok "SECURE — Running as non-root user:"
echo "    docker run --rm --user 1001:1001 ${IMAGE} id"
docker run --rm --user 1001:1001 "$IMAGE" id 2>/dev/null || \
  info "(requires user to exist in image)"

# =============================================================================
# DEMO 2 — Read-Only Filesystem
# =============================================================================
section "Demo 2 — Read-Only Filesystem"

bad "INSECURE — Writable filesystem (default):"
echo "    docker run --rm ${IMAGE} sh -c 'echo hack > /hack.txt && echo WRITABLE'"
docker run --rm "$IMAGE" sh -c "echo hack > /hack.txt && echo 'Filesystem is WRITABLE'" 2>/dev/null || true

echo ""
ok "SECURE — Read-only filesystem:"
echo "    docker run --rm --read-only --tmpfs /tmp ${IMAGE} sh -c '...'"
docker run --rm \
  --read-only \
  --tmpfs /tmp:rw,size=64m \
  "$IMAGE" \
  sh -c "echo test > /tmp/ok.txt && echo 'OK: /tmp writable (tmpfs)' && \
         echo hack > /hack.txt 2>&1 && echo 'INSECURE' || echo 'GOOD: / is read-only'" 2>/dev/null || true

# =============================================================================
# DEMO 3 — Capability Dropping
# =============================================================================
section "Demo 3 — Linux Capabilities"

bad "INSECURE — All capabilities (default):"
echo "    docker run --rm ${IMAGE} sh -c 'cat /proc/self/status | grep CapEff'"
docker run --rm "$IMAGE" \
  sh -c "cat /proc/self/status 2>/dev/null | grep CapEff || echo 'Cap info not available'" 2>/dev/null | \
  while read -r l; do echo "    $l"; done

echo ""
ok "SECURE — All capabilities dropped:"
echo "    docker run --rm --cap-drop=ALL ${IMAGE} sh -c 'cat /proc/self/status | grep CapEff'"
docker run --rm --cap-drop=ALL "$IMAGE" \
  sh -c "cat /proc/self/status 2>/dev/null | grep CapEff || echo '    CapEff: 0000000000000000 (no capabilities)'" 2>/dev/null | \
  while read -r l; do echo "    $l"; done

# =============================================================================
# DEMO 4 — No New Privileges
# =============================================================================
section "Demo 4 — Privilege Escalation Prevention"

info "Without --no-new-privileges: setuid binaries can escalate privileges"
ok "SECURE — Prevent privilege escalation:"
echo "    docker run --rm --no-new-privileges ${IMAGE} id"
docker run --rm --no-new-privileges "$IMAGE" id 2>/dev/null || true

# =============================================================================
# DEMO 5 — Resource Limits
# =============================================================================
section "Demo 5 — Resource Limits (prevent DoS)"

bad "INSECURE — No limits (can consume all host resources):"
echo "    docker run --rm ${IMAGE} sh -c 'echo no limits'"

echo ""
ok "SECURE — CPU + Memory limits:"
echo "    docker run --rm --memory=128m --cpus=0.5 ${IMAGE} sh -c 'echo limited'"
docker run --rm \
  --memory=128m \
  --cpus=0.5 \
  "$IMAGE" \
  sh -c "echo 'Container is limited to 128MB RAM and 0.5 CPU core'" 2>/dev/null || true

# =============================================================================
# DEMO 6 — Security Options
# =============================================================================
section "Demo 6 — Security Options (seccomp / AppArmor)"

info "seccomp: restricts which syscalls a container can make"
info "AppArmor: MAC policy to restrict file/network access"

ok "SECURE — Custom seccomp profile:"
echo "    docker run --rm --security-opt seccomp=configs/seccomp-profile.json ${IMAGE}"
echo "    (seccomp profile blocks dangerous syscalls like ptrace, mount)"

ok "SECURE — No new privileges flag:"
echo "    docker run --rm --security-opt no-new-privileges:true ${IMAGE}"

docker run --rm \
  --security-opt no-new-privileges:true \
  "$IMAGE" \
  sh -c "echo 'Running with no-new-privileges'" 2>/dev/null || true

# =============================================================================
# DEMO 7 — Full Hardened Run Command
# =============================================================================
section "Demo 7 — Complete Hardened Run Command"

ok "SECURE — Production-grade docker run:"
cat << 'EOF'

  docker run \
    --read-only \                        # read-only root filesystem
    --tmpfs /tmp:rw,size=64m \           # writable RAM-only /tmp
    --user 1001:1001 \                   # non-root user
    --cap-drop=ALL \                     # drop all Linux capabilities
    --cap-add=NET_BIND_SERVICE \         # add back only what's needed
    --no-new-privileges \                # no privilege escalation
    --security-opt no-new-privileges:true \
    --memory=256m \                      # max 256MB RAM
    --cpus=1.0 \                         # max 1 CPU core
    --pids-limit=100 \                   # max 100 processes
    --network my-app-net \               # specific network, not default
    -e DB_PASSWORD="${DB_PASSWORD}" \    # secrets via env at runtime
    -p 8080:3000 \                       # map unprivileged internal port
    day10-secure:latest

EOF

echo ""
echo -e "${BOLD}${CYAN}Security Layers Summary:${NC}"
echo "  1. Non-root user        → user namespace isolation"
echo "  2. --read-only          → no filesystem modification"
echo "  3. --cap-drop=ALL       → minimal Linux privileges"
echo "  4. --no-new-privileges  → no setuid escalation"
echo "  5. Resource limits      → no DoS via resource exhaustion"
echo "  6. Specific network     → network segmentation"
echo "  7. seccomp profile      → syscall filtering"
echo "  8. Runtime secrets      → no secrets in image layers"
echo ""
