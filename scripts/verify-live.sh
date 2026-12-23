#!/usr/bin/env bash
#
# verify-live.sh — automated live verification of mdns-relay.
#
# Runs the leak test and the control test from docs/live-verification.md
# and prints OK / FAILED / SKIP for each check, with a short explanation
# when a check fails.
#
# Usage:
#   sudo scripts/verify-live.sh <service-iface> <discovery-iface>
#
# The service interface is where services originate; the discovery
# interface is where they become visible. The arguments must match the
# interface roles in the relay configuration, otherwise the test
# direction is wrong (the script checks this).
#
# Environment overrides:
#   MDNS_INJECT         path to the mdns-inject binary (default: PATH)
#   MDNS_RELAY_CONFIG   path to the relay config (default: /etc/mdns-relay.yaml)
#   VERIFY_RUNID        marker base for this run (default: generated)
#
# Exit code: 0 when all applicable checks pass, 1 when any check fails,
# 2 on usage error. SKIP means the check was not applicable (for example
# no IPv6 address on the interface) and does not affect the exit code.

set -u

SVC="${1:-${SVC:-}}"
DISC="${2:-${DISC:-}}"
MDNS_INJECT="${MDNS_INJECT:-mdns-inject}"
CFG="${MDNS_RELAY_CONFIG:-/etc/mdns-relay.yaml}"
RUNID="${VERIFY_RUNID:-r$(date +%s)$$}"

CHECKS=0
FAILURES=0
SKIPS=0

ok() {
  CHECKS=$((CHECKS + 1))
  printf '[OK]     %s\n' "$1"
}

fail() {
  CHECKS=$((CHECKS + 1))
  FAILURES=$((FAILURES + 1))
  printf '[FAILED] %s\n         %s\n' "$1" "$2"
}

skip() {
  CHECKS=$((CHECKS + 1))
  SKIPS=$((SKIPS + 1))
  printf '[SKIP]   %s\n         %s\n' "$1" "$2"
}

fatal() {
  fail "$1" "$2"
  echo
  echo "RESULT: FAILED — cannot continue."
  exit 1
}

if [ -z "$SVC" ] || [ -z "$DISC" ]; then
  echo "usage: sudo $0 <service-iface> <discovery-iface>" >&2
  exit 2
fi

[ "$SVC" != "$DISC" ] \
  || fatal "precondition: interfaces" "service and discovery interface must differ (both given as $SVC)"

# --- preconditions --------------------------------------------------------

[ "$(id -u)" = "0" ] \
  || fatal "precondition: root" "this script must run as root (tcpdump and SO_BINDTODEVICE require privileges); retry with: sudo $0 $SVC $DISC"

command -v ip >/dev/null 2>&1 \
  || fatal "precondition: tools" "ip command not found (iproute2 is required)"
command -v tcpdump >/dev/null 2>&1 \
  || fatal "precondition: tools" "tcpdump not found"

case "$MDNS_INJECT" in
  */*)
    [ -x "$MDNS_INJECT" ] \
      || fatal "precondition: tools" "mdns-inject is not executable at $MDNS_INJECT"
    ;;
  *)
    command -v "$MDNS_INJECT" >/dev/null 2>&1 \
      || fatal "precondition: tools" "mdns-inject not found in PATH; build it with: go build -o mdns-inject ./cmd/mdns-inject && sudo cp mdns-inject /usr/local/bin/"
    ;;
esac
ok "precondition: tools (ip, tcpdump, mdns-inject)"

ip link show "$SVC" >/dev/null 2>&1 \
  || fatal "precondition: interfaces" "service interface $SVC does not exist"
ip link show "$DISC" >/dev/null 2>&1 \
  || fatal "precondition: interfaces" "discovery interface $DISC does not exist"
ok "precondition: interfaces exist (service=$SVC, discovery=$DISC)"

# The configured roles must match the arguments, otherwise the test
# direction is wrong and every result would be misleading.
if [ -r "$CFG" ]; then
  CFG_SVC=$(grep -E '^[[:space:]]*service_interface:' "$CFG" | awk '{print $2}')
  CFG_DISC=$(grep -E '^[[:space:]]*discovery_interface:' "$CFG" | awk '{print $2}')
  if [ -n "$CFG_SVC" ] && [ -n "$CFG_DISC" ]; then
    if [ "$CFG_SVC" = "$SVC" ] && [ "$CFG_DISC" = "$DISC" ]; then
      ok "precondition: config roles match $CFG"
    else
      fatal "precondition: config roles" "$CFG has service_interface=$CFG_SVC and discovery_interface=$CFG_DISC, but the arguments are service=$SVC discovery=$DISC — the test direction would be wrong"
    fi
  fi
fi

# The avahi reflector forwards responses itself and would invalidate the
# attribution of a leak.
if [ -r /etc/avahi/avahi-daemon.conf ] \
  && grep -Eq '^[[:space:]]*enable-reflector[[:space:]]*=[[:space:]]*yes' /etc/avahi/avahi-daemon.conf; then
  fatal "precondition: avahi reflector" "enable-reflector=yes in /etc/avahi/avahi-daemon.conf — avahi would forward responses itself and confuse leak attribution; disable it first (docs/live-verification.md section 4)"
fi

if command -v systemctl >/dev/null 2>&1; then
  systemctl is-active --quiet mdns-relay 2>/dev/null \
    || fatal "precondition: mdns-relay service" "mdns-relay is not active; start it with: sudo systemctl start mdns-relay"
  ok "precondition: mdns-relay service is active"
fi

# --- capabilities ----------------------------------------------------------

has_ipv6() {
  ip -6 addr show dev "$1" 2>/dev/null | grep -q 'inet6 '
}

DISC6=0
SVC6=0
has_ipv6 "$DISC" && DISC6=1
has_ipv6 "$SVC" && SVC6=1

# Packet logging must be enabled for the relay-log checks (docs section 4).
LOGGING=0
if [ -r "$CFG" ] \
  && grep -Eq '^[[:space:]]*log_packets:[[:space:]]*true' "$CFG" \
  && grep -Eq '^[[:space:]]*level:[[:space:]]*debug' "$CFG"; then
  LOGGING=1
fi

# --- helpers ---------------------------------------------------------------

WORK=$(mktemp -d /tmp/mdns-verify.XXXXXX) || exit 1
PIDS=""
CAP_PID=""

cleanup() {
  for p in $PIDS; do
    kill -INT "$p" 2>/dev/null
  done
}
trap cleanup EXIT

start_cap() {
  # start_cap <iface> <pcap> — sets CAP_PID; returns 1 if tcpdump dies.
  tcpdump -n -i "$1" -w "$2" 'udp port 5353' >/dev/null 2>&1 &
  CAP_PID=$!
  PIDS="$PIDS $CAP_PID"
  sleep 1 # let tcpdump bind before injecting
  kill -0 "$CAP_PID" 2>/dev/null
}

stop_cap() {
  # stop_cap <pid> — SIGINT lets tcpdump flush the capture and exit
  # cleanly. If it is still alive after a grace period (for example
  # hung), fall back to SIGTERM. wait reaps the process either way.
  kill -INT "$1" 2>/dev/null
  sleep 1
  kill -TERM "$1" 2>/dev/null
  wait "$1" 2>/dev/null
}

pcap_has() {
  # pcap_has <pcap> <marker>
  tcpdump -A -n -r "$1" 2>/dev/null | grep -qi "$2"
}

inject() {
  # inject <iface> <marker> [6] — prints injector output, returns its status.
  if [ "${3:-}" = "6" ]; then
    "$MDNS_INJECT" -iface "$1" -marker "$2" -6 -count 3 -interval 500ms 2>&1
  else
    "$MDNS_INJECT" -iface "$1" -marker "$2" -count 3 -interval 500ms 2>&1
  fi
}

START_STR=$(date '+%Y-%m-%d %H:%M:%S')

relay_log_has() {
  # relay_log_has <message> <socket-field>
  journalctl -u mdns-relay --since "$START_STR" --no-pager 2>/dev/null \
    | grep "$1" | grep -q "$2"
}

check_log() {
  # check_log <label> <message> <socket-field> <family-gate> <gate-reason>
  if [ "$4" = "0" ]; then
    skip "$1" "$5"
    return
  fi
  if [ "$LOGGING" = "0" ]; then
    skip "$1" "packet logging not enabled in $CFG (set logging.log_packets: true and level: debug, docs section 4)"
    return
  fi
  if ! command -v journalctl >/dev/null 2>&1; then
    skip "$1" "journalctl not found"
    return
  fi
  if relay_log_has "$2" "$3"; then
    ok "$1"
  else
    fail "$1" "no '$2' entry with $3 since test start — the relay may not have received the packet (compare with the sanity check), or logging is not active"
  fi
}

LEAK4="lk4$RUNID"
LEAK6="lk6$RUNID"
CTRL4="ct4$RUNID"
CTRL6="ct6$RUNID"

# --- phase 1: leak test ----------------------------------------------------
# Inject on the discovery interface. The marker must NOT appear on the
# service interface. The sanity capture on the discovery interface proves
# the injection reached the wire — without it, a "pass" is meaningless.

echo "== Phase 1: leak test — inject on $DISC, watch $SVC =="

start_cap "$SVC" "$WORK/svc.pcap" \
  || fatal "capture setup" "tcpdump failed to start on $SVC — is the interface up?"
SVC_PID=$CAP_PID
start_cap "$DISC" "$WORK/disc0.pcap" \
  || fatal "capture setup" "tcpdump failed to start on $DISC — is the interface up?"
DISC0_PID=$CAP_PID

INJ4_OK=1
INJ4_ERR=""
if ! INJ4_OUT=$(inject "$DISC" "$LEAK4"); then
  INJ4_OK=0
  INJ4_ERR=$(printf '%s\n' "$INJ4_OUT" | tail -1)
fi

INJ6_OK=1
INJ6_ERR=""
if [ "$DISC6" = "1" ]; then
  if ! INJ6_OUT=$(inject "$DISC" "$LEAK6" 6); then
    INJ6_OK=0
    INJ6_ERR=$(printf '%s\n' "$INJ6_OUT" | tail -1)
  fi
fi

sleep 2 # let any wrongly forwarded packets arrive
stop_cap "$SVC_PID"
stop_cap "$DISC0_PID"

# Sanity IPv4.
if [ "$INJ4_OK" = "0" ]; then
  fail "sanity IPv4: injection on $DISC" "injector failed: $INJ4_ERR"
  SANE4=0
elif pcap_has "$WORK/disc0.pcap" "$LEAK4"; then
  ok "sanity IPv4: marker observed on $DISC (injection reached the wire)"
  SANE4=1
else
  fail "sanity IPv4: marker not observed on $DISC" "injection did not reach the wire — check that $DISC has an IPv4 address and that multicast works on it"
  SANE4=0
fi

# Leak IPv4 — only meaningful when the sanity check passed.
if [ "$SANE4" = "1" ]; then
  if pcap_has "$WORK/svc.pcap" "$LEAK4"; then
    fail "leak test IPv4" "LEAK: marker injected on $DISC appeared on $SVC — the relay forwarded a discovery response to the service segment"
  else
    ok "leak test IPv4: no marker on $SVC (discovery responses are dropped)"
  fi
else
  skip "leak test IPv4" "sanity check failed — a pass here would be meaningless"
fi

# Sanity and leak IPv6.
if [ "$DISC6" = "0" ]; then
  skip "sanity IPv6" "no IPv6 address on $DISC"
  skip "leak test IPv6" "no IPv6 address on $DISC"
  SANE6=0
else
  if [ "$INJ6_OK" = "0" ]; then
    fail "sanity IPv6: injection on $DISC" "injector failed: $INJ6_ERR"
    SANE6=0
  elif pcap_has "$WORK/disc0.pcap" "$LEAK6"; then
    ok "sanity IPv6: marker observed on $DISC (injection reached the wire)"
    SANE6=1
  else
    fail "sanity IPv6: marker not observed on $DISC" "injection did not reach the wire — check that $DISC has an IPv6 address and that multicast works on it"
    SANE6=0
  fi

  if [ "$SANE6" = "1" ]; then
    if pcap_has "$WORK/svc.pcap" "$LEAK6"; then
      fail "leak test IPv6" "LEAK: marker injected on $DISC appeared on $SVC — the relay forwarded a discovery response to the service segment"
    else
      ok "leak test IPv6: no marker on $SVC (discovery responses are dropped)"
    fi
  else
    skip "leak test IPv6" "sanity check failed — a pass here would be meaningless"
  fi
fi

# Relay log corroboration for phase 1.
check_log "relay log IPv4: drop logged on discovery-ipv4" \
  "packet dropped" "socket=discovery-ipv4" 1 ""
check_log "relay log IPv6: drop logged on discovery-ipv6" \
  "packet dropped" "socket=discovery-ipv6" "$DISC6" "no IPv6 address on $DISC"

# --- phase 2: control test -------------------------------------------------
# Inject on the service interface. The marker MUST appear on the discovery
# interface. Without this control, "no leak" is indistinguishable from
# "relay is broken".

echo
echo "== Phase 2: control test — inject on $SVC, watch $DISC =="

start_cap "$DISC" "$WORK/disc.pcap" \
  || fatal "capture setup" "tcpdump failed to start on $DISC — is the interface up?"
DISC_PID=$CAP_PID

INJC4_OK=1
INJC4_ERR=""
if ! INJC4_OUT=$(inject "$SVC" "$CTRL4"); then
  INJC4_OK=0
  INJC4_ERR=$(printf '%s\n' "$INJC4_OUT" | tail -1)
fi

INJC6_OK=1
INJC6_ERR=""
if [ "$SVC6" = "1" ]; then
  if ! INJC6_OUT=$(inject "$SVC" "$CTRL6" 6); then
    INJC6_OK=0
    INJC6_ERR=$(printf '%s\n' "$INJC6_OUT" | tail -1)
  fi
fi

sleep 2
stop_cap "$DISC_PID"

if [ "$INJC4_OK" = "0" ]; then
  fail "control test IPv4: injection on $SVC" "injector failed: $INJC4_ERR"
elif pcap_has "$WORK/disc.pcap" "$CTRL4"; then
  ok "control test IPv4: marker forwarded from $SVC to $DISC (forward path works)"
else
  fail "control test IPv4" "marker injected on $SVC did not appear on $DISC — forward path broken; check the relay log for filter drops (all records stripped) or socket errors"
fi

if [ "$SVC6" = "0" ]; then
  skip "control test IPv6" "no IPv6 address on $SVC"
else
  if [ "$INJC6_OK" = "0" ]; then
    fail "control test IPv6: injection on $SVC" "injector failed: $INJC6_ERR"
  elif pcap_has "$WORK/disc.pcap" "$CTRL6"; then
    ok "control test IPv6: marker forwarded from $SVC to $DISC (forward path works)"
  else
    fail "control test IPv6" "marker injected on $SVC did not appear on $DISC — forward path broken; check the relay log for filter drops (all records stripped) or socket errors"
  fi
fi

# Relay log corroboration for phase 2.
check_log "relay log IPv4: forward logged on service-ipv4" \
  "packet forwarded" "socket=service-ipv4" 1 ""
check_log "relay log IPv6: forward logged on service-ipv6" \
  "packet forwarded" "socket=service-ipv6" "$SVC6" "no IPv6 address on $SVC"

# --- summary ---------------------------------------------------------------

echo
echo "captures kept in $WORK (svc.pcap, disc0.pcap, disc.pcap)"
echo
if [ "$FAILURES" -eq 0 ]; then
  echo "RESULT: OK — $CHECKS checks, 0 failed, $SKIPS skipped"
  exit 0
else
  echo "RESULT: FAILED — $CHECKS checks, $FAILURES failed, $SKIPS skipped"
  exit 1
fi
