#!/bin/bash
# nm-restart.sh — restart NetworkManager without stranding the PPPoE WAN.
#
# A bare `systemctl restart NetworkManager` orphans pppd: the BNG keeps that
# session, so the redial never gets a PADO and the internet is gone until a
# reboot (2026-12-24). Bringing bb-wan-pppoe down first makes pppd exit and
# release the session; NM then autoconnects it on startup. Expect ~30-60 s
# of WAN loss — warn anyone on the LAN first.
set -u
CONN=bb-wan-pppoe
IF=ppp0
WAIT=90     # PPPoE needs up to two 30 s discovery timeouts (see isp-select.sh)
LOG=/var/log/beaconbutty/isp-cutover.log
say(){ echo "[$(date '+%F %T')] nm-restart: $*" | tee -a "$LOG"; }

[ "$EUID" -eq 0 ] || { echo "run as root"; exit 1; }

wait_up(){
  local i
  for i in $(seq 1 "$WAIT"); do
    ip -4 addr show "$IF" 2>/dev/null | grep -q 'inet ' && ip route show default | grep -q "dev $IF" && return 0
    sleep 1
  done
  return 1
}

was_up=0
nmcli -t -f NAME con show --active | grep -qx "$CONN" && was_up=1
if [ "$was_up" = 1 ]; then
  nmcli con down "$CONN" >/dev/null && say "$CONN down (pppd exits, BNG session released)"
fi
systemctl restart NetworkManager && say "NetworkManager restarted"
# Any pppd still alive now is an orphan holding the BNG session.
if pkill -x pppd 2>/dev/null; then say "killed orphaned pppd"; sleep 2; fi
[ "$was_up" = 1 ] || { say "$CONN was not active; left down"; exit 0; }

wait_up || { nmcli con up "$CONN" >/dev/null 2>&1; wait_up; } || { say "FAIL: $IF not up after redial — try: nmcli con up $CONN; pgrep -a pppd"; exit 1; }
say "$IF up: $(ip -4 addr show "$IF" | awk '/inet /{print $2}')"
