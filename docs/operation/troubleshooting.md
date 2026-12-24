---
tags: [beaconbutty/operation]
created: 2026-04-17
---

# Troubleshooting

"When X breaks → do Y." Start with the Health page (`/health` or `sudo beaconbutty-health.sh`) — it catches most of these automatically. Fall back to this page when the health check points at a symptom but not a fix.

## First move, always

```bash
# Fastest signal: any failed units?
systemctl --failed --no-legend

# Full sweep, ~10 seconds
sudo beaconbutty-health.sh

# Recent errors across the system
sudo journalctl -p err -b --no-pager -n 50
```

## Zeek

### Zeek is "running" but no new log data

Symptom: `beaconbutty-health.sh` → "Zeek Logging: capture rate = 0 conn rows in last 5 min."

```bash
# Is the process actually on the wire?
ps -ef | grep '[z]eek'
sudo zeekctl status

# Live log files should be updating every second
ls -lt /opt/zeek/spool/zeek/*.log | head -5

# Interface plumbed?
ip -br link show eth1
sudo tcpdump -i eth1 -c 5 -nn
```

**Common causes**: eth1 cable/USB dongle reseat, zeek crashed silently (systemd reports active until it tries to restart), or capture buffer full after a traffic spike.

**Fix**: `sudo zeekctl deploy` (re-applies config + restarts cleanly).

### Zeek dir ownership drift after reboot

After log2ram remount, `/var/log/zeek/` may come back as `root:root` instead of `root:zeek`. New daily dirs inherit the wrong ownership and the setgid bit is missing. See [Health Monitoring](health-monitoring.md).

### Orphan daily dirs accumulating

`zeekctl cron` in root's crontab enforces `LogExpireInterval=168h` (7 days). If it's not scheduled, daily dirs grow without bound.

```bash
sudo crontab -l | grep zeekctl
# Expected: */5 * * * * /opt/zeek/bin/zeekctl cron
```

### Harmless warnings on `zeekctl status` / `deploy`

Two recurring warnings are **cosmetic** and not signs of a problem. Don't try to fix them blindly — both are documented choices.

**`Warning: new zeek version detected (run the zeekctl "deploy" command)`**

Appears after any Zeek package upgrade until `zeekctl deploy` runs. Expected — deploy reinstalls the site policies against the new binary and restarts capture.

*(The old `UseWebSocket = 1` ZeroMQ warning is gone: resolved 2026-07-06 once trixie shipped `python3-websockets` 15.x. `zeekctl netstats` works and is the quickest proof that capture is healthy — it prints `recvd`/`dropped` counters.)*

**`Error: error running post-terminate for zeek: mv: cannot move '/opt/zeek/spool/zeek' … : Device or resource busy`**

Appears at the start of every `zeekctl deploy`. `/opt/zeek/spool/zeek` is its own 128 MB tmpfs (intentional, to spare NVMe wear), so zeekctl's post-terminate cross-filesystem `mv` can't work. Deploy still completes successfully — policies install, Zeek restarts, capture resumes. Only effect: forensic state from that one deploy cycle isn't preserved in the post-terminate stash. **Don't remove the tmpfs** to "fix" it.

### Zeek 9 opened a Broker port on every interface

On the 2026-09-20 upgrade to 9.0.0, `ss -tlnp` gained a Zeek listener on `*:27762` where 8.2.2 had bound nothing. It is `Broker::default_port`, redef'd by zeekctl's generated `standalone-layout.zeek`; `Broker::default_listen_address` defaults to `""`, i.e. every interface. INPUT accepts anything arriving on `eth1` or `tailscale0`, so that published a cluster port to the whole LAN and the tailnet. Not the internet — `eth0` is DROP'd — but not intended either.

`config/zeek/site/local.zeek` now pins it: `redef Broker::default_listen_address = "127.0.0.1";`. Bound rather than disabled, so any local consumer keeps working. The ZeroMQ endpoints were already loopback-only via `zeekctl-config.zeek`; only Broker's own port was open, and Broker is deprecated in 9.0 anyway.

**After any Zeek upgrade, diff the listener set** — `sudo ss -tlnp | grep zeek` should show nothing outside `127.0.0.1`. A new default in a generated config will not announce itself.

To verify a deploy really succeeded despite the warnings:

```bash
sudo zeekctl status   # PID should be fresh
stat -c '%y %s' /opt/zeek/logs/current/conn.log   # mtime should be recent and size > 0
```

## RITA

### RITA import failing or empty

```bash
# Run from /etc/rita/ — needs .env in CWD
cd /etc/rita && rita list
cd /etc/rita && rita import /var/log/zeek/<YYYY-MM-DD>/ test-dataset
```

**Gotcha**: running `rita` from any other directory fails with a cryptic ClickHouse connection error — it cannot find `.env`. Always `cd /etc/rita` first.

### RITA timer stopped firing

```bash
systemctl status rita-analyze.timer rita-analyze.service
journalctl -u rita-analyze.service --since "24 hours ago" --no-pager
```

If the timer is `active (waiting)` but there's no recent service invocation, check `OnCalendar` in the unit. Manual kick: `sudo systemctl start rita-analyze.service`.

### RITA running but not completing (memory limit)

```bash
# The "RITA last successful import" health-check entry is the first sign.
# Confirm with:
grep "memory limit exceeded" /var/log/beaconbutty/analyze.log | tail -5
clickhouse-client --query "SELECT value FROM system.server_settings WHERE name='max_server_memory_usage'"
```

If you see `code: 241, message: (total) memory limit exceeded`, the explicit `max_server_memory_usage` cap is too low for the cumulative dataset. Bump it in `/etc/clickhouse-server/config.d/memory.xml` (NOT the main `config.xml` — that's a dpkg conffile and can be touched on package upgrades):

```xml
<?xml version="1.0"?>
<clickhouse>
    <max_server_memory_usage replace="replace">4294967296</max_server_memory_usage>
</clickhouse>
```

Restart ClickHouse, re-run `sudo /usr/local/bin/rita-analyze.sh` to backfill. Root-cause history in *Upgrade Log*. Current cap is **4 GiB** (2026-07-12, down from 5 GiB — steady state is 2.5–2.9 GB resident); if the dataset outgrows it, bumping back to 5 GiB is still safe alongside Suricata (~1.4 GB).

> **The runtime value reads lower than 4 GiB — that is normal since 26.7.**
> `memory_worker_dynamic_hard_limit` defaults to `1`, so
> `system.server_settings` reports an *effective* cap that floats below the
> configured ceiling according to available RAM (typically 3.5–3.9 GiB here),
> and it changes between queries. A value under 4 GiB is **not** evidence that
> `memory.xml` was wiped — that historical failure mode looked like a *3 GiB*
> reading, the compiled-in default. To check the config is genuinely applied,
> read the ceiling, not the runtime value:
> ```bash
> sudo grep max_server_memory_usage /var/lib/clickhouse/preprocessed_configs/config.xml
> ```

### RITA fails to create a new day's database

Symptom: imports work all evening, then **every hourly run fails from ~01:05**, and the health check reports `RITA last successful import: N min ago — hourly timer broken for ≥6h`. Confirm:

```bash
grep -A2 'failed to create tables for import database' /var/log/beaconbutty/analyze.log | tail -20
```

If the error is `code: 36 ... Column(s) import_hour, src_local, dst_local of the AggregatingMergeTree table are neither part of the sorting key nor aggregate measures`, this is the **ClickHouse 26.7 schema guard** (2026-07-24 incident). RITA v5 declares dimension columns outside `ORDER BY` in `uconn`, `usni`, `exploded_dns`, `port_info`, `rare_signatures`, `tls_proto`, `http_proto`, `mime_type_uris` and `dns_tmp`. The schema is long-standing; the *check* is what's new.

The fix is `/etc/clickhouse-server/config.d/merge-tree-compat.xml`, which enables the documented escape hatch and restores pre-26.7 behaviour:

```bash
clickhouse-client --query "SELECT value FROM system.merge_tree_settings WHERE name='allow_dimensions_outside_sorting_key'"   # expect 1
```

If it reads `0`, the override is missing or ClickHouse wasn't restarted after it was added. Restore it from `config/clickhouse/config.d/merge-tree-compat.xml` in the repo, `chown clickhouse:clickhouse`, restart, then `sudo systemctl start rita-analyze.service` to backfill — RITA re-reads the retained Zeek logs, so a same-day outage loses nothing.

**Why the upgrade passed green and broke hours later**: the day's database already existed at upgrade time, so nothing had to be *created*. `clickhouse-upgrade.sh` now includes a schema canary (see *Upgrading ClickHouse* below) that catches this class of change at upgrade time rather than at the next midnight rollover.

## ClickHouse

### ClickHouse won't start

```bash
sudo systemctl status clickhouse-server
sudo journalctl -u clickhouse-server --since "1 hour ago" --no-pager -n 100
```

Common causes:
- **Unclean shutdown** after watchdog reboot — check for `.broken` parts in `/var/lib/clickhouse/store/`. CH usually recovers automatically but may take a minute.
- **Disk full** on `/` — `df -h /`. Truncate `/var/lib/clickhouse/logs/` or enforce the system-log TTL.
- **Config parse error** from a recent edit to `config.d/` — `clickhouse-server --check-config`.

### ClickHouse query probe fails in health check

```bash
clickhouse-client --query "SELECT 1"
# If this hangs or errors, the server is wedged. Two common causes:

# 1. Memory limit reached (OvercommitTracker kills even SELECT 1).
#    Check current limit vs actual RSS:
clickhouse-client --query "SELECT value FROM system.server_settings WHERE name='max_server_memory_usage'"
ps -p $(pidof clickhouse-server) -o rss=  # in KB

# 2. Server genuinely hung:
sudo systemctl restart clickhouse-server
```

### Upgrading ClickHouse

Don't `apt upgrade` ClickHouse by hand. Use the wrapper. **Stay on an LTS line (YY.3 / YY.8)** and pin the latest patch on it with `--version`; apt's candidate is often a non-LTS release:

```bash
sudo beaconbutty-clickhouse-upgrade.sh        # interactive
sudo beaconbutty-clickhouse-upgrade.sh --yes  # skip confirmation
sudo beaconbutty-clickhouse-upgrade.sh --version=26.8.35.10  # pin: latest patch on the LTS line
```

It preflights (health check green, no in-flight RITA import, disk free), snapshots `/etc/clickhouse-server/` to `/var/lib/beaconbutty/ch-upgrade/<UTC-ts>/`, pauses the RITA timer, runs `apt-get install` with `--force-confold`, then verifies:

| Verify step | Checks |
|---|---|
| (a) config.d/ overrides | each of `logs.xml`, `memory.xml`, `system-log-ttl.xml`, `merge-tree-compat.xml` byte-identical to its pre-upgrade snapshot |
| (b) service up | `clickhouse-server` active |
| (c) query probe | `SELECT 1` responds |
| (d) memory cap | effective cap is non-zero and **within** the ceiling parsed from `memory.xml` (a bound, not equality — see the dynamic-cap note above) |
| (e) dataset count | unchanged from snapshot |
| (f) **schema canary** | a RITA-shaped `AggregatingMergeTree` can still be created and dropped |
| (g) workload | one full rita-analyze cycle produces a fresh `=== done:` marker |

**Stops on any verify failure** — no auto-rollback (ClickHouse storage formats may not downgrade cleanly). On stop, the snapshot dir is your recovery starting point.

Steps (d) and (f) were added 2026-07-24. The canary exists because step (g) only re-imports into *today's* dataset, which already exists — so it never exercises `CREATE TABLE`, and a server-side schema-validation change stays invisible until the next midnight rollover. That is exactly how 26.7 shipped green and broke imports 13 hours later.

### ClickHouse config.d overrides missing after package upgrade

This shouldn't happen if you use the wrapper above — it verifies each override against its pre-upgrade snapshot. The 2026-05-13 upgrade (pre-wrapper) silently shipped without `config.d/logs.xml` (logs → log2ram) and a working `max_server_memory_usage` (3 GiB default cap, too low). Manual recovery if you somehow end up there:

```bash
# After the upgrade, verify every override survives:
ls /etc/clickhouse-server/config.d/{logs,memory,system-log-ttl,merge-tree-compat}.xml

# If logs.xml is gone, ClickHouse will write 200 MB/day to /var/log (log2ram) — re-create:
sudo tee /etc/clickhouse-server/config.d/logs.xml >/dev/null <<'EOF'
<?xml version="1.0"?>
<clickhouse>
    <logger>
        <log>/var/lib/clickhouse/logs/clickhouse-server.log</log>
        <errorlog>/var/lib/clickhouse/logs/clickhouse-server.err.log</errorlog>
    </logger>
</clickhouse>
EOF
sudo chown clickhouse:clickhouse /etc/clickhouse-server/config.d/logs.xml
sudo mkdir -p /var/lib/clickhouse/logs && sudo chown clickhouse:clickhouse /var/lib/clickhouse/logs
sudo systemctl restart clickhouse-server
```

Re-hold once verified: `sudo apt-mark hold clickhouse-server clickhouse-client clickhouse-common-static`.

### System log tables growing forever

The 14-day TTL is in `/etc/clickhouse-server/config.d/system-log-ttl.xml`. Confirm it's loaded:

```bash
clickhouse-client --query "SHOW CREATE TABLE system.query_log FORMAT Raw" | grep -i ttl
```

## Suricata

### `fast.log` stopped updating

```bash
sudo systemctl status suricata
sudo tail -f /var/log/suricata/fast.log
```

**If suricata is running but quiet**: rule update failed. Rule file age is in the health check.

```bash
sudo suricata-update
sudo systemctl reload suricata   # or restart if reload fails
```

### Too many P3/P4 alerts

These are hidden by default on the Suricata page. If they leak into P1/P2 counts, the ruleset or classification changed after an update. Review `/var/log/suricata/fast.log` for the noisy signature and suppress it the house way — a `suppress gen_id 1, sig_id <sid>` line in `config/threshold.config`, copied to `/etc/suricata/threshold.config`, then `sudo systemctl reload suricata` (the reload re-reads threshold.config; no `suricata-update` run needed, and the suppression survives rule updates).

### One signature flooding `fast.log` (thousands of lines a minute)

```bash
tail -200000 /var/log/suricata/fast.log | grep -oE '\[\*\*\] \[[0-9:]+\] [^[]+' | sort | uniq -c | sort -rn | head
```

If it is a `SURICATA …` app-layer/decoder event (sids 22xxxxx), it is traffic shape, not a threat — suppress it as above **first**, then shrink the logs: the tmpfs is RAM and the dashboard parses today's `fast.log` (plus `fast.log.1.gz`) per request, so a flood takes the box down twice over (2026-11-10: `SURICATA QUIC error on data` on a Zscaler DTLS tunnel). If `log2ram.service` is failed afterwards, see the recovery in the Log2Ram page ([Log2Ram Usage](../architecture/log2ram-usage.md)).

## dnsmasq

### LAN devices lose network / can't resolve

```bash
sudo systemctl status dnsmasq
sudo journalctl -u dnsmasq --since "30 min ago" --no-pager

# Upstream resolvers reachable?
dig @1.1.1.1 example.com +short
dig @8.8.8.8 example.com +short

# Live lease file
sudo cat /var/lib/misc/dnsmasq.leases
```

**LAN outage** is by definition critical — dnsmasq is the DHCP server for the whole network. If the daemon is crashed, restart immediately: `sudo systemctl restart dnsmasq`.

### dnsmasq fails to start after a reboot

If `systemctl status dnsmasq` shows the `ExecStartPre=/usr/share/dnsmasq/systemd-helper checkconfig` step exited non-zero, the config in `/etc/dnsmasq.d/` no longer parses. The fastest fingerprint:

```bash
sudo journalctl -u dnsmasq --no-pager -n 20 | grep -iE 'duplicate|invalid|FAILED to start'
```

A message like `duplicate dhcp-host IP address 192.168.50.137 at line 16 of /etc/dnsmasq.d/<file>` almost always means a stray `.bak`, `.old`, or dated copy is being parsed alongside the live file. See *Glob-Parsed Config Directories* for the full mechanism. Quick fix:

```bash
sudo mkdir -p /var/backups/dnsmasq
sudo mv /etc/dnsmasq.d/*.bak* /etc/dnsmasq.d/*.old /var/backups/dnsmasq/ 2>/dev/null || true
sudo /usr/share/dnsmasq/systemd-helper checkconfig   # must print nothing and exit 0
sudo systemctl start dnsmasq
```

Then validate that bb-watchdog re-greens the case LEDs: `sudo bb-watchdog status`.

### `/etc/resolv.conf` broken on the Pi itself

`harden.sh` catches this indirectly via `getent hosts deb.debian.org`. Recovery:

```bash
sudo unlink /etc/resolv.conf
printf 'nameserver 1.1.1.1\n' | sudo tee /etc/resolv.conf
```

## Tailscale

### Remote access gone

```bash
sudo tailscale status
sudo tailscale up --reset   # re-authenticate if needed
sudo systemctl status tailscaled
```

**Firewall check**: `sudo iptables -L INPUT -n | grep tailscale` — the ACCEPT rule on `tailscale0` must be in place (re-run `harden.sh` if missing). UDP/41641 on eth0 likewise.

## Webapp (`bb-graphs`)

### 502 / can't reach HTTPS

```bash
sudo systemctl status bb-graphs
sudo journalctl -u bb-graphs --since "10 min ago" --no-pager -n 50
```

**Template changes not appearing**: Flask caches templates in production — always `sudo systemctl restart bb-graphs` after editing `webapp/templates/`.

**TLS cert permissions**: if the service fails to start right after a renewal, check privkey perms (see [Backup & Recovery](backup-and-recovery.md)).

### `_NETWORK_CACHE` stale after FP change

CLI writes to `/var/lib/beaconbutty/false-positives.conf` don't bust the cache. Either wait for it to expire or `sudo systemctl restart bb-graphs`. Webapp-initiated FP changes bust the cache automatically.

## log2ram

### `/var/log` filling up

```bash
df -h /var/log
du -sh /var/log/* 2>/dev/null | sort -rh | head
```

Normal working set is ~400–500 MB. If over 800 MB, likely a log loop or rotation not firing. Check which logrotate config is in play (`/etc/logrotate.d/`). Force a rotation for Suricata: `sudo logrotate -f /etc/logrotate.d/suricata`.

Trim dnsmasq live log: `sudo truncate -s 0 /var/log/dnsmasq.log && sudo systemctl restart dnsmasq`.

### Nightly sync skipped

```bash
systemctl status log2ram-daily.timer log2ram-daily.service
sudo journalctl -u log2ram-daily.service --since "2 days ago" --no-pager
```

## SSH lockout

If `harden.sh` disabled passwords and your key doesn't work:

1. Physical console access: TV + keyboard on the HDMI + USB ports.
2. Log in as `dm`.
3. Remove or edit `/etc/ssh/sshd_config.d/99-beaconbutty-hardening.conf`.
4. `sudo systemctl reload sshd`.
5. Install your key, re-run `harden.sh`.

## fail2ban over-banned your own IP

```bash
sudo fail2ban-client status sshd
sudo fail2ban-client unban <your-ip>
```

If you want your subnet permanently exempt, add it to `ignoreip` in `/etc/fail2ban/jail.d/beaconbutty-ssh.conf` (the default already exempts `192.168.50.0/24`).

## Reboot hangs

Covered in [Reboot Procedure](reboot-procedure.md). Summary: the wrapper at `/usr/local/sbin/reboot` pre-stops ClickHouse. If a raw `/usr/sbin/reboot` was used and the system hung, force a power cycle; recovery is clean because of the 14-day TTL and log2ram nightly sync.

## WAN outage

> [!danger]
> **Never run `dhclient` or `dhcpcd` directly on `eth0`.** NetworkManager owns that
> interface. Invoking a DHCP client behind its back releases NM's lease and the
> `20-resolv.conf` hook overwrites `/etc/resolv.conf` with an empty file — that is
> exactly what turned a brief ISP blip into a total DNS outage on 2026-07-01.
> This page recommended it until 2026-08-30. Use `nmcli` only.

`wan-watchdog.sh` runs every minute. It is **log-and-diagnose only** for reachability: sustained failure with a valid WAN IP means the ISP is down, not us, and a reboot will not help. The threshold is **derived from time, never a count of checks** — `FAIL_AFTER_SECS / CHECK_INTERVAL_SECS`, i.e. 15 minutes at either cadence. It read "three consecutive failures" here until 2026-08-31, which stopped being true the moment the timer went from 5-minutely to 1-minutely. It self-heals only the one case it can — no IP at all — and does so via `nmcli device reapply`.

### First, read the classification

Do not start pulling cables. `/health` → **WAN / ISP** and the outage history tell you where the fault is, from evidence gathered at the time:

| Class shown | Where the fault is | What to do |
|---|---|---|
| `link_down` | our link or the CPE | **This one is yours.** Check cable, port, CPE power. |
| `gateway_vip_unclaimed` | ISP edge is **up**, but nothing is claiming the gateway address | Nothing local, and worth reporting *as such*: the access gear was provably alive (it served DHCP, or kept beaconing) while the gateway went unreachable. |
| `access_segment_down` | ISP access segment is gone | Nothing local. We stopped seeing even foreign broadcast, so this is an access-side outage. Only emitted when eth0 has counted foreign broadcast since boot; on a line that never carries any (the Vodafone PPPoE line) the verdict stays `pppoe_down`. |
| `gateway_absent` | nothing claims the gateway address; cause not narrowed | Nothing local. Note the duration and report it. The outage was too short for either witness to speak. |
| `gateway_silent` | ISP edge present, not forwarding | Nothing local. |
| `upstream_transit` | beyond the ISP edge | Nothing local; the evidence row names the last hop that answered. |
| `no_route` | local routing fault | Check `ip route show default dev eth0`. |

Only `link_down` and `no_route` are actionable here. The rest are the ISP's, and the evidence sub-row (carrier state, gateway ARP, lease, traceroute) is what you quote when you report it.

### Manual intervention, if genuinely needed

```bash
# Re-apply the WAN connection (safe — NetworkManager stays in charge)
sudo nmcli device reapply eth0

# Heavier: bounce the connection profile (bb-wan = old DHCP ISP; on the
# current PPPoE line the profile is bb-wan-pppoe and the iface is ppp0)
sudo nmcli connection down bb-wan-pppoe && sudo nmcli connection up bb-wan-pppoe

# Never `systemctl restart NetworkManager` directly — see the next subsection
sudo nm-restart.sh
```

### Internet gone right after a NetworkManager restart (2026-12-24)

Fingerprint: `systemctl status NetworkManager` shows a recent restart; the journal has
`Unit process NNNN (pppd) remains running after unit stopped`; `dmesg` is flooded with
`IPv4: martian source … on dev ppp0`; the watchdog says "PPPoE session is down while
eth0 carrier is up"; and `journalctl -u NetworkManager` repeats `Timeout waiting for
PADO packets` every 30 s.

Cause: a bare `systemctl restart NetworkManager` **orphans pppd**. The old pppd keeps the
PPPoE session alive at the ISP's BNG, the new NetworkManager drops ppp0's default route
(hence the martians — rp_filter has no route back) and dials again, and the BNG never
offers a second session for the line. The redial loop cannot win while the orphan lives.

```bash
# Fix without a reboot: kill the orphan, the BNG releases the session, NM's redial succeeds
pgrep -a pppd                 # the orphan carries the OLD ipparam /org/freedesktop/NetworkManager/PPP/<n>
sudo pkill -x pppd
sleep 40; ip -4 addr show ppp0
```

**Never restart NetworkManager by hand on this box.** Use `sudo nm-restart.sh`, which downs
`bb-wan-pppoe` first (pppd exits cleanly and releases the session), restarts NM, kills any
leftover pppd and waits for ppp0 to come back. Expect 30–60 s of WAN loss. The needrestart
"stale libraries" health check blacklists NetworkManager for the same reason — a stale
library in NM waits for the next reboot. **`nm-restart.sh` is untested as of 2026-12-24;
it is to be exercised at the next planned reboot.**

### Diagnose by hand

```bash
# The same evidence the watchdog gathers, on demand
sudo /usr/local/lib/beaconbutty/bb_wan_diag.py \
     --iface eth0 --gateway "$(ip -4 route show default dev eth0 | awk '/via/{print $3}')" \
     --outage-start "$(date --iso-8601=seconds)" --full --json

# Is the gateway on the wire at all? (ARP answers even from a blackholing router)
sudo arping -I eth0 -c 3 "$(ip -4 route show default dev eth0 | awk '/via/{print $3}')"

# Has the link itself ever bounced? A 4-second drop is invisible to a scheduled
# ping but leaves a permanent mark here.
cat /sys/class/net/eth0/carrier_changes

# Outage history
/usr/local/lib/beaconbutty/bb_outages.py --line
```

> [!note]
> The `dev eth0` scoping on the route lookup is load-bearing, not tidiness. This box is multi-homed (eth0 WAN + wlan0 on the LAN) and **both** carry a default route, so an unscoped lookup also returns our own LAN address — which always pings and would report a healthy gateway in the middle of a total WAN outage.

## Tailscale node relaying payload via DERP

Symptom: `derp*.tailscale.com` rows from a LAN tailnet node survive the DERP volume gate (hundreds of B/pkt, KBs/conn) and `tailscale status` on the box shows that peer as `relay "lhr"` although it is on the LAN. Do **not** add an FP — the gate is doing its job ([Network Topology](../architecture/network-topology.md#tailscale-traffic-in-beacon-detection)).

```bash
tailscale ping -c 6 <node>              # "direct connection not established"?
tailscale debug netmap | python3 -c '
import json,sys
for p in json.load(sys.stdin)["Peers"]:
    if "<node>" in p["Name"]: print(p.get("Endpoints"))'
# A LAN-only endpoint list (no STUN-derived public ip:port) means the node is
# NOT RECEIVING UDP on its Tailscale socket. Confirm with a capture: its
# pings/STUN arrive and we reply, but no pongs come back.
sudo tcpdump -i eth1 -nn udp port 41641 and host <lan-ip>
```

Cause seen 2026-11-23 on a macOS laptop: the Tailscale system extension's receive loop had died (app shows *"The MagicSock function ReceiveIPv6 is not running"*). Fix is on the node: quit Tailscale, install the pending update (or reboot), then re-run `tailscale ping`; it should answer `via <lan-ip>:41641`.

macOS notes: the CLI is `/Applications/Tailscale.app/Contents/MacOS/Tailscale` — **alias it, never symlink** (the binary crashes on a bundle-identifier check). The Application Firewall lists the extension by its `/Library/SystemExtensions/<UUID>/` path and the UUID changes on every update, so a stale allow-rule is possible; `socketfilterfw --listapps` vs `pgrep -fl tailscale` shows the mismatch, `--add`/`--unblockapp` the live path fixes it.

## Backup clone failing

See [Backup & Recovery](backup-and-recovery.md) — common causes: wrong device selected (not `sda`), USB enclosure not spun up, `rpi-clone` already running (check `pgrep rpi-clone`).

## See also

- [Health Monitoring](health-monitoring.md) — `beaconbutty-health.sh` catches most of these pre-emptively
- [Reboot Procedure](reboot-procedure.md) — watchdog hang prevention
- [Hardening](../security/hardening.md) — SSH / fail2ban / firewall
- *Upgrade Log* — known issues introduced by past upgrades
