---
tags: [beaconbutty/development]
created: 2026-04-16
---

# Webapp

The BeaconButty web interface is a Flask application served over HTTPS on port 443.

## Screenshot gallery

| | |
|---|---|
| ![Dashboard](../img/bb-dashboard.png) | ![Beacons](../img/bb-beacons.png) |
| **Dashboard** — stat tiles, alert digest, fan & log2ram | **Beacons** — RITA hotlist, FP workflow, JA4/ASN/TI enrichment |
| ![Slow Beacons](../img/bb-slow-beacons.png) | ![Network Intel](../img/bb-network-intel.png) |
| **Slow Beacons** — multi-day low-rate detector | **Network Intel** — top talkers, new beacons, exfil, JA4 inventory |
| ![Health](../img/bb-health.png) | ![Suricata](../img/bb-suricata.png) |
| **Health** — structured component cards, Slack controls | **Suricata** — alert summary with STREAM/QUIC noise filtered |
| ![LAN Assets](../img/bb-lan-assets.png) | ![Bandwidth](../img/bb-bandwidth.png) |
| **LAN Assets** — live + ghost devices, JA4 threat badge | **Bandwidth** — Top Talkers from RITA ClickHouse `conn` |
| ![System](../img/bb-system.png) | ![False Positives](../img/bb-fps.png) |
| **System** — CPU temp, load and memory with fan thresholds | **False Positives** — registry with per-pattern reason |


## Stack

| Item | Detail |
|------|--------|
| Framework | Flask (Python 3) |
| Service | `bb-graphs.service` (legacy name) |
| Source | `webapp/app.py` |
| Templates | `webapp/templates/` (Jinja2) |
| Static assets | `webapp/static/` |
| TLS | Let's Encrypt certificate |

> [!warning]
> **Flask caches templates in production mode.** Always `sudo systemctl restart bb-graphs` after editing any file in `webapp/templates/`. Changes will not appear until the service restarts.

## Pages

| Route | Page | Notes |
|-------|------|-------|
| `/` | Dashboard | Stat tiles incl. Fans (Pi + Pironman ON/OFF) and Network Intel "N issues" (TLS + DNS + New Beacons only) |
| `/system` | System | Stacked Chart.js: CPU temp with fan threshold lines (top), CPU + memory usage 0-100 % with top-consumer tooltips and a live memory-consumers table (bottom). `/temperature` 301-redirects here; `/api/system` ↔ `/api/temperature` same. |
| `/bandwidth` | Bandwidth | ntopng-style Top Talkers view sourced from RITA's ClickHouse `conn` tables. 4-tile summary, stacked-area chart (top-8 devices + Other), Top Talkers table (click device to filter chart), Top Destinations table (GeoIP/ASN-enriched). |
| `/beacons` | Beacons | Device Hotlist (Total col opens all-severities modal; High/Total/Max Score headers sortable — default Max Score desc; rightmost col "Add to FP" for rows with Total=1, "click counts to add FP" hint otherwise), Investigate, Top Beacons, Suppressed-by-FPs audit card (behind "Show FP" toggle) |
| `/network` | Network | Two-tier layout: **Alerts** (TLS, DNS, New Beacons — feed dashboard tile) above **Investigate** (Exfil, Night, Protocol, Persistent, context-only) |
| `/assets` | Assets | Known LAN devices, FP badges, Add to FP button |
| `/fps` | False Positives | FP registry management UI |
| `/health` | Health | Health check output, display toggle, Clear Slack button, Domain Activity Flagger |
| `/backup` | Backup | USB clone status and trigger |

Health is only accessible via the Dashboard Health tile — it is intentionally not in the main nav.

## Key API endpoints

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/api/display` | GET | Read display flag state |
| `/api/display` | POST | Write display flag (blank/restore) |
| `/api/domain-watch/config` | GET | Read currently-watched domain ('' = off) |
| `/api/domain-watch/config` | POST | `{"domain": "..."}` — set or clear |
| `/api/domain-watch/data` | GET | Last 6h of activity, bucketed by minute |

## Critical patterns

### False positive filtering

Every `build_*` function that returns network intelligence data must apply FP filtering at the dimensions relevant to its panel: **device** always; **domain** where the row has an FQDN or external host; **protocol** where a beacon row with a `svc` field is retained; **org** where the row has a destination IP to resolve an ASN owner from. See memory `feedback_network_intel_fp.md` for the current coverage matrix. Missing the right dimension is how FP-registered rules silently fail to suppress matching rows (gmail / skype / NTP incidents).

This applies to dashboard tile counters as well as page builders. `count_beacon_findings_today` (the "Beaconing Devices" tile) must track `get_beacon_data`'s filter set exactly — device + domain + protocol + org + the DERP netcheck gate + safe-dest + `score==0` — or the dashboard count diverges from the `/beacons` Device Hotlist and the user sees two different numbers for the same thing (2026-04-22 incident, and again 2026-08-15 when the tile turned out never to have gained the org check `get_beacon_data` got the day before).

Beyond the four registry dimensions there is one **structural gate**: `bb_fp.is_derp_probe()` suppresses Tailscale DERP netcheck probes on volume, because probe and real relay traffic share a destination and a port set and cannot be told apart by any registry pattern. Builders that carry both a byte total and a connection count per row should apply it. Its service allowlist has grown twice (443 in August, `icmp:8/0` on 2026-08-24) as netcheck legs were discovered — each widening is safe only because the volume threshold is untouched. See [False Positive Workflow](../investigation/false-positive-workflow.md).

Domain matching uses an apex-aware helper (`_fp_domain_match(q, patterns)`) so that `*.foo.com` also suppresses the bare `foo.com`. See [False Positive Workflow](../investigation/false-positive-workflow.md).

Protocol matching uses `_fp_service_match(svc, fp_protocols)`, which suppresses a row only when **every** service component is FP'd (2026-08-13) — a protocol FP asserts that a protocol is boring, not that a destination is. Split components with `_split_service_components()`, never `svc.split(",")`: Zeek's own service subfield contains commas, so `443:udp:quic,ssl` is one component. There are five implementations of this contract across the webapp and scripts — the [mirror table](../investigation/false-positive-workflow.md#protocol-fp-mirrors) lists them, and they must change together.

After any webapp write to `false-positives.conf`, call `_invalidate_network_cache()` (all 8 FP routes do). It does **not** null the cache — it signals the warmer to rebuild in the background (see [Network Intel cache warmer (2026-05-15)](#network-intel-cache-warmer-2026-05-15)). The cache is not automatically invalidated by external CLI writes to the FP file.

**A logged failure is not a reported one (2026-09-23).** All FP mutations run through `_run_fp_script()`, which shells out to `fp.sh` and returns `(ok, msg)`. Every one of the 8 routes used to discard that tuple and redirect regardless, so a failed registry write rendered identically to a successful one — the error reached the application log and nowhere the operator would look. Two false positives were added from a page, appeared to save, and silently never did; they were only noticed because the rows kept coming back.

Routes now return through `_fp_redirect(result, nxt)`, which appends `?fp_error=<msg>` on failure, and the base template renders it as a banner. Three details that are easy to get wrong:

- **Query string, not `flash()`** — the app has no session secret, so Flask's flash machinery is unavailable.
- **The banner belongs in the base template, not the FP admin page** — these redirects land on whichever page carried the button, which is usually a findings page, not `/fps`.
- `_fp_redirect()` also owns the same-origin guard on the `next` parameter, which several routes previously each re-implemented.

The underlying write failure was a permissions one; see [Health Monitoring → State-dir writability](../operation/health-monitoring.md#state-dir-writability-added-2026-09-23). The general rule: if a helper reports failures by return value, grep every call site before believing the docstring.

### Data attributes (not onclick)

Never embed JSON or quoted data in `onclick="..."` HTML attributes. Use `data-*` attributes and access them via `this.dataset.*` in JavaScript. Embedded JSON in onclick attributes breaks with nested quotes.

### Beacon score zero

Skip rows where beacon score == 0 in the Device Hotlist. RITA classifies long-duration persistent connections as `High` with score 0 — these are not beacons and create significant noise.

### Multi-day report dedup

Each `beacon-report-*.txt` bundles the last 3 RITA daily databases (see [Data Pipeline](../architecture/data-pipeline.md)), so a persistent beacon shows up as one CSV row **per day**. `get_beacon_data` and `summarize.sh` collapse rows to one per distinct `(src, dst, fqdn)` before aggregating — highest beacon score wins, most recent day breaks ties — so severity badges, the Device Hotlist, per-device modals and Top Beacons count *distinct beacons*, not beacon-days. `build_new_beacons` was already safe (keyed by `(src, dest)`). Any new report consumer must apply the same dedup. (2026-05-19)

### CSV parsing

Always use `csv.reader`, never `str.split(",")`, in `parse_beacon_report()`. Quoted fields (e.g. protocol keys containing commas) retain their surrounding quotes with naive splitting, breaking field extraction.

### Cache invalidation

`_NETWORK_CACHE` must be busted after **any** write to `false-positives.conf`, whether via the webapp or via the CLI. CLI writes bypass the webapp's normal FP-write code path.

### Dashboard alert count cache (2026-11-10)

`count_alerts_by_priority()` (the `/` Suricata tile) re-parsed today's `fast.log` **and** `fast.log.1.gz` on every request with no cache and no lock. A single flooding decoder rule made each parse take minutes; the 30 s global-health poll then stacked ~240 threads until bb0 hung. It now holds `_dash_counts_lock` around a 60 s TTL cache (`_dash_counts_cache`), so concurrent callers wait for one parse rather than each starting their own, and `_run_fp_script()` zeroes it with the `/suricata` cache. Rule: anything that reads a log whose size *traffic* controls gets a TTL cache and a lock.

The parse itself is bounded too: `_parse_fast_log()` reads the **current file first, then archives newest-to-oldest**, keeps at most `_FAST_LOG_LINE_CAP` in-window rows (250 k, ~50× a normal day) with a 4× ceiling on lines scanned, and returns `(alerts, flood)` per call — `flood` = `truncated`, `lines`, `top` signature. Newest-first is a security property: read oldest-first, a flood in yesterday's archive would spend the budget before today's alerts and hide them (flagged by the post-commit security review, fixed the same day). The status is returned, not kept in a global, so the 60 s dashboard cache and the 15 min `/suricata` cache cannot mislabel each other. Both pages render a warning from it, so partial counts are never shown as complete. The service unit also carries `MemoryMax=1536M` so a bug here restarts the webapp rather than the box.

### Network Intel cache warmer (2026-05-15)

`/network` runs 10 Zeek-log builders — **~17s uncached**. `build_network_intel()` TTL-caches the result (5 min), but before this change every cache lapse made the next visitor wait the full 17s (browsers gave up mid-load with `SSL: UNEXPECTED_EOF`). `_compute_network_intel()` now holds the uncached build, and a `_network_cache_warmer` daemon thread (started in `__main__` before `app.run`) rebuilds `_NETWORK_CACHE` every `TTL-60s`, swapping the finished dict in atomically. Requests always hit the ~0.01s cached path. If `/network` feels slow again, confirm the warmer thread is alive (the `bb-graphs` PID should show 2 threads).

**FP edits no longer cold-stall (2026-05-27).** Adding/removing an FP used to set `_NETWORK_CACHE["data"] = None`, so the next *dashboard* load ran the full ~17s synchronous rebuild — a multi-second spinner (diagnosed from the access log: two `/fps/add-domain` POSTs followed by a slow `GET /`). Now all 7 FP routes call `_invalidate_network_cache()`, which `.set()`s a `_NETWORK_REBUILD_REQUEST` Event. The warmer loop is `clear → rebuild → wait(event, timeout=interval)`, so an FP edit wakes it immediately; it rebuilds off to the side and atomically swaps in the fresh FP-filtered result while readers keep getting one-edit-stale data. Nothing blocks. Clearing the event before each rebuild means an edit landing mid-rebuild re-sets it and gets a follow-up rebuild (coalesces rapid successive edits).

### JA4 threat surfaces — exact + FP + fade

The "this device matches a known threat fingerprint" finding shows up on five surfaces that **must stay in lockstep**. All apply the same three rules:

1. **Exact-match only.** `classify_ja4()` returns `source == "ja4db"` for an exact JA4 hash hit; `source == "ja4db-cipher"` for a cipher-portion-only fallback. Cipher-family is **informational only** — it surfaces in tooltip / label text but never as a flagged threat. Cipher hashes are shared with legitimate clients (e.g. `2b729b4bf6f3` matches both IcedID and many ordinary apps), so they're far too broad to act on.
   - **Generic-runtime exclusion (2026-05-15).** Even an exact ja4db hit is downgraded to informational if its ja4db `Library` is a generic language runtime — `_ja4_label_is_threat()` (and `label_is_threat()` in `scripts/ja4-threat-check.py`) returns `False` when the label contains a `_JA4_GENERIC_RUNTIMES` token (currently `golang`). The hash labelled "Sliver Agent / GoLang" is the stock Go `crypto/tls` Client Hello, shared by every Go program — flagging it made any Go-running device a false threat. Specific fingerprints (Cobalt Strike beacon, the Sliver/Havoc *server* JA4S — empty Library) are unaffected.
2. **FP suppression.** Devices whose MAC is in `false-positives.conf` are treated as fully trusted everywhere. The threat marker / alert is suppressed even if a real exact JA4 match exists.
3. **14-day fade** (where history is consulted, currently /assets only). A historical fingerprint that hasn't been `last_seen` within `JA4_THREAT_FADE_DAYS` (14) stops contributing to the device's threat flag. Today's live data is always counted regardless. The history file itself is preserved — only the read-time aggregation fades.

| Surface | Function | Notes |
|---|---|---|
| Slack alert | `scripts/ja4-threat-check.py` | exact + FP MAC skip; detail string must be stable for Lambda dedup |
| Dashboard "Network Intel" count | `network_alert_summary` | filtered ja4 count via underlying builders |
| /network → JA4 Threat Matches | `build_ja4_threat_matches` | exact + FP IP skip |
| /network → JA4 Inventory | `build_ja4_inventory` | FP IP excludes the row entirely; per-hash `threat` flags exact-only |
| /assets THREAT badge | `ja4_summary_for_ip` | exact + FP IP suppression + fade |

If you add a new JA4-threat-bearing UI element, run all three rules through it before shipping. Project memory `project_ja4_alerts.md` carries the same matrix.

### Custom popovers (not native `title=`)

For multi-line tooltips that the user is expected to actually read (e.g. the /assets THREAT badge explaining matched JA4 hashes), use the `.bb-pop` class with a `data-pop="..."` attribute, not the native `title` attribute. Native browser tooltips have a 1-2s delay, drop newlines unreliably, and on some setups don't render at all. Add `tabindex="0"` so keyboard/tap focus shows it too, and keep `title="..."` as an a11y fallback.

The tooltip is rendered into a **body-level `position:fixed` portal** by a script in `base.html` (the `.bb-pop-portal` styles are in `bb.css`). This replaced the original CSS `::after` pseudo-element on 2026-05-15: a pseudo-element cannot escape an ancestor's overflow clipping, so tooltips on badges inside `.table-wrap` (which has `overflow-x:auto`) were silently truncated. The portal is fixed against the viewport and never clipped. Templates are unchanged — the `.bb-pop` + `data-pop=` contract is the same.

## Safe destination filtering

Beacon connections to known-safe destinations are filtered before the hotlist is built. Two lists in `webapp/app.py`:

**`_SAFE_ORGS`** (ASN-based, matched via MaxMind GeoLite2):
- Apple Inc., Microsoft Corporation, Google LLC, Cloudflare Inc., NetActuate Inc.

**`_SAFE_DOMAIN_SUFFIXES`** (domain suffix matching):
- microsoft.com, google.com, apple.com, the .apple TLD, signal.org, netflix.com, amazon.com, fing.io/com, sharepoint.com, monknow.com, azureedge.net, aka.ms, outlook.com, dns.google, and others.

The same filtering runs in `scripts/summarize.sh` using shell functions and the same MaxMind database.

To add a new entry to both simultaneously: just say "add X to the safe list".

## Geo enrichment

MaxMind GeoLite2 databases at `/var/lib/GeoIP/` (ASN + City DBs). Used to annotate bare IP destinations with `(organisation, city, country)`. Updated every Wednesday and Saturday by `geoipupdate.timer` (account 1317713).

## IP enrichment — `lib/bb_enrich.py` (2026-05-06, shared 2026-08-14)

GeoIP only tells you "Amazon, Columbus, US" — not *which* AWS tenant. RITA's daily report joins against same-day `dns_history` only, so any beacon whose dst was last resolved on a prior day surfaces as a bare AWS/Azure IP even though Zeek captured the FQDN earlier.

**The ladder lives in `lib/bb_enrich.py`**, installed to `/usr/local/lib/beaconbutty/bb_enrich.py`. `enrich_ips_batch(pairs, days=7)` in `webapp/app.py` is now a thin wrapper over `bb_enrich.enrich()`.

Until 2026-08-14 it existed in three partial copies — this 4-tier version, a 2-tier re-implementation in `slow-cadence.py`, and nothing at all in `summarize.sh`, which is why the daily report showed `185.125.190.100` as "Canonical Group Limited" when both Zeek and the Shodan cache knew it was `connectivity-check.ubuntu.com`.

| # | Source | Where | Why this order |
|---|---|---|---|
| 1 | TLS SNI | `<db>.ssl.server_name` | The client literally said the FQDN. Most authoritative. |
| 2 | DNS answers | `<db>.dns` `arrayJoin(answers)` | A LAN query that resolved here. Catches stale IPs RITA missed. |
| 3 | Cert Subject CN | `<db>.ssl.server_subject` | SNI-less / ECH flows. |
| 4 | HTTP Host | `<db>.http.host` | Plain-HTTP fallback (e.g. OCSP). |
| 5 | QUIC SNI | Zeek `quic.log` **files** | HTTP/3 has no TCP TLS flow to read. |
| 6 | Cert SAN | Zeek `ssl.log` + `x509.log` **files** | Modern certs put real names in SANs, not CN. |
| 7 | DERP map | `tailscale debug derp-map` | Tailscale relays are never resolved, so tiers 1–6 can't see them. |
| 8 | Shodan hostname | `ip-intel-cache.json` | Already fetched daily; free. |
| 9 | PTR | live reverse DNS | Last resort, public IPs only, wall-clock bounded. |

Tiers 1–4 are cheap SQL and run first as one `UNION ALL` per tier across the daily DBs, with the dst IN-list **chunked at 150** (a 400-IP list over a 14-day window overruns ClickHouse's `max_query_size`). Tiers 5–6 are equally authoritative but the only ones that scan files, so they run lazily — only for dsts still unresolved. Neither `quic` nor `x509` is imported into ClickHouse by RITA, hence the file tiers; `ip_to_hostname` exists in every daily DB but is always empty, so don't build on it.

Coverage on a representative daily report: **79/101 bare IPs named before, 95/101 after**. The remainder are NTP pool members, the WAN address, a Mullvad exit and a Tencent CDN node — correctly left to their ASN owner.

### `name` is never an organisation

`enrich()` returns `{'name', 'source', 'when_days', 'org_hint'}`. **`name` is always a hostname or `""`.** The ASN owner's domain (`linode.com`) comes back separately in `org_hint`.

This was briefly a ninth tier returning the org in `name` behind a `weak: True` flag. Two of the three consumers checked the flag; `webapp/app.py` did not, and started both rendering "linode.com" as a hostname *and* passing it to `_fp_domain_hit` — where **19 org domains in the intel cache match a registered `*.<domain>` FP** (`google.com`, `apple.com`, `microsoft.com`, `cloudflare.com`…), so a finding could be suppressed on ASN ownership alone. A separate field cannot be misused by omission; a flag on a shared field demonstrably can.

### Other safety rules

- **IP literals are rejected** — some clients send the IP as TLS SNI, and an IP isn't enrichment.
- **IP-derived pseudo-names are rejected from the inferred tiers only.** `is_ip_derived()` flattens runs of non-digits and looks for the octets in order, forwards or reversed, plain or zero-padded — catching `172-237-72-79.ip.linodeusercontent.com`, `ec2-3-8-1-2.compute.amazonaws.com`, `1.2.3.4.static.isp.net` and `4.3.2.1.in-addr.arpa` without hard-coding suffixes. A name *observed on the wire* is kept even if it embeds the IP: if a client really sent it as SNI, that's a fact about the client.
- **Trailing dots are stripped once, in `normalise_host()`.** `http.log` carries both `connectivity-check.ubuntu.com` and the root-anchored form for the same host; left alone that splits every group-by and makes domain-FP matching miss half the rows.

### Caching

Two layers. `_IP_ENRICH_CACHE` in `app.py` is per-process, 10-min TTL, so repeated page renders don't re-read from disk. Beneath it, `/var/lib/beaconbutty/ip-names-cache.json` (6h TTL, mode 0664) is shared with the one-shot consumers — `summarize.sh` and `slow-cadence.py` would otherwise redo the expensive tiers on every run. Both root timers and the `dm`-run webapp maintain it; `os.replace` needs write permission on the **directory**, which `/var/lib/beaconbutty` (`drwxrwsr-x root:dm`) grants.

`CACHE_VERSION` invalidates entries whenever a ladder change could produce a different name — without it a fix stays masked by cached answers for up to the TTL.

Both are keyed on **dst only**: an IP's identity is the same regardless of which LAN device is asking (refactored 2026-05-06 after a case where one device's STUN dst stayed unenriched because the SNI had been recorded from a different LAN host). Empty results are cached too.

### Org display aliases

`bb_enrich.org_label()` maps opaque MaxMind strings to readable ones via `/var/lib/beaconbutty/org-aliases.json` — `31173 Services AB` → `Mullvad VPN`, `Akamai Connected Cloud` → `Linode (Akamai)`. Seeded from `config/org-aliases.json`, hand-editable, reloaded on mtime change, never overwritten on reinstall.

**Display only.** The raw MaxMind string is what org FPs match, what `is_hyperscaler()` gates the Slack alert with, what `_SAFE_ORGS` tests membership against, and what the `*<first word>*` FP prefill is built from. Rewriting it would retroactively reinterpret every org FP already written, and the prefill would emit `*Mullvad*` — which matches nothing MaxMind returns. Templates use `dst_org_label` for rendering and `dst_org` for every `data-pattern` / `data-reason` attribute.

**Wired in:**

| Page | Panel | Server-side hook |
|---|---|---|
| `/network` | New Beacons | `build_new_beacons` → `row.dest_enrich` |
| `/beacons` | Hotlist HB/MB/LB/AB modals | `get_beacon_data` → `entry.enrich_*` |
| `/beacons` | Top Beacons table | same |

The enrichment line renders inline beneath the bare IP: `→ api.knock.app  DNS · 2d`.

**FP form prefill cascade.** When the operator clicks "Add to FP" on an enriched bare-IP row, both fields are derived from the enrichment when present:

- **Pattern**: `*.knock.app` (from `enrich_name`) instead of the bare AWS IP. One FP entry covers the whole service across current and future IPs.
- **Reason**: `api.knock.app` (the `enrich_name` itself) instead of the GeoIP ASN org `Amazon.com, Inc.`. Documents *what* is being suppressed.

Operator can edit either before submitting. If enrichment found nothing, the cascade falls back to the previous behaviour (literal IP for pattern, ASN org for reason).

**Reason suggestion chip (2026-12-15).** Every FP dialog (`/beacons`, `/network`, `/beacons/slow`) also asks `/api/fp/suggest-reason?host=` for a one-line *"Company - what they do"* and shows it as a chip under the Reason field; clicking copies it in. Backed by the OpenAI-compatible LLM at `BB_LLM_URL` (local.env; empty = feature off) — currently the llama.cpp server on zgx `:8891`, see [Network Topology](../architecture/network-topology.md#tailscale). Design points, each learned the hard way:

- **Never auto-applied.** On the first nine test hostnames the model was confidently wrong twice (it called Active Countermeasures — the makers of RITA — a tactical-gear shop). The operator reads, then clicks.
- **Asks about the registrable domain only**, in a system prompt with the name as delimited untrusted data, and rejects answers that are not of the `X - Y` shape. SNI labels are chosen by the remote end, so they never reach the prompt. Apex-only questions also turned out *more* accurate.
- **The model is never chosen by us.** The endpoint reads `/v1/models` on every call and uses whatever is loaded; the webapp cannot cause a model load on zgx.
- **An honest "unknown" is shown muted**, not hidden — otherwise it looks like the lookup never ran (`shop.teqex.co.uk`).
- Cached per apex in `/var/lib/beaconbutty/fp-reason-cache.json`; delete a key to re-ask after a model change.

Why an LLM at all: TLS cert Organisation (DV certs carry none), RDAP (GDPR-redacted), Wikidata (no SMB coverage) and the homepage `<title>` (bot walls, and bb0 would be contacting the destination it is about to whitelist) all scored 0–5 of 8 on the same hostnames. Why local and not the API: cost.

**Matcher-side requirement.** The FP-domain check (`_fp_domain_hit` in `get_beacon_data`, the equivalent in `build_new_beacons`) must consult the enrichment name as a third match target alongside the row FQDN and the bare dst IP. Without it, the user adds `*.knock.app` to FP and the bare AWS IPs the enrichment identified as Knock stay visible — the prefill makes adding the FP one-click but the matcher has to fire for the suppression to actually happen. Both call sites run a quick pre-pass to gather candidate `(src, dst)` pairs and call `enrich_ips_batch` *before* the FP-suppression decision, so the enrichment is in hand at the right moment.

**Open candidates** (not yet wired): the Investigate panel on `/beacons`, the Suricata page, and any future panel that surfaces bare IPs. The helper is reusable — pass `[(src_ip, dst_ip), …]` and merge the result onto each row before rendering. When wiring, don't forget the matcher-side requirement above — that's the part that bit us when extending to the Hotlist.

## External IP threat-intel (2026-05-13)

Zeek-side enrichment above answers *"what is this IP?"* from our own captured traffic. But some destinations never give Zeek anything to work with — direct-IP connections with no SNI, no DNS resolution, no completed TLS handshake (the 43.175.230.151 / Tencent CDN case). For those, we pull in two external sources daily. Full writeup at [External IP Intel](../investigation/external-ip-intel.md); from the webapp's perspective:

- `load_ip_intel()` / `ip_intel(ip)` in `app.py` (mtime-cached, no restart needed when the timer writes new data) read `/var/lib/beaconbutty/ip-intel-cache.json`.
- `enrich_ips_batch()` attaches an `intel` sub-dict alongside the existing `name/source/when_days` fields. Bare-IP code paths that don't hit `enrich_ips_batch` (Suricata external dsts, slow-cadence rows) call `ip_intel(dst)` directly.
- `templates/_intel_badge.html` Jinja macro + a JS twin `intelBadgeHtml()` in `beacons.html` render a small `TI` badge with a `bb-pop` tooltip. **Mirror-drift hazard**: if the macro logic changes, update both copies — see [Custom popovers (not native title=)](#custom-popovers-not-native-title) and the general drift hazard in [Scripts & Timers](scripts-and-timers.md).
- Badge colour:
    - **red** = AbuseIPDB ≥ 75 OR Shodan vulns non-empty OR Shodan tags ∩ `{tor, vpn, proxy, honeypot, compromised, malware, ics, nuclear}`
    - **yellow** = AbuseIPDB 1-74 OR Shodan ports ≥ 50 OR any other Shodan tag
    - **grey** = data present, nothing flagged

Wired into: `/beacons` (top + 4 hotlist modals + Investigate), `/network` New Beacons, `/suricata` LAN + unresolved + per-alert ext_ip, `/beacons/slow`.

## System page charts (temp + CPU + memory)

The `/system` page stacks two Chart.js charts backed by one `/api/system?days=N` fetch, sharing the Today / 3 Days / 7 Days selector. The top chart (temp + fans) has threshold lines via the `thresholdPlugin`; the bottom chart (CPU % + memory %, memory added 2026-07-12) is fixed Y 0-100 with a live memory-consumers table beneath it.

Key implementation decisions:
- **Always destroy and recreate** the chart on view switch. Chart.js inline plugins only fire `afterDraw` on chart creation — calling `chart.update()` does not re-fire the plugin.
- **Day-divider plugin is parameterised** by the target y-scale id (`makeDayDivPlugin('yTemp' | 'yCpu')`) so both charts share the same midnight-line logic without touching each other.
- **Y-axis scaling (temp)**: p2/p98 percentile bounds calculated from the data, then 20 % manual grace padding applied. This suppresses outlier spikes without hiding the normal operating range. `grace` is ignored when explicit `min`/`max` are set — must be applied manually.
- **Y-axis scaling (CPU)**: fixed 0-100 %, stepSize 25. Stable bounds make day-to-day comparison honest.
- **Multi-day aggregation**: hourly buckets use **maximum** of `temp_c`, `cpu_pct` and `mem_pct`, not average. This preserves spikes which are operationally significant. `top_cpu`/`top_mem` for an hourly bucket come from the record at that hour's CPU/memory peak, so the tooltip explains the peak it shows.
- **Data thinning**: client-side `thinData()` reduces dense today views to 150 points for rendering performance. It always keeps the newest record — uniform sampling can drop the tail, hiding young metrics that only exist there yet.
- **Data source**: `bb-watchdog` samples `temp_c` + `cpu_pct` (from `/proc/stat` delta-between-ticks) + `mem_pct` (100·(1−MemAvailable/MemTotal)) + `top_cpu`/`top_mem` (top-3 consumers as `[name, pct]` pairs, friendly-name grouped; CPU % from per-process jiffy deltas between ticks, NOT `ps`'s cumulative %cpu) + fan states every 60 s and appends to `/var/lib/beaconbutty/watchdog/data/YYYY-MM-DD.json`. Records before 2026-04-24 have no `cpu_pct`; records before 2026-07-12 evening have no `mem_pct`/`top_*` — chart renders null as a gap (`spanGaps: true`), and the memory series draws visible dots while it has <10 points on screen.
- **Tooltip consumers**: hovering the bottom chart shows the top-3 CPU consumers under the CPU value and the top-3 memory users under the Memory value (tooltip `afterLabel` reads `sysData[dataIndex]`).
- **Memory consumers table**: `/api/memory-consumers` snapshots `ps`, groups RSS by friendly name (`_MEM_KNOWN` in `app.py`), and flags any service above its expected ceiling (~30 % over observed steady state) as HIGH. Rendered below the chart with a totals line (available ≥ 1 GiB OK / ≥ 0.5 warn / else high).
- **Legacy URLs**: `/temperature` and `/api/temperature` 301-redirect to `/system` and `/api/system` respectively.

## Suricata page — noise suppression + unified counting (2026-04-24)

Two invariants across every count on `/suricata`:

1. **STREAM/QUIC infrastructure noise is suppressed everywhere.** `filter_infra_noise()` (in `webapp/app.py`) drops any alert whose rule starts with `SURICATA STREAM` or `SURICATA QUIC` — those fire on traffic shape, not threats, and drown out everything meaningful. Applied in `count_alerts_by_priority`, `count_sigs_by_priority`, `build_suricata_data`, and `build_suricata_extras`. Page tagline carries a small note so users aren't surprised. If the raw stream is needed for debug, read `/var/log/suricata/fast.log` directly.
2. **"An alert" = one post-filter fast.log line.** Header tile, dashboard Suricata card, 7-day trend, hourly timeline, category breakdown, and `Show P3 (N)` toggle all report raw line counts. Top Signatures groups by rule with a `Count` column that sums to the tile.

Before 2026-04-24 the page mixed three conventions (tile: distinct sigs; category breakdown: raw with STREAM-only filter; trend: raw with no filter), producing surprises like *"10 P3 in the tile but 170 in the trend for the same day."* Fixed in commit `f4f5f27` (tile alignment) + `c378c8d` (button label).

## Suricata 7-day trend coverage detection

The trend distinguishes "day with zero alerts" (rendered as `0`, dimmed, no bar) from "day with no source data" (rendered as `—`, dim italic "no data" label + tooltip). Coverage = today (live fast.log) ∪ the set of alert-timestamp dates in `week_alerts`. **This was previously computed from archive file mtime, which was wrong**: gzip preserves source-file mtime and rotations happen at ~midnight, so `fast.log.1.gz` rotated at 00:40 today has mtime in today's data but actually holds yesterday's alerts. Fixed in commit `aa51f9c` (2026-04-24).

**Drill-down (2026-04-24)**: each count in the trend is a link that opens a modal listing every alert on that day (time, priority, rule, source → destination). `build_suricata_extras()` returns `trend_details` — a dict keyed by ISO date whose values are per-alert dicts — which the template embeds in a `<script type="application/json">` tag. The modal reads it on click; no extra round-trip.

## Bandwidth page (2026-04-24)

The `/bandwidth` page answers "who is hogging bandwidth?" — ntopng-shaped Top Talkers / Top Destinations, sourced from RITA's existing per-day ClickHouse databases.

**Data source**: `beaconbutty_YYYYMMDD.conn` (one DB per day, RITA v5.1.1 imports hourly). The `conn` table has `src_ip_bytes`, `dst_ip_bytes`, `src_local`, `dst_local` — we filter `src_local=1 AND dst_local=0` for per-LAN-device WAN-bound traffic. IPv4 addresses are stored as `::ffff:a.b.c.d` in the IPv6 column — `IPv6NumToString(src)` plus a Python strip of the prefix handles the presentation.

**ip_bytes, not payload bytes (2026-04-25)**: every byte sum reads `src_ip_bytes` / `dst_ip_bytes` (real IP-layer bytes Zeek observed on the wire), not `src_bytes` / `dst_bytes` (Zeek's TCP-payload estimator). The original implementation used the payload counters and was tripped by a TCP-sequence-wrap artifact: 2026-04-24 and 2026-04-25 each showed a single 32-second flow from a LAN host to `weather.partners.msn.com` reporting `dst_bytes=0x4_FFFF_FFFF` (≈20 GiB) while only ~14 KB had actually crossed the wire. Zeek had inferred a giant gap and credited it as transferred bytes (`missed_bytes=18.6 GB`). Switching to ip_bytes counts only packets actually observed; Network Intelligence's exfil + night-activity scans were migrated symmetrically (commit `f339b5b`). Trade-off: ip_bytes includes IP+TCP/UDP headers (~5 % over payload), which actually matches what `vnstat`/`iftop`/the ISP meter see.

**Query shape**: one `subprocess.run(['clickhouse-client','--query', SQL + ' FORMAT JSONEachRow'])` per section (summary/talkers, timeseries, destinations). No Python CH client needed. Multi-day windows use `UNION ALL` across daily DBs — the per-day databases are independent, so the union approach is cheap for 7-day queries (~hundreds of ms).

**Key implementation choices**:
- **Top-N + Other bucket**: talker query returns every LAN device ordered by total bytes; the top 8 by total become individual series, the rest aggregate into `__other__`. Matches ntopng's standard Top Talkers chart shape.
- **Hour-bucketed `sum` (not max)**: bandwidth is additive, so hourly buckets use `sum(src_ip_bytes + dst_ip_bytes)`. Differs from the System page's max-per-hour choice (that's a gauge; this is a throughput integral).
- **Asset-name resolution via `ip_label(ip, ip_to_host, assets)`** — reuses the same helper the beacon pages use (dnsmasq leases + assets.json). This is where we beat ntopng — ntopng names from DHCP/mDNS are often stale.
- **GeoIP/ASN enrichment on destinations** via the existing MaxMind reader (`_geoip_info`).
- **Click-to-filter**: clicking a device row hides the stacked area and shows just that device as a filled line. Yellow banner shows which device is filtered; "Show all devices" clears it.
- **Click-to-expand Up / Down (2026-04-25)**: each talker's Up and Down byte values are buttons. Click → an inline sub-row drops in beneath that device showing its top external destinations sorted by the chosen direction (IP, ASN/org, country/city, up/down/flows). Backed by `/api/bandwidth/device-destinations?ip=…&direction=up|down&days=…`. Toggle off by clicking the same value, or click the other direction to swap. Open expanders are torn down whenever the talker table re-renders (sort or window change).
- **Sortable talker columns**: client-side re-sort, default Total desc.
- **Summary "Peak Hour"** is computed from the timeseries rather than a separate query (saves a round-trip).

**What's deliberately deferred**:
- nDPI-style application identification ("this was Netflix vs Zoom") — would need bolting nDPI onto Zeek or a second capture.
- Sub-hour resolution — conn.log is flow-terminated and RITA imports hourly, so hour buckets are the natural grain.
- Per-device drilldown chart — the click-to-filter on the main chart covers the common case.

## Manual device-name overrides

`/var/lib/beaconbutty/device-names.json` is a flat `{ip: friendly_name}` map consulted by `ip_label()` **before** dnsmasq leases and `assets.json`. Used for devices that don't advertise a useful DHCP hostname — MDM-managed work machines, things on randomised MACs with a known IP, IoT gear with cryptic model codes.

Reloaded on file mtime change — edit the file, the next page render picks up the new name. No webapp restart. Edit with `sudo jq` or just a text editor; the file is `dm:dm` and mode 664 so the webapp can read it.

Example:

```json
{
  "192.168.50.50": "Work Laptop",
  "192.168.50.60": "Family Laptop"
}
```

Precedence order in `ip_label(ip, ip_to_host, assets)`:
1. `device-names.json` manual override
2. dnsmasq DHCP hostname
3. `assets.json` `hostname` / `mac_vendor`
4. bare IP

The Assets page also consults `device-names.json` as a hostname fallback — if `assets.json` has no hostname for an IP but the overrides file does, the page shows the override name with a small `manual` pill so the source is visible.

Only useful for IP-stable devices. If a device has a randomised MAC and its IP changes, either pin its IP via a dnsmasq reservation (see `scripts/07_router_mode.sh` for examples) or rely on the other paths.

## Suricata page performance

`/var/log/suricata/eve.json` grows to ~200MB by end of day (now on log2ram). Rotated archives land in `/var/lib/suricata/archive/` on NVMe. Optimisations:
- Binary search to find today's byte offset in `eve.json` before reading
- File parsed once per request; result shared across functions
- 15-minute page cache (`_SURICATA_CACHE_TTL = 900`) — repeat loads are instant
- First load: ~3.3 seconds

## Domain Activity Flagger (Health page)

Generic on-demand replacement for the old hardcoded `dnanudge-watch` timer
(see *Incident Log* — `2026-04-16 → 2026-04-22 — dnanudge.com hourly beacon`).

Off until a domain is loaded via the Health page input. When set, the Flask
backend scans the last 6h of Zeek `ssl.log` and `dns.log` (today's daily
archive + `current/`) on demand, filters by case-insensitive substring match
against SNI / DNS query, and buckets matching events by UTC minute.

Per bucket the response includes:
- `count` — unique `(second, source_ip, source_type)` tuples
- `sources` — `[[ip, count], …]` for that minute
- `paired` — `[[hostname, count], …]` of any other DNS query made by the
  same source within ±1s, hostnames the target domain itself excluded.
  **Counts matter** — `shops.myshopify.com (x12)` is causation;
  `time1.google.com (x1)` is coincidence.

UI is a 6-row × 60-column heatmap grid (16 × 20 px cells), with a custom
fast tooltip per cell (the native `title=` attribute had a 1-2s delay), plus
a table of non-zero buckets newest-first. Auto-refreshes every 30 s while a
domain is set. Row labels show date when the window crosses midnight.

Config persists in `/var/lib/beaconbutty/domain-watch.json` (must exist and
be writable by the `dm` user — pre-create owned by `dm` if redeploying from
scratch).

Window is fixed at 6h. Going longer would mean introducing a pre-aggregated
store (ClickHouse); not justified for current investigative use.

## WAN outage panel (Health page)

The history table renders the **last 30 days** and folds anything older behind a
second toggle that names what it is hiding — count, date span, total downtime.
This is presentation only: `outage-history.json` keeps the full record, the
summary counts above the table are computed over all of it, and the empty state
distinguishes "none in the window" from "none ever recorded". The boundary comes
from `bb_outages.partition_by_age`, which compares date prefixes exactly as
`summarise_range` does so the two cannot disagree and a DST change cannot shift
it by an hour.

Both windows render through a single Jinja macro, `outage_rows(days, labels,
fmt_duration)`. The per-day markup is ~70 lines with four nested conditionals;
copying it for the second table would have been a mirror guaranteed to drift.
The macro takes everything it needs as arguments rather than reaching into the
template context, so it renders identically wherever it is called.

### One-way upgrades are not a poll

The outage classifier's witnesses (a DHCP lease issued mid-outage, foreign
broadcast still arriving) are **one-way and can fire on any check**: once one is
established it is true of the whole outage. Two places got this wrong on the
first pass, and both failed silently rather than loudly:

- `_finish` collapsed the per-check classes by **majority vote**. An outage whose
  ninth check finally caught a renewal would have been reported on the strength
  of the eight checks that had no evidence yet — discarding the only measurement
  that settled anything. A witnessed finding now wins outright, most severe first.
- `_summarise_evidence` read **`samples[0]`**. That is the one sample that cannot
  carry either witness: a lease renewal lands on an arbitrary check, and the
  broadcast delta needs a previous sample to difference against. It would have
  collected the evidence and then never displayed it.

The general rule: when a signal is monotone — it can only ever strengthen — do
not aggregate it by frequency, and do not sample it at a fixed position. Ask
whether *any* observation established it. See [Health Monitoring](../operation/health-monitoring.md) for the classifier
itself.

## Beacons page — date picker

The date picker on the Beacons page uses a custom dropdown:
- Current week dates listed directly
- Older weeks shown as collapsed rows (`6–12 Apr ›`) that expand on click
- The week containing the currently selected date auto-expands on load
- Grouping logic in `_group_dates_by_week()` in `webapp/app.py`
