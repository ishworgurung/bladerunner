# 📥 Design: CIDR blocklist feeds

| | |
|---|---|
| **Status** | Implemented. |
| **Date** | 2026-12-30 |
| **Wording** | "Today" means the version before this design, with one prefix map per address family. |
| **Origin** | "CIDR blocklist feeds" in [STATUS.md](../STATUS.md) |

## 1. Summary

Let bladerunner load public lists of bad address ranges, such as Spamhaus DROP,
from a URL or a local file, and keep them up to date in the block set.

The work has two parts:

* **In the XDP program:** a faster blocklist lookup for IPv4 and IPv6, so that large lists do not slow down every
  packet ([5.8](#58-the-ipv4-blocklist-lookup) for IPv4,
  [5.9](#59-the-ipv6-blocklist-lookup) for IPv6). It applies whether or not a list is enabled.
* **In the Go daemon:** a downloader, a parser, strict checks on what a list may block, and one
  component that owns every feed-supplied entry in the kernel maps. List feeds are off by default.

Parsing a list is the easy part. The design is mostly about two risks:

1. **A bad list must not cut the server off.** Lists can be truncated, replaced by an
   error page or, as shown below, contain your own private network by design.
2. **Several writers share one blocklist.** They must not undo each other's work.

## 2. What this will and will not do

**It will** drop traffic from networks known to be run by criminals: scanning, spam,
exploit attempts and some attack traffic, before any other filter is evaluated.

**It will not stop most large floods.** DDoS traffic largely comes from infected
devices on ordinary networks, from reflectors, or from forged addresses. Those are
not on a list like DROP. Detection, fingerprints and rate limits remain the defence
there. The documentation must say so, to avoid false confidence.

Because only arriving packets are filtered, a listed network's replies to connections
this host opens are dropped too. In practice the host cannot talk to a listed network
over TCP in either direction.

### Goals

* Load one or more lists from an `https://` URL or a local file.
* Refuse dangerous entries, and refuse a whole list when it looks wrong.
* Keep the last good entries when a source is unavailable (fail-open).
* Have the lists in place at boot, before the network is up.
* Never remove or shorten a YAML entry.
* Keep the blocklist check cheap for clean traffic, however many entries are loaded.

### Non-goals for the first version

* Feeding the `allow` or `protect` lists from public sources.
* Per-list drop counters or a per-list dry-run. Both need a further data-plane change ([section 10](#10-later)).
* Domain names, AS numbers or address ranges written as `a-b`.
* Shipping, mirroring or republishing anyone's list.

## 3. What the real lists look like

Downloaded and checked on 2026-12-30:

| | Spamhaus DROP (IPv4) | Spamhaus DROP (IPv6) | FireHOL level 1 |
|---|---|---|---|
| Format | one JSON object per line | one JSON object per line | text, `#` comments |
| Entries | 1,768 | 91 | 4,620 |
| Broadest range | /12 | /29 | **/3** |
| Private or reserved ranges | none | none | **13** |
| Integrity information | last line has a `records` count | same | entry count in a comment |

**FireHOL level 1 contains private address space on purpose.** It includes
`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `127.0.0.0/8`,
`169.254.0.0/16`, `0.0.0.0/8`, `224.0.0.0/3` and five smaller reserved ranges. FireHOL itself warns that such lists can
lock you out when applied on the LAN side.

The existing "/8 or narrower" rule from the Redis feed is **not enough**. It refuses
only `224.0.0.0/3`. The other twelve would load and could cut a server off from its
private network, VPN, load balancer or cloud metadata service.

Other facts that shape the design:

* FireHOL level 1 already covered every IPv4 range in DROP on that day, so using both
  gives overlapping entries. Overlaps are harmless in the prefix map.
* Spamhaus also publishes text files, but says they will be deprecated in favour of
  JSON. The old EDROP list was merged into DROP in April 2024.
* Spamhaus gives two download limits on the same page: no more than once per hour,
  and no more than once per day. We follow the stricter one by default.

## 4. Options considered

| Option | For | Against |
|---|---|---|
| **A. External script writing to Redis** | Works today with no new code | Needs Redis on every setup, and every user must rebuild the safety checks |
| **B. Built into the daemon** (proposed) | One binary, one config, shared safety checks, works at boot | More daemon code, and the daemon makes outbound HTTPS requests |
| **C. Built in, with a separate kernel map per list** | Per-list counters and per-list dry-run | Changes the XDP program, adds a lookup per list for every packet and needs verifier work |

B gives most of the value without a separate lookup per list. It does not rule out C later. The faster
lookup in sections 5.8 and 5.9 is shared by all lists, so its cost does not grow with the number of lists.

## 5. How it works

```mermaid
flowchart LR
    url["HTTPS URL"] --> fetch[Fetch]
    file["Local file"] --> parse
    fetch --> parse[Parse]
    cache[("Disk cache<br/>last good copy")] -- "at start-up" --> parse
    parse --> check["Check entries,<br/>then the whole list"]
    check -- accepted --> cache
    check -- accepted --> rec
    check -- rejected --> keep["Keep the previous entries,<br/>log and count"]
    redis["Redis block list"] --> rec[Reconciler]
    yaml["YAML blocklist"] --> rec
    rec --> map[("bitmaps, hash tables, ranges<br/>(IPv4 and IPv6)")]
```

### 5.1 Fetching

* `https://` only, with normal certificate checks. A redirect to plain `http://` is refused.
* A time limit and a size limit (16 MiB) on every download.
* Send `If-Modified-Since` or `If-None-Match` when the server supplied the values.
* Add random delay to each refresh, so many hosts do not all download at once.
* If nothing could be reached, as at boot before the network is up, try again after 30 seconds,
  then less and less often. The publisher saw nothing, so this does not count against its limit.
* Record the last attempt on disk. **A daemon that keeps restarting must not download
  on every start**, since that could get the host blocked by the list provider.
* Send a generic `User-Agent` with no host or user details.
* Local files are checked for changes every 20 seconds.

### 5.2 Parsing

Sources and formats are plug-ins, so that adding one is cheap:

| To add | Write | Then |
|---|---|---|
| A format | a type with one method, `Decode`, or for line-based formats one function wrapped in `format.Lines` | `format.Register("name", ...)` |
| A source | a type with `Fetch` and `Remote` | `source.Register("scheme", ...)` |

Nothing else changes. The config accepts the new `format:` name or `url:` scheme, and the
scheduling, disk cache, safety checks, metrics and reconciler are shared by all of them. The test
`TestNewSourceAndFormatPlugIn` adds one source and two formats this way.

Two formats, chosen in the config rather than guessed:

* `text`: the first word on each line. Anything after `#` or `;` is a comment. This
  covers FireHOL `.netset` and `.ipset` files, and most plain lists.
* `ndjson`: one JSON object per line, using its `cidr` field. This covers Spamhaus DROP. If a
  metadata line has a `records` count, it must match the number of entries.

As with Redis entries, a bare address becomes /32 or /128 and host bits are cleared.
The Redis feed's `parse()` should be moved to a shared function, not copied.

### 5.3 Checking each entry

| Refuse the entry if... | Why |
|---|---|
| it is broader than /8 (IPv4) or /16 (IPv6) | Same limit as the Redis feed |
| it overlaps private, loopback, link-local, multicast or other reserved space | See section 3 |
| it contains an address assigned to this host | A strong sign the list is wrong for this machine. Checked again whenever the addresses change, because at boot there are none yet |

Refused entries are counted, and the rest of the list is still used. The check for
reserved space can be turned off per list with `allow_reserved: true`, for someone who
really does want to block bogons on an internet-only interface. The other two cannot.

Applied to the lists above, these rules refuse nothing from DROP and 13 entries from FireHOL
level 1 (checked with the real parser on 2027-01-01).

### 5.4 Checking the whole list

Refuse the new version, and keep the previous one, if:

* it has no valid entries (for example, an HTML error page returned with status 200);
* more than 5% of its non-comment lines cannot be parsed;
* its `records` count does not match (a cut-off download);
* it has more than `max_entries`. Loading only part would give unpredictable coverage;
* it is less than half the size of the previous version.

The last rule applies only to lists from a URL. An operator who shortens their own local file means it.
The one-half limit is a starting point, to be adjusted from experience.

It can also block a genuine clean-up by the publisher. In that case the operator sees a warning and a
metric, and can delete the cached copy to accept the new version. The daemon looks for the cached copy
at each refresh. If it is gone, the daemon downloads the full list and skips the size comparison.
Deleting it does not trigger an early download, even after a restart, so the download limit still holds.

### 5.5 Disk cache and start-up

The systemd unit starts bladerunner **before the network**, so a download is
impossible at that moment. Without a cache, every boot would begin without the lists.

* The last accepted copy of each list is kept in `/var/lib/bladerunner/lists/`. The unit
  already creates and can write to the parent directory.
* Files are written to a temporary name and renamed, as `SaveLastGood` does today.
* At start-up, cached lists are parsed, checked again and loaded **before XDP is attached**.
* A missing or damaged cache is a warning. It never prevents start-up.

### 5.6 One owner for feed entries

Today these all write to the same block map:

| Writer | Lifetime of its entries |
|---|---|
| YAML `blocklist` | permanent |
| `bladerunner block` (a separate process) | permanent or temporary |
| Heavy-hitter blocking | temporary |
| Redis feed | permanent or temporary |
| **List feeds (new)** | until the list drops them |

The map holds one value per range and does not record who added it. If the list code
were a second copy of the Redis feed, this could happen:

1. Redis and DROP both list `198.51.100.0/24`.
2. The key is deleted from Redis.
3. The Redis feed removes the range, although DROP still lists it.

**Proposal:** a single *reconciler* owns all feed entries. Each source hands it a
complete set. For each range, the reconciler works out one result:

* any source says permanent: permanent;
* otherwise: the longest remaining lifetime;
* no source lists it any more: remove it, unless it is in the YAML file.

The Redis feed moves onto the reconciler too. Its documented behaviour must not change.

The reconciler also compares its state with the kernel map every five minutes and
repairs differences, such as a list entry overwritten by `bladerunner block ... --ttl 1h`.

**Consequence for users:** `bladerunner unblock` on a listed range is undone at the next
repair. The lasting way to make an exception is `allowlist`, which always wins. The
`unblock` command cannot tell that a range came from a list, so this must be documented, and `unblock`
always prints a reminder that ranges from a feed come back unless they are in `allowlist`.

**Manual blocks on a listed range are not kept.** If an operator runs `bladerunner block` on exactly the
same range that a list contains, the block is removed when the last source drops that range, even if it
was meant to be permanent. The map does not record who added an entry, so the reconciler cannot tell.
The Redis feed already behaves this way. For the first version this is accepted and must be documented:
**put lasting blocks in the YAML `blocklist`**, which feeds never remove. Recording an owner in the map
value could fix it later, together with per-list counters ([section 10](#10-later)).

The daemon logs each range it removes because no source lists it any more, and points to the YAML:

```text
level=WARN msg="feed range removed: no source lists it any more; a manual block on it is removed too, use the YAML blocklist for lasting blocks" prefix=198.51.100.0/24 source=spamhaus-drop-v4
```

It logs every such removal because it cannot tell which ones were also blocked by hand. `source` is the
last source that listed the range. At most 100 ranges are logged per update, followed by one line with
the number left out, so a large list change cannot flood the log.

**Expired blocks inside a listed range.** Today the kernel uses only the most specific match, so an
expired temporary /32 inside a listed /24 hides the /24 until the daemon removes it. The new lookup fixes
this for single IPv4 addresses and IPv6 /64s, which include every automatic block: an expired one falls
through to the range check. It can still happen for any other temporary entry inside a wider range. It then lasts up to 30 seconds, or
indefinitely if the daemon has stopped and `persist` is on.

### 5.7 Capacity and lookup cost

Today the kernel map holds 262,144 IPv4 and 65,536 IPv6 **ranges**, shared by every writer. This
is not a limit on addresses: one entry can cover a whole network. The 1,768 IPv4 entries in
DROP cover 15.2 million addresses, and the 4,620 in FireHOL level 1 cover 611 million.

The new hash tables add room for 262,144 single IPv4 addresses and 262,144 IPv6 /64s. Two things limit how much lists should use.

**Room for automatic blocks.** With default settings, heavy-hitter blocking can add 256 entries
per second for 10 minutes each, so up to about 153,600 at once. If the map is full, new blocks
fail during an attack.

**Lookup cost today.** Every packet that reaches the blocklist check pays for a search of the map, blocked
or not. The cost grows with the number of entries loaded, not with the maximum. Measured on a small
VPS (2 vCPUs, Broadwell, kernel 7.0), median time per lookup:

| Entries loaded | Prefix map, address not listed | Prefix map, address listed |
|---|---|---|
| 1,768 | 184 ns | 199 ns |
| 50,000 | 518 ns | 606 ns |
| 262,144 | 837 ns | 955 ns |
| 1,048,576 | 1,105 ns | 1,229 ns |

At 262,144 entries, this step alone limits one CPU core of that machine to roughly 1.1 million
packets per second. The test loaded random single addresses and looked them up in random order, which
defeats the CPU cache, so treat it as close to a worst case. It timed the lookup alone, not the
whole filter. This cost is why the lookup in section 5.8 is part of this design.

**Limits for the first version:**

* Per list: `max_entries`, default 25,000.
* All lists together: 50,000 IPv4 and 20,000 IPv6 (since raised to 150,000 and 40,000 to make room
  for blocked countries). A list that would exceed this is refused whole, in
  config order, so the result is predictable. This leaves about 212,000 IPv4 entries for everything else.

### 5.8 The IPv4 blocklist lookup

**IPv4 uses a bitmap, then a hash table, then ranges.** This was the fastest design measured for clean
traffic, and it ships before the first list source.

1. Read one bit for the packet's /24. If it is clear, the address is not blocked. Stop.
2. Look up the address in the hash table. If there is a live entry, drop the packet.
3. Look up the address in the prefix map of ranges. If there is a live entry, drop the packet.

**A bitmap with one bit per /24.** The whole IPv4 space fits in 2 MB. A set bit means "something in
this /24 is blocked". If the bit is clear, the packet skips the blocklist lookup after one memory
read. If it is set, the normal lookup runs and still makes the decision.

**A hash table for single addresses.** A prefix map is only needed for ranges. Single IPv4 addresses,
which include every IPv4 heavy-hitter block, live in a hash table that is checked first. The
prefix map then holds only ranges and stays small.

Same machine as section 5.7, median time per lookup. Each test loaded 1,768 random ranges (/16 to /24)
as well as the single addresses:

| Traffic | Single addresses | Today | Hash, then ranges | Bitmap, then today's map | Bitmap, hash, ranges |
|---|---|---|---|---|---|
| Not listed | 1,768 | 220 ns | 310 ns | 58 ns | 31 ns |
| Not listed | 50,000 | 523 ns | 346 ns | 69 ns | 46 ns |
| Not listed | 262,144 | 818 ns | 443 ns | 76 ns | 62 ns |
| Not listed | 1,048,576 | 1,097 ns | 465 ns | 158 ns | 80 ns |
| Not listed, but its /24 bit is set | 262,144 | 971 ns | 454 ns | 1,074 ns | 488 ns |
| Listed as a single address | 262,144 | 928 ns | 263 ns | 1,049 ns | 300 ns |
| Listed by a range | 262,144 | 490 ns | 487 ns | 552 ns | 517 ns |

All four gave the same verdicts. Runs varied by tens of nanoseconds, so ignore small differences,
such as those between the two bitmap columns for unlisted traffic.

**Why all three.** Compared with hash and ranges alone, adding the bitmap saves about 380 ns on clean
packets and costs 30 to 37 ns on the rest (262,144 addresses). It pays for itself once about 9% of
packets are clean. That covers normal traffic, and floods from random spoofed addresses, because
most of those are not listed. Hash and ranges alone win only when over 90% of packets come from blocked
addresses or their /24 neighbours.

* **The bitmap speeds up clean traffic**, by about 10 times with a full blocklist. It also removes the
  hash table's extra cost on small blocklists.
* **The hash table speeds up blocked traffic**, by about 3 times with a full blocklist. The bitmap alone
  makes blocked traffic slightly slower.
* **The hash table also closes most of the gap in section 5.6.** An expired single-address block no
  longer hides the range around it, because the range is still checked.
* **The bitmap depends on how much is listed.** Here at most 6.6% of bits were set. Wide ranges set more,
  and an attacker who picks sources next to blocked addresses gets the slower path.

**Keeping the bitmap correct.** A leftover bit only costs time. A missing bit lets blocked traffic
through. So:

* Set the bits before adding an entry. Clear a bit only when neither the hash table nor the prefix map
  has anything left in that /24, including a wider range that covers it.
* The daemon and the CLI both change the blocklist. Every change goes through one shared function that
  holds a file lock from the first bit update to the last map update. The lock is on the pin directory,
  because the systemd sandbox leaves the daemon few other places it can share with the CLI.
* If a process dies half-way, the order above can leave only a leftover bit. The daemon's regular sweep
  of expired entries clears leftover bits, under the same lock.
* `bladerunner list block` and the sweep must read both the hash table and the prefix map.

This changes the XDP program, the CLI and the loader, and must pass `TestVerifierComplexity`.

### 5.9 The IPv6 blocklist lookup

**IPv6 uses two hashed bitmaps, then a hash table of /64s, then ranges.** The address space is too large
for one bit per network, so each bitmap is indexed by a hash. Two networks can share a bit. That can only
send a clean packet to the exact lookup. It can never block one.

| Part | Holds | Size |
|---|---|---|
| Range bitmap | one bit per hashed /32 that contains, or is inside, a listed range shorter than /64 | 2 MB |
| /64 bitmap | one bit per hashed /64 that is listed, or contains a longer listed entry such as a /128 | 2 MB |
| Hash table | entries of exactly /64, which include every IPv6 automatic block | 262,144 entries |
| Prefix map (`block6`) | everything else | 65,536 entries, as today |

1. Read both bits. If both are clear, the address is not blocked. Stop.
2. If the /64 bit is set, look up the /64 in the hash table. If there is a live entry, drop the packet.
3. Look up the address in the prefix map. If there is a live entry, drop the packet.

**Updates** follow the rules in section 5.8, with these additions:

* A range of /32 or wider sets one bit for every /32 it covers. The widest a feed may load is a /16,
  which is 65,536 bits. Anything wider, which only the YAML or the CLI can add, sets the whole range bitmap.
* Because entries can share a bit, removing one entry never clears its bit directly. The regular sweep
  recomputes both bitmaps from the hash table and the prefix map, under the lock.
* The hash multiplies by a random odd number, chosen at load and kept in a pinned map for the CLI. An
  attacker cannot work out in advance which addresses share a bit.

Measured on 2027-01-01 in a virtual machine (one vCPU, Core i9-12900K, kernel 7.4-rc7), median time per
lookup. This is a much faster machine than the one in sections 5.7 and 5.8, so compare columns, not tables.
Ranges were random, /29 to /48:

| Traffic | Ranges | /64s | Today | Hash, then ranges | Bitmaps, then today's map | Bitmaps, hash, ranges |
|---|---|---|---|---|---|---|
| Not listed | 91 | 1,000 | 49 ns | 44 ns | 5 ns | 3 ns |
| Not listed | 5,000 | 65,536 | 144 ns | 90 ns | 8 ns | 4 ns |
| Not listed | 5,000 | 262,144 | 294 ns | 120 ns | 12 ns | 6 ns |
| Not listed, but in the same /32 as a listed range | 5,000 | 262,144 | 157 ns | 121 ns | 175 ns | 87 ns |
| Listed as a /64 | 5,000 | 262,144 | 346 ns | 22 ns | 393 ns | 34 ns |
| Listed by a range | 5,000 | 262,144 | 175 ns | 127 ns | 188 ns | 89 ns |

All four gave the same number of matches in every test. At most 1.7% of clean addresses needed the exact
lookup. The test used random keys, timed the lookup alone, and used a fixed hash multiplier, which costs
the same as a random one. With 5,000 ranges and only 1,000 /64s, traffic near or inside a listed range was about 5 ns slower than today (84 ns against 79 ns).

### 5.10 Result on the real program

Measured on 2027-01-01 with `BenchmarkBlocklist`, in the same virtual machine as section 5.9. It times the
**whole XDP program** on packets from 32,768 different sources, with 1,768 ranges plus 200,000 IPv4
addresses or 60,000 IPv6 /64s loaded. Median of three runs:

| Traffic | Before | After |
|---|---|---|
| IPv4, not listed | 289 ns | 130 ns |
| IPv4, listed | 334 ns | 213 ns |
| IPv6, not listed | 226 ns | 126 ns |
| IPv6, listed | 231 ns | 162 ns |

Every time includes the cost of starting each test run, so the real ratio is better than it looks. With
every hash table full and 50,000 ranges, a sweep holds the lock for about 0.8 seconds. New blocks wait
for that long, but packets do not.

## 6. Configuration

```yaml
# Public blocklists. None are loaded by default.
blocklist_feeds:
  - name: spamhaus-drop-v4
    url: https://www.spamhaus.org/drop/drop_v4.json
    format: ndjson
    refresh: 24h

  - name: spamhaus-drop-v6
    url: https://www.spamhaus.org/drop/drop_v6.json
    format: ndjson
    refresh: 24h

  - name: our-own-list
    file: /etc/bladerunner/block.txt
    format: text
```

| Setting | Default | Meaning |
|---|---|---|
| `name` | required | Used in logs, metrics and the cache file name. Lowercase letters, digits and `-`. Must be unique. |
| `url` or `file` | exactly one | Where the list comes from. |
| `format` | `text` | `text` or `ndjson`. |
| `refresh` | `24h` | How often to download. Minimum `1h`. Not used for files. |
| `max_entries` | `25000` | Refuse the list if it is larger. |
| `allow_reserved` | `false` | Accept private and reserved ranges. Can lock you out. |

The example config file shows the Spamhaus lists commented out, with a link to the publisher's terms.

Changes apply on a reload. The contents of a local file are picked up without one.

## 7. When things go wrong

| Situation | What happens |
|---|---|
| Source down, slow or returning errors | Keep current entries. Retry with increasing delay, starting at 5 minutes. |
| Source down for weeks | Entries do not expire, as with the Redis feed. The last-success metric is the alert. |
| Source down at first ever start | Start without that list. Log a warning. |
| Download cut short, or an error page | The whole list is refused. Keep current entries. |
| List contains private ranges | Those entries are refused. The rest load. |
| Publisher removes a range | Removed after the next successful refresh. |
| A list drops a range that was also blocked by hand | The manual block is removed too, and the daemon logs the removal. Use the YAML `blocklist` for lasting blocks. |
| A legitimate visitor is listed | The operator adds them to `allowlist`. |
| Daemon stops, `persist: true` | Entries stay in the kernel and no longer update. |
| Dry-run is on | Matches are counted under `blocklist` but not dropped. |

**Metrics**, each labelled with the list name: `bladerunner_list_up`,
`bladerunner_list_entries`, `bladerunner_list_refused_entries`,
`bladerunner_list_rejected_total` and
`bladerunner_list_last_success_timestamp_seconds`. The most useful alert is a last success
older than three days.

## 8. Security, trust and licensing

* **Enabling a list lets its publisher drop traffic to your host.** The checks limit the
  damage from mistakes. They cannot stop a malicious publisher from listing a
  customer's network. Users should enable only lists they trust, and fill in
  `allowlist` first.
* The parser handles untrusted input while the daemon runs as root. Keep it small, limit
  input size and fuzz it.
* **Publishers' terms apply to the user.** Bladerunner downloads directly from the source
  and does not bundle lists. The Spamhaus terms make DROP free to use, but claim
  copyright and restrict use of the Spamhaus name in marketing. FireHOL warns that some of the lists it
  collects have their own licences. The docs should link to the terms, not summarise them.

## 9. Testing and delivery

| Step | Contents | Done when |
|---|---|---|
| 1 | Hash tables and ranges, for IPv4 and IPv6 | Verdicts match today's maps on random data. An expired /32 or IPv6 /64 no longer hides a listed range. Verifier tests pass |
| 2 | Bitmaps in front, for IPv4 and IPv6, with the shared locked update function | Verdicts still match, including while the daemon and the CLI change the list at the same time. A process killed mid-update never leaves a missing bit. The benchmark is repeated on the real program |
| 3 | Shared parser and entry checks | Unit and fuzz tests pass. Samples written in each list's format, with the thirteen reserved ranges, give the expected result |
| 4 | Reconciler, with the Redis feed moved onto it | All existing Redis tests pass unchanged. New tests cover two sources sharing a range, and the log message when the last source drops one |
| 5 | Local file source | A changed file is applied within a minute. A broken file keeps the old entries |
| 6 | HTTPS source and disk cache | Tests against a local HTTPS server cover cut-off, oversized, slow, error-page, unchanged and redirected responses, and repeated restarts |
| 7 | Metrics, documentation and a VM test | In the VM, a listed source is dropped, the allowlist beats it, and the block survives a restart with the source offline |

Step 5 is useful on its own: it works with any downloader the user already has. Tests must
never contact the real publishers.

## 10. Later

* **Per-list counters and dry-run.** Store a list number in each map value and count by it.
  This would let someone watch a new list before it drops anything, and pairs with "shadow
  rules" in [STATUS.md](../STATUS.md).
  The same change could record who added an entry, so manual blocks survive a list dropping the range.
* **A command to explain a block**, such as `bladerunner why 198.51.100.7`.
* **Higher list limits**, once the new lookup has been measured in real use.

## Sources

Checked on 2026-12-30.

* [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) and its [terms of use](https://www.spamhaus.org/drop/terms/)
* [FireHOL blocklist-ipsets](https://github.com/firehol/blocklist-ipsets) and [firehol_level1.netset](https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset)
* This repository: [feed.go](../../internal/feed/feed.go), [loader.go](../../internal/bpf/loader.go), [engine.go](../../internal/engine/engine.go), [systemd.go](../../cmd/bladerunner/systemd.go)
