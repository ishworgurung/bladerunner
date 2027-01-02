# ⚙️ Configuration reference

This page explains every setting in the YAML file. A ready-to-edit copy with the
defaults is in [configs/bladerunner.yaml](../configs/bladerunner.yaml).

## Start here

For one server, this is a complete config:

```yaml
interface: eth0          # your network interface, see `ip link`
dry_run: true            # count only, drop nothing
allowlist:
  - 192.0.2.10/32        # replace with the address you administer from
```

Run it, watch `bladerunner stats` for a few days, then enforce with
`bladerunner dryrun off`. To keep enforcing after a restart, also set
`dry_run: false` in the file.

**Words used on this page**

* **Source**: the address that sent the packet. **Destination**: the address it is going to.
* **pps**: packets per second.
* **Range**: a block of addresses such as `198.51.100.0/24`. A single address also works.
* **Durations** are written `500ms`, `30s`, `10m` or `1h`.

**How the file is read**

* A setting you leave out keeps its default.
* A misspelled or unknown setting stops bladerunner from starting.
* The `run` flags `--iface`, `--mode`, `--dry-run` and `--persist` override the file.

## What happens to a packet

Checks run in this order. The first one that decides wins.

| # | Check | Setting | Result | Counter in `stats` |
|---|---|---|---|---|
| 1 | Not IPv4 or IPv6 (ARP, for example) | always on | pass | `non_ip` |
| 2 | Broken or cut-off headers | always on | drop | `malformed` |
| 3 | Source is trusted | `allowlist` | pass | `allow` |
| 4 | IPv6 neighbour discovery | always on | pass | `exempt` |
| 5 | Destination is not one you defend | `protected` | pass | `unprotected` |
| 6 | Source is blocked | `blocklist`, `blocklist_feeds`, `blocklist_countries`, `heavy_hitter`, `redis`, CLI | drop | `blocklist` |
| 7 | Impossible TCP flags or port 0 | `sanity` | drop | `invalid` |
| 8 | IP fragment | `drop_fragments` | drop | `fragment` |
| 9 | Reflection attack reply | `amp_ports` | drop | `amp_port` |
| 10 | Matches an attack pattern | `fingerprint` | drop | `fp_rule` |
| 11 | Source is over its allowance | `rate_limit`, `limits` | drop | `rate_limit` |
| 12 | Nothing objected | | pass | `pass` |

In dry-run, "drop" means "count it, then let it through". The counters go up either way.

## Where and how to run

| Setting | Default | What it does |
|---|---|---|
| `interface` | none, required | The interface to filter. Only arriving packets are checked, never outgoing ones. |
| `mode` | `native` | `native` runs in the network driver and is fast. It fails to start if the driver lacks support; there is no automatic fallback. `generic` works on any interface but is much slower. |
| `dry_run` | `true` | `true` counts what would be dropped but drops nothing. `false` drops. |
| `persist` | `false` | What happens when the daemon stops. `false`: the filter is removed and traffic flows unfiltered. `true`: the filter stays until `bladerunner detach`, which you must also run before starting again. |
| `pin_dir` | `/sys/fs/bpf/bladerunner` | Where the CLI finds the running instance. It must be on a BPF filesystem. If you change it, add `--pin DIR` to CLI commands. |
| `metrics` | `127.0.0.1:9100` | Address serving Prometheus metrics at `/metrics`. `""` turns it off. It has no authentication, so do not expose it publicly. |

## Who to defend, trust and block

These three lists are easy to confuse. `protected` is about **where a packet is
going**. The other two are about **who sent it**.

| Setting | Matches | Default | What it does |
|---|---|---|---|
| `protected` | destination | `[]` | Which of **your** addresses to defend. Empty means everything arriving on the interface. |
| `allowlist` | source | `[]` | Senders that skip every filter. |
| `blocklist` | source | `[]` | Senders that are always dropped. |

### `protected`

* **One server:** leave it as `[]`.
* **A router or gateway:** list the addresses behind it that you want defended.

> [!WARNING]
> Once the list has any entry, traffic to every address **not** on it passes
> unchecked, even from a blocklisted source. If you leave example addresses in
> the list, or list only IPv4 on a server that also has IPv6, that traffic is not
> filtered. The sign is a growing `unprotected` counter in `bladerunner stats`.

`bladerunner protect PREFIX` only has an effect if the file already has at least
one `protected` entry.

### `allowlist`

Put your own admin address, monitoring and upstream routers here **before** you
enforce, or you can lock yourself out. It beats the blocklist, so a block test
from an allowlisted address will never show drops. It holds up to 1,024 ranges
for IPv4 and 1,024 for IPv6.

### `blocklist`

Entries in the file are permanent. For a temporary block on a running instance, use
`bladerunner block 198.51.100.0/24 --ttl 1h`. Blocks made with the CLI are
not saved to the file.

To load whole lists of bad networks, see [Public blocklists](#public-blocklists).

## Fixed filters

These apply all the time, attack or not.

| Setting | Default | What it does | Change it when |
|---|---|---|---|
| `amp_ports` | 14 ports | Drops likely reflection attack replies, by UDP **source** port and size. See below. | This host is a DNS resolver, or polls SNMP |
| `drop_fragments` | `true` | Drops every piece of a fragmented IP packet. | You carry tunnels or VPNs, or expect large UDP messages |
| `sanity` | `true` | Drops TCP with no flags, SYN+FIN or SYN+RST, TCP to or from port 0, and UDP to port 0. | Rarely |

### `amp_ports`

In a reflection attack, someone sends small requests to public servers while
pretending to be you, and the large replies flood you. The replies come from
well-known UDP source ports.

Each entry is `source port: size`. A UDP packet from that port is dropped if it is
**that many bytes or larger**, counting the IP header. `0` drops every size.

| Port | Default | Service | | Port | Default | Service |
|---|---|---|---|---|---|---|
| 11 | 0 | systat | | 161 | 200 | SNMP |
| 17 | 0 | quote of the day | | 389 | 200 | CLDAP |
| 19 | 0 | chargen | | 1900 | 300 | SSDP / UPnP |
| 53 | 512 | DNS | | 3702 | 0 | WS-Discovery |
| 69 | 0 | TFTP | | 5353 | 0 | mDNS |
| 111 | 0 | portmapper | | 11211 | 0 | memcached |
| 123 | 200 | NTP | | | | |
| 137 | 0 | NetBIOS | | | | |

> [!WARNING]
> Your entries are **merged** with these defaults. Deleting a line, or writing
> `amp_ports: {}`, does **not** turn a default port off.

```yaml
amp_ports:
  53: 65535      # turns port 53 off in practice; the other defaults stay on
```

```yaml
amp_ports:       # nothing after the colon: turns the whole filter off
```

* **DNS (53):** large replies to this host's own lookups are dropped too. If the host is
  a DNS resolver, turn this port off.
* **NTP (123):** normal time-sync replies are well under 200 bytes, so they pass.
* You can have at most 256 ports in total.

## Rate limits

`rate_limit` (default `true`) turns this section on or off.

Each source address gets its own allowance for each type of traffic, so one
sender cannot use up another's. All addresses in an IPv6 /64 share one allowance.

* `pps`: the sustained rate allowed. `0` means unlimited.
* `burst`: how many packets may arrive at once after a quiet period.

| Type | Traffic | `limits.normal` (pps / burst) | `limits.attack` (pps / burst) |
|---|---|---|---|
| `syn` | New TCP connection attempts | 2000 / 4000 | 200 / 400 |
| `udp` | UDP, except DNS queries | 20000 / 40000 | 2000 / 4000 |
| `dns` | UDP sent **to** port 53 | 2000 / 4000 | 200 / 400 |
| `icmp` | Ping and other ICMP | 200 / 400 | 20 / 40 |
| `any` | Everything else, including established TCP | unlimited | unlimited |

`limits.attack` replaces `limits.normal` for **every** source while an attack is
detected, including innocent ones. Set both with real users in mind: a whole office
or mobile network can share one address. About 10 times your busiest real client
is a good start for `normal`.

Limits are approximate. Expect a few percent of error on busy multi-queue machines.

## Automatic detection and response

| Part | When it acts | What it does |
|---|---|---|
| `detect` | always | Decides whether an attack is happening. Switches `limits` from `normal` to `attack`. |
| `fingerprint` | only during an attack | Filters packets that look like the attack, from any address. |
| `heavy_hitter` | always, attack or not | Temporarily blocks single sources that send too much. |

### `sample_rate`

Default `128`: about 1 in 128 packets is copied to the daemon for analysis. A lower
number is more accurate but costs more CPU. `fingerprint` and `heavy_hitter` depend on
it, so `0` (off) is only accepted when both are disabled. If
`bladerunner_samples_lost_total` keeps rising, use a higher number.

### `detect`

An attack starts when the total arriving rate is above **both**
`trigger_factor` × the normal rate **and** `min_pps`. The total counts every packet,
including ones that are allowed or dropped.

*Example with the defaults:* if you normally get 50,000 pps, the trigger is
150,000 pps. If you normally get 1,000 pps, three times that is only 3,000, so the
`min_pps` floor of 100,000 applies instead.

| Setting | Default | What it does |
|---|---|---|
| `detect.interval` | `1s` | How often to measure and react. Minimum `100ms`. |
| `detect.alpha` | `0.05` | How fast the learned normal rate follows current traffic. Above 0, up to 1. Higher adapts faster, but a slowly growing attack is then more easily learned as normal. Learning pauses during an attack. |
| `detect.trigger_factor` | `3` | How many times the normal rate counts as an attack. Must be above 1. |
| `detect.min_pps` | `100000` | Never call it an attack below this rate. Set it to about twice your busiest normal second. **On a small server the default may be too high to ever trigger.** |
| `detect.release_after` | `30s` | The attack ends after the rate has stayed below 70% of the trigger level for this long. |

To pick `min_pps`, watch `bladerunner_offered_pps` in the metrics at your busiest time.

### `fingerprint`

During an attack, sampled packets are grouped by what they have in common:
protocol, source or destination port, size, TTL and TCP flags. A group that is
large enough gets a rule:

* **Not seen in normal traffic:** drop it.
* **Seen before, but far above its normal rate:** limit it to a total rate shared by all senders.

A legitimate kind of traffic that first appears during an attack can be
dropped by mistake, which is one reason to run in dry-run first. List active rules with
`bladerunner rules`. At most 32 are active at once, largest first.

| Setting | Default | What it does |
|---|---|---|
| `fingerprint.enabled` | `true` | Turns this feature on or off. |
| `fingerprint.min_tuple_pps` | `20000` | Ignore groups below this rate... |
| `fingerprint.min_share` | `0.10` | ...or below this share of the traffic being analysed (`0.10` is 10%). A group must reach both. |
| `fingerprint.rate_factor` | `2` | A known group is limited once it exceeds this many times its normal rate, and is limited to that rate. |
| `fingerprint.min_rate_pps` | `1000` | Such a limit is never set lower than this. |
| `fingerprint.baseline_alpha` | `0.1` | Like `detect.alpha`, but for each group's normal rate. |
| `fingerprint.rule_ttl` | `2m` | A rule expires this long after its group last qualified. It is renewed while the attack continues, and expires even if the daemon dies. |

### `heavy_hitter`

Adds a temporary blocklist entry for a source that keeps sending too much.
For IPv6, the whole /64 is blocked.

| Setting | Default | What it does |
|---|---|---|
| `heavy_hitter.enabled` | `true` | Turns this feature on or off. |
| `heavy_hitter.pps` | `20000` | Block a source that sends at least this much (estimated from samples)... |
| `heavy_hitter.windows` | `3` | ...for this many `detect.interval`s in a row. With the defaults, 3 seconds. |
| `heavy_hitter.block_ttl` | `10m` | How long the block lasts. |
| `heavy_hitter.max_per_tick` | `256` | The most sources to block per interval, to limit the damage from a mistake. |

* Put large legitimate senders (backup servers, a CDN, a proxy) in `allowlist`.
* Attackers can fake source addresses, so an innocent address can get blocked.
* Entries are added **even in dry-run**. Before enforcing, check
  `bladerunner list block`, because any unexpired entry starts dropping at once.

## Shared lists from Redis

Optional. Lets several hosts share one allow list and one block list. Key format,
failure behaviour and security advice are in
[OPERATIONS.md](OPERATIONS.md#️-shared-lists-from-redis-optional).

| Setting | Default | What it does |
|---|---|---|
| `redis.enabled` | `false` | Turns this feature on or off. |
| `redis.addr` | `127.0.0.1:6379` | Redis server, as `host:port`. |
| `redis.username` | empty | Redis 6+ ACL user, if you use one. |
| `redis.password_env` | `BLADERUNNER_REDIS_PASSWORD` | The **name** of the environment variable that holds the password. Do not put the password itself here. If the variable is unset, no password is sent. |
| `redis.db` | `0` | Redis database number. |
| `redis.tls` | `false` | Encrypt the connection (TLS 1.2 or later) and verify the server. |
| `redis.ca_file` | empty | PEM file of the CA to trust, with `tls: true`. Empty uses the system CAs. |
| `redis.key_prefix` | `bladerunner` | Start of each key name: `<key_prefix>:<allow or block>:<range>`. |
| `redis.poll_interval` | `10s` | How often to re-read the lists. Minimum `1s`. |
| `redis.timeout` | `2s` | Limit for each network operation. At least `50ms` and no longer than `poll_interval`. |
| `redis.max_entries` | `50000` | The most ranges to read per list, from 1 to 262144. The allow list stops at 1,000 regardless. |

## Public blocklists

Optional. Loads lists of bad networks and keeps them up to date. How it works, what to
watch and how to fix problems are in [OPERATIONS.md](OPERATIONS.md#public-blocklists-optional).

```yaml
blocklist_feeds:
  - name: spamhaus-drop-v4
    url: https://www.spamhaus.org/drop/drop_v4.json
    format: ndjson
  - name: our-own-list
    file: /etc/bladerunner/block.txt
```

| Setting | Default | What it does |
|---|---|---|
| `name` | required | Used in logs, metrics and the cache file name. Up to 63 lowercase letters, digits and `-`, not starting with `-`. Must be unique, and not `redis`. |
| `url` or `file` | exactly one | Where the list comes from: an `https://` address without a user name or password, or the absolute path of a local file. |
| `format` | `text` | `text`: the first word on each line, with `#` and `;` starting a comment. `ndjson`: one JSON object per line with a `cidr` field, as Spamhaus DROP uses. |
| `refresh` | `24h` | How often to download. Minimum `1h`. Not used for files, which load within a minute of a change. |
| `max_entries` | `25000` | Refuse the whole list if it is larger, from 1 to 150000. |
| `allow_reserved` | `false` | Accept private and reserved ranges such as `10.0.0.0/8`. **This can lock you out.** |

All lists and blocked countries together may hold 150,000 IPv4 and 40,000 IPv6 ranges. A list
that does not fit is left out whole. Lists go first, in the order of the file, then countries.

> [!WARNING]
> Enabling a list lets its publisher block traffic to your host. Use only lists you trust,
> read their terms, and fill in `allowlist` first.

## Blocking countries

Optional. Drops everything sent from the address ranges of a country.

```yaml
blocklist_countries: [kp]      # two-letter codes; kp is North Korea
```

Or from the command line, which takes effect within seconds, survives restarts and does not
change the config file:

```sh
sudo bladerunner country block kp
sudo bladerunner country list
sudo bladerunner country unblock kp
```

A country in the config file can only be unblocked there.

| Setting | Default | What it does |
|---|---|---|
| `blocklist_countries` | `[]` | Countries to block, as ISO 3166-1 alpha-2 codes: see [ipdeny.com](https://www.ipdeny.com/countries/) or [codes.txt](../internal/country/codes.txt). The United Kingdom is `gb`. |
| `country_source.ipv4` | ipdeny.com | Where the IPv4 ranges come from: an `https://` or `file://` address in which `{cc}` stands for the code in lower case. |
| `country_source.ipv6` | ipdeny.com | The same for IPv6. `""` blocks IPv4 only. If the publisher has no IPv6 list for a country, that is not an error. |
| `country_source.format` | `text` | As `format` above. |

To use another provider, or ranges you export yourself, change both addresses:

```yaml
country_source:
  ipv4: file:///etc/bladerunner/geo/{cc}-v4.txt
  ipv6: file:///etc/bladerunner/geo/{cc}-v6.txt
```

> [!WARNING]
> * **Replies are dropped too.** This host can no longer reach servers in a blocked country:
>   think of package mirrors, DNS servers and APIs.
> * **You can lock yourself out.** The `allowlist` always wins, so put your own address there
>   first. `country block` refuses to cut off the SSH session it is run from, unless you add
>   `--force`. Nothing checks this for countries in the config file.
> * **It is approximate.** The lists mostly say where a range is registered. VPNs, proxies and
>   cloud servers get around it, and some people elsewhere are blocked by mistake.
> * Read the provider's terms before you rely on it.

## Changing settings while running

Edit the file, then send SIGHUP (`systemctl reload bladerunner` or
`pkill -HUP bladerunner`). If the new file has an error, it is rejected, logged, and the old
settings stay.

| Change | Applied by a reload? |
|---|---|
| `limits`, `rate_limit`, `sanity`, `drop_fragments`, `amp_ports`, `sample_rate` | Yes |
| `detect`, `fingerprint`, `heavy_hitter` | Yes |
| `protected`, `allowlist`, `blocklist`: adding and removing | Yes. A range that Redis, a blocklist feed or a blocked country also lists stays |
| `redis`, `blocklist_feeds`, `blocklist_countries`, `country_source` | Yes. A feed whose address changed keeps its old entries until the new list has arrived |
| `interface`, `mode`, `persist`, `pin_dir`, `metrics` | **No.** Restart. The log names the ones that changed |

Ranges added with `bladerunner block`, `allow` or `protect` are not in the file, so a reload leaves
them alone. The exception is a range that was in the file as well: taking it out of the file
removes it.

> [!WARNING]
> * A reload sets dry-run to whatever the **file** says. This undoes
>   `bladerunner dryrun on|off` and the `--dry-run` flag.
> * A reload forgets the learned normal rates and learns them again. Avoid reloading
>   during an attack: attack traffic can be learned as normal, and the tight
>   `limits.attack` can stay on after the attack ends.
