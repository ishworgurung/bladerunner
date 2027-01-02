# 🔧 Operations

Every setting in the YAML file is explained in [CONFIGURATION.md](CONFIGURATION.md).

## 🚦 Rollout

1. `mode: generic` or `native`, `dry_run: true`. Run for at least a few days of
   normal traffic. The baseline and fingerprint baseline learn from it.
2. `bladerunner status` / `/metrics`: look at `rate_limit`, `amp_port`, `invalid`,
   `fragment` counters. Anything non-zero is traffic that *would* be dropped.
   Investigate before enforcing.
3. Fill `allowlist` (management, monitoring, upstream, peers).
4. `bladerunner dryrun off`.

## 📊 Metrics

`bladerunner_packets_total{reason}`, `bladerunner_bytes_total{reason}`, `bladerunner_attack`,
`bladerunner_attacks_total`, `bladerunner_offered_pps`, `bladerunner_baseline_pps`, `bladerunner_fp_rules_active`,
`bladerunner_fp_rule_{matched,dropped}_packets_total{rule}`, `bladerunner_autoblocks_total`,
`bladerunner_samples_total`, `bladerunner_samples_lost_total` (non-zero = raise ring size or
`sample_rate`). [Redis](#️-shared-lists-from-redis-optional) and
[public blocklists](#public-blocklists-optional) have their own metrics, listed there.

🚨 Alert on: `bladerunner_attack == 1`, `bladerunner_samples_lost_total` rate, `bladerunner_dry_run == 1`
in production. With feeds, also alert on `bladerunner_redis_up == 0` and on a
`bladerunner_list_last_success_timestamp_seconds` older than three days.

## 💾 Memory

The kernel maps take about 76 MB when empty (measured on kernel 7.4, x86-64), because most are
allocated in full at start. That way, adding a block during an attack cannot fail for lack of
memory. Blocked ranges add to this as they are loaded, and the daemon's own memory is extra. The
sizes are fixed, so allow for this on small servers and in VMs.

With the lists completely full (150,000 IPv4 and 40,000 IPv6 ranges), a test VM used about 126 MB
more than with none: 28 MB in the kernel and the rest in the daemon.

## 🔌 Persist vs. fail-open

* default: XDP detaches when `bladerunner run` exits → **traffic flows unfiltered**.
* `--persist`: the program stays attached (link pinned) with the last config.
  An attack flag left on keeps the tight limits; TTL rules age out. Entries from Redis
  and public blocklists stay but are no longer updated. Remove with
  `bladerunner detach`.
  Run it with the old binary before upgrading too: a newer CLI cannot always manage
  the maps of an older version.

## 🔄 Reload

`SIGHUP` re-reads the YAML and makes the running filter match it, **including
what was removed**: prefixes, blocklist feeds, countries and the Redis
connection. Prefixes added with the CLI stay. A file with an error is rejected
and changes nothing. A few settings need a restart, and a reload also resets
dry-run to the file's value and restarts learning: see [Changing settings while running](CONFIGURATION.md#changing-settings-while-running).

## 🚀 Running as a service (systemd)

`bladerunner systemd` writes a systemd unit for this machine, so an administrator
does not have to hand-write one:

```sh
sudo install -m 0755 bladerunner /usr/local/bin/bladerunner
sudo install -D -m 0640 my.yaml /etc/bladerunner/bladerunner.yaml   # the unit does nothing without this
bladerunner systemd                       # just print the unit and read it first
sudo bladerunner systemd --install        # write /etc/systemd/system/bladerunner.service
sudo systemctl daemon-reload
sudo systemctl enable --now bladerunner
```

Options: `--config` (default `/etc/bladerunner/bladerunner.yaml`), `--bin` (default
`/usr/local/bin/bladerunner`), `--pin` (must equal `pin_dir` in the config; default
`/sys/fs/bpf/bladerunner`), `--wait-iface` (how long to wait for the NIC at boot, default
30s), `--state-dir` (last-good config and downloaded blocklists, default
`/var/lib/bladerunner`), `--unit-dir`, and `--force` to overwrite an existing unit. Paths must be absolute
and free of spaces and special characters, because they go straight into the unit.

**What the unit does**

* **Starts before the network.** `DefaultDependencies=no`, `Wants=` and `Before=network-pre.target`
  put the filter ahead of network configuration, which is the point of a boot-time unit: no
  window with the host exposed and no filter.
* **Ready means attached.** The unit is `Type=notify`. bladerunner tells systemd it is ready only
  after XDP is attached (`sd_notify`), so units ordered after it can rely on the filter being up.
* **Waits for the interface.** At early boot the NIC may not exist yet; `run --wait-iface 30s`
  waits for it. If the device appears later than that, or after the network is up (hotplug), a
  window remains.
* **Last known-good config.** `run --last-good FILE` saves a copy of the config after it has
  loaded, validated and attached, and again after every successful SIGHUP reload. If the file
  later fails to load (a typo, a bad edit), the service starts from that copy instead and logs
  `config rejected: running with the LAST KNOWN-GOOD copy` as an error. It never overwrites the
  saved copy with a config it is only falling back to. If there is no usable copy, it refuses to
  start, as before. The copy lives in `/var/lib/bladerunner/last-good.yaml` (mode 0640).
* **Keeps downloaded blocklists.** They are in `/var/lib/bladerunner/lists`, so they are in force
  before the network is up.
* **Recovers from a crash.** `Restart=on-failure` restarts it after 2s. A crash leaves pin files
  behind that would make the next start refuse ("another instance is active"), so
  `ExecStartPre` runs `bladerunner detach` first (its failure is ignored).
* **Reload and stop.** `systemctl reload bladerunner` sends SIGHUP. Stopping the service
  detaches XDP, so the host runs unfiltered; this is the fail-open default (see "Persist vs.
  fail-open"). The unit does not use `--persist`, because a persisted filter would block the
  restart that `Restart=` performs.
* **Hardening** that leaves what XDP needs: `NoNewPrivileges`, `PrivateTmp`, `ProtectHome`,
  `ProtectSystem=strict` (with `/sys/fs/bpf` writable), `ProtectKernelModules`,
  `ProtectControlGroups`, `RestrictRealtime`, `LockPersonality`. It still runs as root; a
  least-privilege run mode is on the TODO list in [STATUS.md](STATUS.md).

**Tested** in the VM test (`make vmtest`, phase 6): `systemd-analyze verify`, the ordering
property, start with notify, XDP attached by the service, the last-good copy being saved,
filtering, restart with a deliberately broken config, recovery after `kill -9`, and stop
detaching XDP. A reboot with the unit enabled, to see it attach ahead of a real network
target, is not tested yet. Phase 7 runs public blocklists under the same service.

## 🖧 NIC notes

* Native XDP needs driver support (`ethtool -i`). Mellanox mlx5, Intel
  i40e/ice/ixgbe, Broadcom bnxt, virtio-net, and ENA support it. Check
  queue count vs XDP: some drivers need queues ≤ half the max.
* LRO/GRO/jumbo frames can block native attach. Disable LRO.
* Pin RX IRQs / use RSS so per-CPU load is even; XDP runs in softirq on the
  RX queue's CPU.

## 🩺 Troubleshooting

| Symptom | Likely cause |
|---|---|
| `attach ... operation not supported` | driver lacks native XDP: use `--mode generic` to test |
| `verifier: ...` | kernel too old or a changed program; attach the log to an issue |
| `... exists: another instance` | another instance is running, a previous `--persist` run, or leftovers from a crash or `kill -9`. If `pgrep bladerunner` shows nothing, run `bladerunner detach` |
| nothing is ever dropped | dry-run is on (`bladerunner status`), or your address is missing from a non-empty `protected` list (the `unprotected` counter grows) |
| a blocked source still gets through | it is also in `allowlist`, which always wins, or one of the two causes above |
| a block comes back after `bladerunner unblock` | Redis or a public blocklist lists the range. Add it to `allowlist`, or remove it from the source |
| a public blocklist has no effect | `bladerunner_list_up` is 0: search the log for `blocklist feed`. The daemon needs outbound HTTPS and DNS |
| a site or service cannot be reached from this host | its replies may be on a public blocklist: check `bladerunner list block`, then add it to `allowlist` |
| everything dropped after enforcing | allowlist missing; `bladerunner dryrun on` immediately |
| attack never detected | `detect.min_pps` above your real peak; check `bladerunner_offered_pps` |

## 🆘 When a flood locks you out of SSH

A server can be hit so hard that you cannot log in. Bladerunner can prevent this
if it was **already running** before the attack and the network link is **not full**.

**Why SSH stops working.** At very high packet rates, the kernel spends all its CPU
time receiving packets, and `sshd` barely gets to run. Most of that work happens
after the network driver hands a packet over: memory allocation, the firewall,
connection tracking and the TCP stack. In native mode, bladerunner drops unwanted
packets before any of it. See [BENCHMARKS.md](BENCHMARKS.md) for measurements.

### Will it help?

| What is overloaded | Does bladerunner help? |
|---|---|
| CPU, busy processing packets | **Yes.** This is what it is best at. |
| Connection tracking table or SYN backlog | **Yes**, for the packets it drops. |
| Network link or provider's port | **No.** Packets are lost before they reach the server. |
| The physical host under a virtual server | **No.** That happens outside your VM. |
| Packet rate too high even for XDP | **Partly.** The network card's queue overflows and loses packets at random, including SSH. |

### Prepare before an attack

1. **Run bladerunner from boot** with the [systemd unit](#-running-as-a-service-systemd).
   Start in dry-run, then enforce. Installing it during an attack is difficult if you
   cannot log in.
2. **Allowlist a fixed admin address**, such as a bastion host or VPN. A home address
   can change without warning.
3. **Keep a second way in** that does not use the attacked interface: the provider's
   console, IPMI or a private management network.
4. **Set `detect.min_pps` for your server.** The default of 100,000 pps may be too high
   for a small one, which could struggle before attack mode starts. See
   [CONFIGURATION.md](CONFIGURATION.md#detect).
5. **Alert on `bladerunner_attack`** from a separate monitoring server.
6. **Know how to get upstream help**, such as your provider's DDoS filtering or
   null-routing. Find out before you need it.

Two limits to plan for:

* **The allowlist does not give SSH priority.** It stops bladerunner from dropping your
  packets, but they wait in the same queue as the flood.
* **Forged source addresses weaken per-source limits**, because each address sends very
  little. Fingerprint rules are the defence there, and they only start once an attack
  has been detected.

### If you are locked out now

1. Log in through the provider's console or your management network.
2. Run `mpstat -P ALL 1` (from the `sysstat` package) and read the `%soft` column, the
   share of CPU time spent mostly on network packets. Check each CPU: one can be full
   while the average looks fine.
   * **`%soft` is high:** the CPU is overwhelmed by packets, and bladerunner can help.
   * **The CPUs are mostly idle, but the network is unusable:** the link or something
     upstream is probably full. Contact your provider.
3. If bladerunner is running, check `bladerunner status`. If dry-run is on, nothing is
   being dropped. Confirm that your admin address is in the allowlist
   (`bladerunner list allow`), then run `bladerunner dryrun off`.

## 🗄️ Shared lists from Redis (optional)

Several hosts can share one allow list and one block list through Redis. It is
**off by default** (`redis.enabled: false` in the YAML). The daemon only *reads*
Redis, on a timer, and copies what it finds into the kernel maps. Redis is never
consulted per packet, so it cannot slow the filter down.

**Data layout.** One Redis key per CIDR range, named `<key_prefix>:<list>:<cidr>`,
where `<list>` is `allow` or `block`. The value is free text (a reason, say).

```sh
redis-cli SET bladerunner:block:203.0.113.0/24 "port scanner" EX 3600   # blocked for an hour
redis-cli SET bladerunner:block:198.51.100.7   "bad host"               # permanent
redis-cli SET bladerunner:allow:10.1.2.0/24    "office"
redis-cli DEL bladerunner:block:203.0.113.0/24                          # lift the block
```

* The key's Redis TTL becomes the in-kernel TTL. A key with no TTL is permanent
  until you delete it. Deleting or expiring a key removes the range on the next poll.
* A bare address means /32 (IPv4) or /128 (IPv6). Host bits are masked off.
* The `protect` list stays YAML-only, because it switches a global filtering mode.

**Fail-open.** If Redis is down, slow or returns an error, the daemon changes
nothing: every entry already installed stays, and in-kernel TTLs keep running out
on their own. A sync reads both lists fully before it writes anything, so a failure
midway cannot leave a half-applied state. An outage is logged once (not every poll),
`bladerunner_redis_up` falls to 0, and the daemon starts normally even if Redis is
unreachable at boot. When Redis returns, the next poll applies its contents, which
is authoritative: entries it no longer has are withdrawn.

**Safety rails.**
* Block ranges broader than /8 (IPv4) or /16 (IPv6), including `0.0.0.0/0`, are
  refused and counted in `bladerunner_redis_invalid_keys_total`.
* Entries listed in the YAML are never removed, or shortened with a TTL, by the feed.
* A range that a public blocklist also lists stays blocked when its Redis key is deleted.
* `bladerunner unblock` or `unallow` on a range in Redis is undone within 5 minutes. Delete the
  key instead.
* `max_entries` caps each list (allow is also capped at 1000 by the kernel map).
* The allowlist still beats the blocklist in the data plane, and dry-run still
  applies to Redis-fed blocks.
* Anyone who can write to this Redis can drop traffic on every host that reads
  it. Use a private network, an ACL user (`username`), TLS (`tls`, `ca_file`) and a
  password, supplied through the environment variable named by `password_env` so the
  secret stays out of the YAML.

**Metrics:** `bladerunner_redis_up`, `_syncs_total`, `_sync_errors_total`,
`_invalid_keys_total`, `_truncated_total`, `_apply_errors_total`,
`_last_sync_timestamp_seconds` and `_entries{list}`. Changed connection
settings apply on a reload (SIGHUP). The old entries stay until the new server has been read.

**Tests.** `go test ./internal/feed` starts a real Redis in Docker (or uses
`BLADERUNNER_TEST_REDIS=host:port`) and covers sync, TTLs, removal, bad keys, the
YAML guard and an outage with recovery. `scripts/vmtest.sh` repeats the main
scenarios with the real BPF maps in each VM, using a Redis on the host
(`--no-redis` skips it).

## Public blocklists (optional)

Settings are in [CONFIGURATION.md](CONFIGURATION.md#public-blocklists). A list like Spamhaus
DROP blocks networks known to be run by criminals. **It does not stop most large floods**,
which come from infected devices on ordinary networks or from forged addresses. Replies from
a listed network are dropped too, so this host cannot open connections to it either.

**What happens when.**

| Situation | Result |
|---|---|
| Boot | The last good copy of each list is in force before the network comes up |
| Publisher down, slow or returning errors | Current entries stay. Retried after 5 minutes, then less and less often. If nothing could be reached at all, after 30 seconds |
| Error page, cut-off download, or more than 5% unreadable lines | The whole new version is refused. Current entries stay |
| Private, reserved or very broad ranges, or a range that contains an address of this host | Those entries are refused and counted. The rest load |
| Restart | No new download before the normal time, even in a crash loop |

**Exceptions.** Use `allowlist`; it always wins. `bladerunner unblock` on a listed range is
undone within 5 minutes.

**Blocks made by hand.** If you run `bladerunner block` on exactly a range that a list
contains, the block goes away when the list drops that range. Put lasting blocks in the YAML
`blocklist`. The daemon logs each range it removes: `feed range removed: no source lists it
any more`.

**A list shrank to less than half.** The new version is refused, in case it is a mistake. If
it is right, delete the cached copy named in the log. The next scheduled download then accepts
it. This does not apply to local files.

**Files.** Downloads are kept in `/var/lib/bladerunner/lists` (`--lists-dir`): `<name>.cache`
is the last good copy, and `<name>.attempt` records when the next download is allowed. Under
systemd a local list cannot be in `/home`, because of `ProtectHome`. To stop using a local
list, remove it from the config: an empty file is refused.

**Metrics**, each with a `list` label: `bladerunner_list_up`, `bladerunner_list_entries`,
`bladerunner_list_refused_entries`, `bladerunner_list_rejected_total` and
`bladerunner_list_last_success_timestamp_seconds`. Alert when the last success is older than
three days.

## Blocked countries (optional)

Settings and warnings are in [CONFIGURATION.md](CONFIGURATION.md#blocking-countries). Each country
is two blocklist feeds named `country-<code>-v4` and `country-<code>-v6`, so everything in the
section above applies: the daily refresh, the cached copies, the safety checks and the metrics.

* `bladerunner country block` downloads and checks the ranges itself, then saves the country in
  `countries.json` in the lists directory. The daemon notices within a second. If the download
  fails, nothing changes.
* If the daemon runs with another `--lists-dir` or `pin_dir`, pass the same `--lists-dir` and `--pin`.
* `bladerunner country list` shows how many ranges are in force, and the problem if there is one.
* ipdeny.com allows about 20 downloads a minute. Lists it turns away are retried after 5 minutes.

## 🖥️ VM tests (x86-64, aarch64, riscv64)

`scripts/vmtest.sh` boots a QEMU virtual machine for each target CPU, copies the
matching `bladerunner` binary onto it, attaches XDP to the VM's test network card and
drives traffic at it from the host, as if the host were a remote client. It
needs no root. CI runs the same script (the `vmtest` job in `ci.yml`).

```sh
make dist                       # cross-build dist/bladerunner-linux-{amd64,arm64,riscv64}
make vmtest                     # all three architectures
make vmtest VMARCH=x86_64      # one architecture
scripts/vmtest.sh --boot-only riscv64   # just check that a VM boots
make vmtest-native              # x86-64 with XDP in native (driver) mode
```

**Requirements:** `qemu-system-{x86_64,aarch64,riscv64}`, `qemu-img`,
`genisoimage` (or `mkisofs`/`xorriso`), `ssh`, `python3`, `curl`, and network
access to download the Ubuntu cloud images on first use (about 2 GB for all
three, cached in `~/.cache/bladerunner-vmtest`; each is checked against Ubuntu's
published SHA-256 sums). aarch64 needs UEFI firmware (`qemu-efi-aarch64`);
riscv64 needs `u-boot-qemu` or the EDK2 RISC-V firmware.

**Native (driver-mode) XDP.** `make vmtest-native` runs the same tests with the
program attached in native mode, and `make vmbench` compares native and generic mode
over several runs. Both are explained, with the NIC settings and the results, in
[BENCHMARKS.md](BENCHMARKS.md).

**How it works.** Each VM has two network cards:

* `mgmt0` uses QEMU's built-in user-mode networking with a forwarded SSH port.
  It is only for copying files and running commands, and XDP is never attached
  to it, so the control channel cannot be cut by the filter under test.
* `test0` is wired to a QEMU `stream` socket (a localhost TCP port). The host
  writes raw Ethernet frames to that socket (`scripts/vmtest/client.py`) and they
  arrive on `test0`, where bladerunner's XDP program is attached. This avoids
  TAP devices, bridges and `sudo`, and lets the client pick any source address,
  port and TTL.

Inside the VM a small receiver (`scripts/vmtest/rx.py`) counts the datagrams
that actually reach userspace. Anything XDP drops never arrives, so those counts
are the ground truth. The test checks that clean traffic is delivered, that a
blocklisted source, amplification-port traffic and a TTL-blocked source are
dropped, that the TTL block expires, that dry-run lets would-be drops through,
and that a baseline followed by a flood is detected and mitigated. Later phases cover the Redis
feed, the systemd service and public blocklists.

**Speed.** x86-64 uses KVM when the host is x86-64 and `/dev/kvm` is writable
(boots in about 30 seconds). aarch64 and riscv64 are fully emulated and take
minutes to boot, and the flood rate and detection thresholds are scaled down
automatically. Pass-direction checks allow a few lost frames; drop-direction
checks are exact.

**Limits.** The host is a client in the sense of being a separate sender, but it
injects frames directly rather than going through the host's own TCP/IP stack,
so this does not test routing, ARP or TCP behaviour. The default XDP mode is
`generic`; `--xdp-mode native` uses driver mode on the guest's virtio-net card.
The CI workflow has a native x86-64 job, but GitHub Actions is currently disabled for
this repository.

**Shared shell libraries** (`scripts/lib/`): `common.sh` (logging, dependency
checks, exit cleanup, assertions), `vm.sh` (image download and verification,
cloud-init seed, QEMU launch for each architecture, SSH helpers) and
`assert_summary.sh`.
