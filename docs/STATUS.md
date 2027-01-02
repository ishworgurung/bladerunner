# 📋 Status and TODO

Last verified 2026-11-25 on a Linux 7.4 desktop (x86-64) with clang 23.1, Go 1.27.4 and
QEMU 11.1.2. The test VMs ran Ubuntu 24.04 (kernels 6.8 on x86-64 and aarch64, 7.0 on
riscv64). Items marked "not re-run" last passed on an earlier version of the code.

Rows dated 2027-01-01 were run on the code with the faster blocklist lookup. The other rows predate it.

## ✅ Tested

| Check | Result |
|---|---|
| Static checks (`make lint`: `gofmt`, `go vet`, `staticcheck`, `shellcheck`, `actionlint`, `ruff`, `mypy`, `yamllint`; also a CI job) | Clean. `staticcheck` is run through `go run` at a pinned version, because a packaged binary built with an older Go fails on Go 1.27 code. `actionlint`, `ruff`, `mypy` and `yamllint` run when installed. `clang-tidy` only reports style noise on the BPF code. No Markdown linter is set up |
| Go unit tests (`go test -race ./...`: detector, fingerprinting, heavy hitters, config, metrics, Redis feed) | Pass, including with the race detector. The kernel-loading tests in `internal/bpf` skip without root, so this run does not cover them |
| Verifier accepts the XDP program | **2027-01-01:** yes, on kernels 7.4 and 6.8 (x86-64). `TestVerifierComplexity`: 45,075 instructions, budget 100,000. Before the blocklist change also on 6.8 (aarch64) and 7.0 (riscv64) |
| Kernel-side tests (verifier load + `BPF_PROG_TEST_RUN`) | **2027-01-01:** 18/18 pass on kernel 7.4, run as root in a minimal VM rather than with `make test`. They now also cover blocklist verdicts against a reference model, leftover bitmap bits, and writers that run at the same time or are killed (20 repeat runs each) |
| Blocklist lookup cost (`BenchmarkBlocklist` in `internal/bpf`, whole program) | **2027-01-01:** unlisted IPv4 289 to 130 ns, unlisted IPv6 226 to 126 ns. Details: [design/cidr-feeds.md](design/cidr-feeds.md#510-result-on-the-real-program) |
| Loopback end-to-end (XDP generic mode, 30s, `make e2e`) | **Not re-run** (needs root). Passed earlier: load went from a 739 pps baseline to 19,200 pps and was detected, two fingerprint rules were installed, the flooding source was blocked, clean traffic kept flowing |
| Cross-architecture VM test, generic mode (`make vmtest`: QEMU x86-64 with KVM, aarch64 and riscv64 emulated; XDP on a virtio-net NIC, host injects traffic) | **2027-01-01,** x86-64: 43/43 checks pass, including the systemd and blocklist feed phases (attach and attach-mode check, clean delivery, blocklist, amplification port, TTL block and expiry, dry-run, flood detection with fingerprint rule and auto-block, and the Redis phase). aarch64 and riscv64: 10/10 passed before the Redis phase and the attach-mode check were added; **not re-run** since |
| Native (driver-mode) XDP on virtio-net (`make vmtest-native`, x86-64 with KVM) | **2027-01-01:** 34/34 checks pass without the Redis phase, including the check that the kernel lists the program as driver mode. Single queue pair; multi-queue (tap/vhost) and real NIC drivers are not tested |
| systemd unit (`bladerunner systemd`, `--last-good`, `Type=notify`; `go test ./cmd/...`, `make vmtest` phase 6) | Pass: unit text and unsafe-value refusal, `systemd-analyze verify` (host and guest), last-good save, atomic write and fallback logic, notify and interface-wait helpers. In the x86-64 VM with real systemd: start returns only after XDP attaches, ordering before `network-pre.target`, filtering, a broken config falls back to the last good copy, restart after `kill -9`, stop detaches XDP. Not run on aarch64 and riscv64; no reboot test |
| Public blocklists (`go test ./internal/lists ./internal/reconcile ./internal/cidr`; `make vmtest` phase 7) | **2027-01-01:** 10/10 feed checks pass in the x86-64 VM, in generic and native mode, under the real systemd service: an HTTPS list and a local file block, the allowlist wins, the block survives a restart with the publisher offline, and the list is downloaded only once. Unit tests run against an HTTPS server in the test process: error page, cut-off, oversized, unchanged, redirected and shrunken lists, restarts, crash loops, a damaged cache, this host's own addresses, and two sources sharing a range. 4 million fuzz runs without a finding. The real Spamhaus DROP and FireHOL level 1 files were parsed once by hand; no test contacts a publisher. Not tested: a multi-day run against a real publisher |
| Full reload and countries (`go test ./cmd/... ./internal/engine ./internal/country ./internal/lists`; `make vmtest` phase 8) | **2027-01-02:** the whole x86-64 VM test passes, 56/56 in generic mode with Redis and 47/47 in native mode without it. New checks: entries and feeds taken out of the file pass again after a reload while the others stay blocked, a country is blocked and unblocked from the command line, survives a restart, and is refused if it covers the SSH session. Unit tests cover changing feeds and Redis settings while running, with the race detector. The North Korea list was downloaded once from ipdeny.com by hand. Changing the Redis server live was not tested against real servers |
| Redis list feed (`go test ./internal/feed`, real Redis in Docker; `make vmtest` phase) | Pass: sync, TTL carry-over, key deletion and expiry, invalid and too-broad ranges refused, YAML entries protected, entry cap, outage keeps all entries (fail-open) and recovery. In the x86-64 VM with real BPF maps: block and allow from Redis take effect, allow beats a YAML block, the block still holds while Redis is down. Not run on aarch64 and riscv64 |
| Native vs generic XDP cost (`make vmbench`, x86-64 KVM, 4 vCPUs, virtio-net, drop path only; 60 B, 512 B, 1472 B and IMIX packets, up to 25 Gbit/s, 3 runs per mode) | Native used 45 to 49% less CPU per dropped packet for small packets and 65 to 82% less for larger and mixed ones (higher still past 10 Gbit/s, but those figures are probably too high). Generic saturated one CPU at about 3.2 M pps for every packet size (14 Gbit/s at 512 B, 9 Gbit/s of IMIX) and lost packets or slowed the sender; native used 2 to 4% of the CPUs and kept up with everything the host could send (25 Gbit/s of 1472 B, 17.9 of 512 B, 13.8 of IMIX; the host sender caps at 4 to 5 M pps). Relative figures on a software NIC. Details: [BENCHMARKS.md](BENCHMARKS.md) |
| Genuine web requests during the flood (`make vmbench BENCH="--http ..."`, 512 KiB page at 50 requests/s through the same virtual NIC, 512 B, 1472 B and IMIX floods at 10 to 25 Gbit/s offered, 3 runs per mode) | With generic mode, past its ceiling of about 3.1 M pps, requests wait seconds (TTFB p99 0.6 to 3 s), 55 of 1500 fail at 512 B and 540 of 1500 at IMIX 10 Gbit/s, and in the heavier IMIX stages all of them fail. With native mode, none of 18,000 requests failed; p99 TTFB was 1 to 54 ms (one stage 486 ms). Below the generic ceiling (full-size packets) the two modes are the same. Native's 36 to 45 ms at the heaviest stages is mostly harness queueing. Details and caveats: [BENCHMARKS.md](BENCHMARKS.md) |

## 🧪 Not tested (TODO)

- [ ] **GitHub Actions.** Actions is disabled for the repository and the workflows (`ci`, `build`, `cleanup`) have never run in their current form. That includes the `vmtest` job and its native x86-64 entry. Re-enable, run them, and fix what breaks (package names, KVM setup, run time, artifact storage quota).
- [ ] **`make e2e`** on the current code (needs root). The eBPF license string is still `"Dual BSD/GPL"` and has not been tried with other values.
- [ ] **aarch64 and riscv64 VM runs** with the faster blocklist lookup, the Redis and blocklist feed phases and the attach-mode check.
- [ ] **[BENCHMARKS.md](BENCHMARKS.md) figures** with the faster blocklist lookup, which they predate.
- [ ] **Real NIC drivers.** Native mode and the benchmark have only been run on virtio-net. Candidates: two EC2 instances with the ENA driver, or two physical machines with Intel or Mellanox NICs.
- [ ] **Multi-queue.** Needs a tap or vhost backend (root), or real hardware. Every run so far used one queue and one CPU.
- [ ] **Throughput past the test harness.** The host sender and QEMU top out at about 4 to 5 M pps, so native's own ceiling was never reached.
- [ ] **Kernels older than ~5.15.** Native attach on virtio-net also needs a kernel that tolerates a single queue pair (the tested 6.8 and 7.0 do).
- [ ] **Soak run in dry-run on production traffic** for a few days.

## 🛰️ Central control plane (proposed, not built)

**Goal:** run bladerunner on many hosts and manage them from one place: see every host, change
one host or a group, update feeds and lists, and upgrade the binary, all from a dashboard.

Today each host is managed on its own, through its YAML file, the CLI and `/metrics`. Only
Redis and the public blocklists are shared. Elsewhere in these docs "control plane" means the
Go daemon on one host; here it is always the **central** control plane.

```mermaid
flowchart LR
    OP["Operator"] --> UI["Dashboard and API"]
    subgraph CC["Central control plane"]
        UI --> ST["Hosts, groups, config versions, audit log"]
        FD["Feed downloader"] --> ST
    end
    PUB["Blocklist publishers"] --> FD
    A1["Agent: host 1"] -->|"outbound mTLS"| CC
    A2["Agent: host 2"] -->|"outbound mTLS"| CC
    A3["Agent: host N"] -->|"outbound mTLS"| CC
```

### How it works

It stays one binary with two new modes (the names are proposals):

| Mode | Command | Job |
|---|---|---|
| Agent | `bladerunner run --control-plane https://...` | Filters as today, and also reports to the central control plane and applies what it sends |
| Central control plane | `bladerunner control-plane` | Serves the dashboard, the API and the agents |

- **Agents connect out.** They keep an HTTPS connection open to the central control plane, so a
  host needs no new open port and can sit behind NAT.
- **Desired state, not commands.** The central control plane publishes a numbered config version
  for each host. The agent applies it and reports the version in force or the error. A host that
  was offline catches up by fetching the latest version.
- **Filtering never depends on it.** Detection and blocking stay on the host. If the central
  control plane is down, agents keep filtering, and they start from the last good config on disk.
- **Standalone use stays the default.** Without `--control-plane`, nothing changes.

### What you can manage

| Area | For one host or a group |
|---|---|
| Hosts | Online state, bladerunner and kernel version, interface, XDP mode, config version, last contact |
| Groups | Hosts carry labels such as `role=dns` or `region=syd`; a group is a label match. Settings apply in the order all hosts, group, host; the most specific one wins |
| Config | Edit, compare versions, roll out, roll back, switch dry-run on or off |
| Lists | Add or remove allow, block and protect entries, with an optional expiry |
| Feeds | Add, change, refresh or remove a feed. The central control plane downloads each list once and passes it on, so thousands of hosts do not all contact the publisher |
| Install | The dashboard gives a one-time join token and an install command for SSH, cloud-init or a VM image. It cannot install on a host that has no agent yet |
| Upgrade | The agent downloads a signed binary, checks it, restarts, and returns to the old one if the new one is unhealthy |
| Attacks | Live view across hosts: traffic, drops, attack state, active rules and top sources |

### Safety rules

A mistake here could block real traffic on every host at once, so these are part of the first
version, not later additions:

- **Identity.** A join token works once and expires. The agent swaps it for its own client
  certificate, which can be revoked. Both sides check certificates (mTLS).
- **Signed content.** Agents verify signatures before using anything. The central control plane
  signs configs itself. Binaries and [CVE guards](design/cve-guards/README.md#7-keys-and-signatures)
  are code, so people sign them with keys it never holds. Breaking into it is not enough to run
  new code on the hosts.
- **Strong login.** Single sign-on or passkeys for the dashboard, which is reachable only from an
  internal network or VPN. Risky actions ask for an extra confirmation.
- **No remote shell.** Agents accept only the fixed actions in the table above.
- **The host has the last word.** The local YAML can lock settings. Local allowlist entries
  cannot be removed centrally, and the agent always keeps the central control plane's own address
  allowed.
- **Gradual rollout.** A change goes to a few hosts first, then to the rest in batches. It stops
  if hosts report errors, go silent, or drop far more traffic than before.
- **Automatic undo.** If an agent cannot reach the central control plane after applying a change,
  it goes back to the previous config.
- **Roles and audit.** Viewer, operator and admin roles; every change is logged with who, what
  and when.

### First version

- One central control plane server with an embedded SQLite database. Agents keep working while it
  is down, so a standby server can come later.
- JSON over HTTPS with long polling, which Go's standard library covers.
- The dashboard is built into the binary, so there is nothing else to deploy.
- Agents spread out reconnects at random, so a restart does not bring every host back at once.
- Short-lived hosts such as microVMs are removed from the list after a set time offline.

### Steps

- [x] 1. **Full reload.** Applying a config also removes what is no longer in it.
- [ ] 2. **Agent mode, read-only.** Joining, certificates, host list, status and metrics.
- [ ] 3. **Config for hosts and groups.** Versions, signatures, gradual rollout, automatic undo,
  roles and audit log.
- [ ] 4. **Lists and feeds.** Central download and distribution.
- [ ] 5. **Dashboard: the rest.** Steps 2 to 4 each bring their own web pages, on the same API that
  scripts use. What remains here is the live view of attacks across hosts.
- [ ] 6. **Install and upgrade.** Join command, signed binaries, rollback. Measure first how long a
  host is unfiltered during the restart, and whether `--persist` closes that gap.
- [ ] 7. **Scale test** with thousands of simulated agents, including all of them reconnecting after
  an outage.

## 🛠️ Future work

- [ ] **Address matching in rules.** Rules have no source or destination address today. Options: a prefix field per rule, or a lookup into the existing allow/block/protect sets. A prerequisite for importing rules from any outside source.
- [ ] **Snort rule import (low priority).** Probably not worth building in general. Snort rules mostly match payload content, which the header-only data plane cannot see, so an import would skip most of any ruleset, and Snort's address scoping, direction and flow state do not map onto our rules. The one case worth revisiting is a narrow import of DDoS-specific rulesets (for example Emerging Threats' DoS category), which describe reflection and amplification patterns by header and size. It would map header, port, `dsize`, `flags` and `ttl` onto fingerprint rules and report every rule it skipped. Needs address matching first, and overlaps with the existing amplification-port table.
- [ ] **Fixed-offset payload match (only if needed).** Extend `bladerunner_fp_rule` and the XDP program with a short byte match at a fixed offset. Needs verifier work and a re-check against `TestVerifierComplexity`. Most Snort `content` rules match anywhere in the payload, so this would cover few of them. Do it only if header-only fingerprints prove too blunt on real traffic.
- [ ] **More than 32 fingerprint rules.** Needed if imported rule sets grow. The linear scan will not scale; consider a hash or per-protocol index.
- [ ] **Per-file license headers** on the Go sources (the repo is MIT via the root `LICENSE`, but only the BPF files carry an SPDX line).
- [ ] **Toolchain pin.** `go.mod` says `go 1.27`. A `GOROOT` environment variable pointing at 1.27.1 while `go` was 1.27.4 broke local builds. Add a `toolchain` line and document the supported version.
- [ ] **IPv6 extension headers** beyond Fragment (see Known limits).
- [ ] **Shadow rules.** Per-rule "count but do not drop" state, so a new fingerprint rule is observed before it enforces (see [DESIGN.md](DESIGN.md) section 12.1).
- [ ] **Approval mode.** Detector candidates and imported rules wait for `bladerunner rules approve <id>`; auto-approve stays the default.
- [ ] **Rule effectiveness feedback.** Retire rules that match nothing and roll back rules that hurt known-good traffic.
- [ ] **Hash-chained audit log** of every rule, block and config change.
- [ ] **Least-privilege run mode.** Document and test running as a non-root user with `CAP_BPF`, `CAP_NET_ADMIN`, `CAP_PERFMON`; restrict the pin directory.
- [ ] **Signed rule bundles** that the daemon verifies before loading.
- [ ] **CVE guards (designed, not built).** Name a CVE, and get a small signed eBPF program that drops the packets exploiting it: written by an AI in a microVM, tested in a separate VM, approved by a person. It works only for attacks that show, unencrypted, in a single packet, so nothing inside HTTPS, SSH or a VPN. Order: guards on a single server, then steps 2 and 3 of the central control plane, then the builder, then central rollout. Design: [design/cve-guards](design/cve-guards/README.md).
- [ ] **Boot-time unit: verify at a real boot.** The unit and its last-known-good fallback are built and tested; what remains is enabling it in a VM, rebooting, and checking from `systemd-analyze critical-chain` and the interface that the filter attaches before the network target. Also decide whether to add a `--persist` variant.
- [ ] **SPDX SBOM** attached to each release archive; optional OpenTelemetry export.
- [ ] **Redis extras.** Feed the `protect` list from Redis, publish this host's auto-blocks back, and use Redis pub/sub so changes apply instantly instead of at the next poll. Signed entries would remove the trust risk of a shared Redis.

## ⚠️ Known limits

- **NIC offload is not supported.** "Native" means driver-mode XDP on the host CPU. The program uses LPM tries, LRU and per-CPU maps and a ring buffer, which offload drivers are generally not expected to support (not verified against current driver documentation).
- **The VM benchmark depends on QEMU's stream backend.** QEMU 11.1.2 crashes (a null channel in `qio_channel_create_watch`) when the sender's connection is closed while packets are queued, so the benchmark holds one connection open for the whole run. See [BENCHMARKS.md](BENCHMARKS.md).
- **Rate limiting is approximate.** A few percent error under multi-queue load (no cross-CPU atomics).
- **Spoofed floods.** Per-source blocking can hit innocent addresses (TTL-bounded). Fingerprint rules are the better tool there.
- **Fingerprint rules can false-positive** on new legitimate traffic during an attack; mitigated by attack-only, baseline-absent, TTL and dry-run.
- **IPv6:** only the Fragment extension header is parsed.
- **Country blocking is approximate.** The lists mostly follow registration, not location, and VPNs get around them.
- **Redis feed** covers the allow and block lists only, and a Redis outage keeps the last known entries rather than clearing them.

## 🚀 Run it

```sh
git clone git@github.com:ishworgurung/bladerunner && cd bladerunner
sudo apt install clang libbpf-dev linux-libc-dev golang
make deps && make build && make test
cp configs/bladerunner.yaml my.yaml    # set interface, allowlist
sudo ./bladerunner run -c my.yaml               # starts in dry-run, nothing is dropped
sudo ./bladerunner status                       # shows what would be dropped
sudo ./bladerunner dryrun off                   # enforce
```

🔑 Put management and upstream addresses in `allowlist` before turning dry-run off.
