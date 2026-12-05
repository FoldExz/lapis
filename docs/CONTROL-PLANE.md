# LAPIS control plane

The control plane is intentionally local-first. The privileged `lapis_run`
process owns the libbpf object and exposes a small Unix-domain socket protocol.
`lapisctl` is only a client; it never opens or writes BPF maps directly.

If the requested log already exists, standby writes to a new file and prints
its path. Direct-attach runs still require a fresh path. Use `--replace-log`
only when overwriting the existing log is intentional.

## Start

```sh
# 1. Discover host interfaces without shelling out to `ip a` (RFC 8343, GUI setup wizard)
./build/lapis_run --list-ifs
./build/lapis_run --list-ifs --json

# 2a. Start attached directly to an explicit interface pair (CLI / systemd)
sudo ./build/lapis_run build/lapis.bpf.o ens18 ens20 /var/log/lapis.jsonl \
  --control-socket /run/lapis/lapisd.sock \
  --config /var/lib/lapis/config \
  --audit /var/log/lapis-audit.jsonl

# 2b. Or start in standby mode so a GUI can query `GET interfaces json` and let the
#     administrator pick Outside/Inside before issuing `ATTACH <out_if> <in_if>`
sudo ./build/lapis_run build/lapis.bpf.o --standby /var/log/lapis.jsonl \
  --control-socket /run/lapis/lapisd.sock \
  --config /var/lib/lapis/config \
  --audit /var/log/lapis-audit.jsonl
```

The default paths live under `/run/lapis` (root-owned tmpfs per FHS 3.0) so the
control socket is never exposed in world-writable `/tmp`. Use `/run/lapis`,
`/var/lib/lapis`, and `/var/log/lapis` with root-owned directories in production.
LAPIS v5 uses ABI 15. The daemon accepts `--macro-engine r-plus|hst|loda`
and `--v5-mode macro-only|two-tier|shadow`.

The configuration, revision snapshots, model records, and configuration lock
must be regular files. Use the actual configuration path when starting
`lapis_run`.

Configuration and revision loads check each recognized field before making
its value available to the daemon. Numbers must fit their field width, and
numeric lists must contain the expected number of items. A malformed record,
an embedded NUL, or an overlong line rejects the load as a whole. Valid older
profiles can omit settings introduced by newer releases.
[RFC 6241 §8.6](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.6)

The socket is created under `umask(0177)` before `bind(2)` so the inode starts
at mode `0600` without a TOCTOU window. Only root peers (`SO_PEERCRED` `uid == 0`)
are authorized; the audit log records each client's actual `uid` and `pid`.
LAPIS reserves the socket path before loading BPF and rejects a second daemon
using that path. If the socket file disappears while the daemon is running,
LAPIS recreates the listener so clients can reconnect.

Production deployment uses `deploy/systemd/lapisd.service`. Review interface
names, executable paths, and `/sys/fs/bpf/lapis` (`ReadWritePaths=/sys/fs/bpf`)
before installation. The unit runs under `ProtectSystem=strict`, `ProtectHome=yes`,
`ProtectControlGroups=yes`, `NoNewPrivileges=yes`, and declares `CAP_BPF`,
`CAP_NET_ADMIN`, `CAP_PERFMON`, `CAP_CHOWN`, and `CAP_SYS_ADMIN` (required by
Linux 6.8 for `BPF_PROG_TEST_RUN` on `lapis_admin` and `BPF_MAP_GET_FD_BY_ID` on
`bundle_outer` and pinned-link recovery;
[Linux 6.8 BPF syscall implementation](https://github.com/torvalds/linux/blob/v6.8/kernel/bpf/syscall.c#L3965)).

### Host topology

Use `--host IFACE` to protect IPv4 addresses assigned to one Ethernet
interface in the daemon's network namespace. The daemon reads interface,
address, route, and neighbor state through rtnetlink. A DHCP renewal or
floating address update can publish a new scope while a policy trial is
pending. The default gateway snapshot covers the selected IPv4 default
route in the main routing table. [Linux 6.8 rtnetlink link specification](https://docs.kernel.org/6.8/networking/netlink_spec/rt_link.html)

```sh
sudo ./build/lapis_run build/lapis.bpf.o --host ens18 /var/log/lapis-host.jsonl \
  --config /var/lib/lapis/host.conf \
  --pin-dir /sys/fs/bpf/lapis/abi15-host
```

Use a separate pin directory, control socket, and TC lease if another instance
is running.

Linux 6.6 and later use TCX by default. Once Host confirms attachment, the
daemon pins both links so they can survive a daemon crash and be adopted at
restart. Recovery confirms a standby promotion after the timer starts. If a
step fails, the daemon attempts to restore each replaced program using the
program it installed as the expected current owner. A planned `DETACH` or
shutdown removes those pins. `--tc-clsact` selects the classic classifier.
The filter survives a daemon crash. The packaged service preserves the TC
lease across restarts so the daemon can recover the filter. For manual
cleanup, run `lapis_run --cleanup-tc /run/lapis/tc_lease.json` in the same
network namespace. Pass `--tc-lease PATH` to choose a different lease.
Cleanup checks the filter's program ID and leaves the qdisc in place.
[Linux 6.8 TCX implementation](https://github.com/torvalds/linux/blob/v6.8/kernel/bpf/tcx.c),
[libbpf 1.3 TC filter operations](https://github.com/libbpf/libbpf/blob/v1.3.0/src/netlink.c)

Host mode requires IPv4 forwarding to be disabled unless `host-dnat` was
explicitly enabled. Leave `strict-sockets` disabled when DNAT or transparent
proxying rewrites the tuple after XDP. LAPIS rejects strict socket lookup when
it detects `SK_LOOKUP` or cannot verify its absence. An exact service address
takes precedence over a service registered on `0.0.0.0`.
[Linux SK_LOOKUP documentation](https://docs.kernel.org/6.8/bpf/prog_sk_lookup.html)

Host DHCPv4 admission checks the Ethernet BOOTREPLY header and DHCP magic
cookie, and matches the client hardware address to the protected interface.
Broadcast replies and unicast offers for addresses pending assignment use
the ordinary UDP budgets after this check. The DHCP client validates its
transaction and lease. [RFC 2131 §§3, 4.1](https://www.rfc-editor.org/rfc/rfc2131.html#section-4.1)

When an ICMPv4 error uses a pending TCP SYN-ACK as evidence, LAPIS also
matches the TCP sequence in the quote. Established TCP sockets validate
their sequence windows in the kernel. [RFC 5927 §4.1](https://www.rfc-editor.org/rfc/rfc5927.html#section-4.1)

IPv4 Fragmentation Needed requires a matching quote with DF set and a quoted
IP length above 68 bytes. An explicit next-hop MTU must be at least 68 bytes
and smaller than that quoted length. A zero MTU is accepted for legacy routers
when the remaining checks pass. [RFC 1191 §§3–5](https://www.rfc-editor.org/rfc/rfc1191.html#section-3)

For a local DNS resolver, set the advertised EDNS UDP buffer to at most 1232
bytes. Use a smaller size where a tunnel reduces the available MTU. Incomplete
DNS questions use the unmatched DNS budget. A complete UDP response with
`TC=1` can still match the existing query and let the resolver retry over TCP.
[RFC 5452 §9.1](https://www.rfc-editor.org/rfc/rfc5452.html#section-9.1),
[RFC 9715 §3](https://www.rfc-editor.org/rfc/rfc9715.html#section-3)

Enable `ipv6-guard` to apply the Host IPv6 extension-header and fragment rules.
Use `ipv6-multicast` if the link needs MLD or other eligible multicast traffic.
The setting covers all IPv6 multicast scopes. The guard validates ND Hop Limit,
requires Hop-by-Hop Options immediately after the IPv6 base header, and rejects
invalid fragment lengths and offsets. A first fragment must contain the full TCP
header when carrying TCP. UDP length checks allow the rest of a valid fragmented
datagram to arrive separately. IPv6 Packet Too Big must match recent egress
evidence and report an MTU of at least 1280 bytes, below the IP length declared
in the quote. The IPv6 control and fragment budgets each use the configured
ICMP unpaired rate. The Packet Too Big budget uses the ICMP error rate, and
the other L4 packets use the UDP L4 rate. IPv6
management must be tested with the guard enabled before using it remotely.
[RFC 6980 §5](https://www.rfc-editor.org/rfc/rfc6980.html#section-5),
[RFC 4291 §2.7](https://www.rfc-editor.org/rfc/rfc4291.html#section-2.7),
[RFC 8200 §4.5](https://www.rfc-editor.org/rfc/rfc8200.html#section-4.5),
[RFC 8201 §4](https://www.rfc-editor.org/rfc/rfc8201.html#section-4),
[RFC 4861 §6.1.2](https://www.rfc-editor.org/rfc/rfc4861.html#section-6.1.2)

Run the isolated Host lifecycle checks after `make all`.

```sh
sudo /usr/bin/unshare --mount --net --propagation private \
  /usr/bin/python3 tests/host_tc_egress_live.py
```

### Remote confirmed commit

With XDP attached, the unprivileged control user requires a fresh TCP probe
to confirm a policy trial. Configure `--confirm-probe ADDRESS:PORT` with a
non-loopback IPv4 address reachable on the protected ingress interface. To
allow an operator source or management subnet, specify
`--confirm-probe-allow IPV4[/PREFIX]`. Without that option, the daemon uses
the running policy's `mgmt.src`. Loopback endpoints (`127.0.0.0/8`) are
rejected by `lapisd` and whenever the listener is bound to an ingress
interface (`SO_BINDTOIFINDEX`), because loopback traffic arrives on `lo` and
does not verify ingress reachability. The daemon binds the listener to the
ingress interface for the duration of the trial.

The listener handles up to 16 peers with one connection per source and an
absolute 250 ms deadline to send the token. The daemon marks the token
verified after the socket accepts the complete `OK` reply. Local root can
run `lapisctl CONFIRM` directly. `lapisctl DETACH` and `lapisctl IMPORT-ML`
require a root control-socket peer.

With the packaged service, set
`LAPIS_CONFIRM_PROBE_ARGS="--confirm-probe ADDRESS:PORT --confirm-probe-allow OPERATOR_IP"`
in `/etc/lapis/lapisd.env` and restart `lapisd` during a maintenance window.

1. Request a trial with **Apply temporarily** or `COMMIT`. Wait for preparation
   to finish and the confirmation countdown to appear.
2. In **Change review**, select **Show TCP probe details**. CLI operators can use
   `GET confirm-probe` to read the endpoint and token.
3. From the management client, open the displayed TCP connection and enter
   the token on its own line. Wait for `OK`. Commit then shows **TCP probe verified**.
4. Check the protected services and select **Confirm and save** before the deadline.

The dedicated listener verifies a new TCP connection even when a reverse
proxy reuses its HTTP/2 management connections.
[RFC 9113 §8.2.2](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.2.2)

### Overload sampling and management reserve

Both options start disabled. Stage changes with `lapisctl` and apply them
with the same confirmed-commit workflow as other policy changes. The values
below illustrate the syntax.

```sh
./build/lapisctl SET overload 250000 8
./build/lapisctl SET management 192.168.10.100 192.168.20.3 22 200 50
./build/lapisctl VALIDATE
./build/lapisctl COMMIT 60
```

The first value in `SET overload` is the ingress packet rate per CPU. The
second is the power-of-two sampling factor between 2 and 256. A CPU keeps
sampling until its current window ends once it crosses the threshold. Packet
counters and admission budgets still account for every packet. LAPIS-R handles
the sampled window and its first full successor, since the successor still
uses the previous HLL sketch. Sampled windows skip new heavy-hitter blocks.
`window` records expose `sketch_factor`, `sampled_cpus`, and
`sketch_history_sampled`. Factor 1 denotes a full window. A valid window after
startup or an invalid predecessor uses LAPIS-R while it rebuilds HLL history.
The record sets `sketch_history_invalid=1` in that window and reports zero
new sources while the comparison is unavailable. E13 extraction skips
windows with sampled sketches or invalid sketch history. Use `SET overload off`
to disable sampling. [Linux 6.8 per-CPU arrays](https://docs.kernel.org/6.8/bpf/map_array.html) ·
[Xu et al., NSDI 2025](https://www.usenix.org/conference/nsdi25/presentation/xu-qiongwen)

`SET management` takes an exact IPv4 source, an exact IPv4 destination, a TCP
destination port, PPS, and a burst in packets. The reserve has one shared
meter across CPUs. A matching final ACK can use it after LAPIS sees the
SYN-ACK. Subsequent packets qualify with live, tuple-specific evidence from
that handshake. The initial SYN takes the ordinary TCP budget. Existing
sanity and block rules apply before the reserve. Inline requires the
configured protected IPv4 as the destination. Host requires a destination
in its local scope.

The reserve adds to the ordinary TCP aggregate bound. The `verdict` record
reports cumulative `mgmt_pass` and `mgmt_quota_reject`. In observe mode, the
reject counter records decisions without dropping the packet. Use
`SET management off` to disable the reserve.
[RFC 9293 §3.5](https://www.rfc-editor.org/rfc/rfc9293.html#section-3.5) ·
[RFC 4594 §3.3](https://www.rfc-editor.org/rfc/rfc4594.html#section-3.3)

### TCP connection admission

`SET tcp-cps DST PORT CPS BURST` adds an IPv4 TCP admission limit to the
candidate. Use `0.0.0.0` as a wildcard. An exact destination takes precedence
over a wildcard on the same port. Up to 32 rules are available. Use
`SET tcp-cps DST PORT off` to remove a rule. `GET config` shows `tcp_cps`
rows. Activation, persistence, and rollback use the ordinary commit flow.

An initial SYN delivered to the protected stack spends one unit after the
ordinary `S4` checks. SYN retransmissions spend units. LAPIS-generated
challenges use `LV_CHAL`. The per-service meter is shared across CPUs and
retains debt by rule key when staging a generation. The cumulative
`tcp_cps_reject` counter includes observe-mode decisions. Measure completed
connections and concurrent sessions separately during capacity tests.
An inspectable first IPv4 fragment with an initial SYN uses the same meter.
For a metered service, enforce drops a first fragment that omits the TCP
flags needed for admission. Later fragments use the ordinary fragment budget.
[RFC 9411 §7.2](https://www.rfc-editor.org/rfc/rfc9411.html#section-7.2) ·
[RFC 8900 §3.4](https://www.rfc-editor.org/rfc/rfc8900.html#section-3.4) ·
[FortiOS DoS policy](https://docs.fortinet.com/document/fortigate/7.6.7/administration-guide/771644/dos-policy)

The first IPv4 UDP fragment is checked against the same server or return
association policy as an intact datagram, including strict socket lookup in
Host mode when enabled. Fragments use ordinary admission budgets. A
fragmented DNS response uses the unmatched DNS quota.

### TCP observer in standby and Host mode

Start `lapis_run` in `--standby` or `--host IFACE` with `--tcp-observer-cgroup PATH`
to count IPv4 TCP sockets that reach `TCP_ESTABLISHED` and record their kernel
birth timestamp (`sk_born` LRU map, `bpf_ktime_get_boot_ns()`). Pass a cgroup v2
directory, such as `/sys/fs/cgroup` for the full cgroup hierarchy. The observer
filters by the daemon's network namespace and dynamically matches any active
local IPv4 address in `local_scope_map` (with fallback to `protected_ip`),
updating `sockobs_scope` automatically across `ATTACH`, `COMMIT`, and `ROLLBACK`.

`lapisctl GET tcp-observer` reports `active=yes sk_established_cnt=N` when
the observer is attached. The counter starts at zero for each daemon run and
counts both local sockets when both ends of a connection match the scope.
The passive Fast Open callback arms a state callback. The observer increments
the counter when the child socket transitions to `TCP_ESTABLISHED`.
The kernel removes the cgroup link when the daemon exits.
[Linux 6.8 TCP Fast Open](https://github.com/torvalds/linux/blob/v6.8/net/ipv4/tcp_fastopen.c#L222-L274).

In Host mode (`--host IFACE`), `ATTACH` and live policy commits remain available
while the TCP observer is active. The XDP window counters `hs_ack_matched` and
`hs_ack_admitted` measure admission evidence separately.

## Commands

```sh
./build/lapisctl STATUS
./build/lapisctl GET interfaces
./build/lapisctl GET interfaces json
./build/lapisctl ATTACH ens18 ens20
./build/lapisctl DETACH
./build/lapisctl GET config
./build/lapisctl GET running
./build/lapisctl GET services
./build/lapisctl GET mode
./build/lapisctl GET traffic
./build/lapisctl GET blocked
./build/lapisctl SET mode observe
./build/lapisctl SET model tcp rf
./build/lapisctl SET window-ms 1000
./build/lapisctl SET flag challenge 1
./build/lapisctl SET floor tcp 500
./build/lapisctl SET reserve tcp 5000
./build/lapisctl SET gcra l1u tcp 200 400
./build/lapisctl SET gcra dns-unmatched 20 40
./build/lapisctl SET ttl verified 60
./build/lapisctl SET ttl block-min 10
./build/lapisctl SET ttl block-max 300
./build/lapisctl SET ttl probation 30
./build/lapisctl SET flow-idle 3600
./build/lapisctl SET settle-ms 2
./build/lapisctl SET hh tcp min 50
./build/lapisctl SET hh mult 2
./build/lapisctl SET escalate 2
./build/lapisctl SET l3-scale normal 1000
./build/lapisctl SET rule tcp atk-ratio 4000
./build/lapisctl SET ip protected 192.168.20.3
./build/lapisctl SET allow 0 198.18.0.0 255.255.255.0
./build/lapisctl SET refl-port 0 123
./build/lapisctl SET service add 192.168.20.3 53 udp server
./build/lapisctl SET service delete 192.168.20.3 53 udp
./build/lapisctl DISCARD
./build/lapisctl VALIDATE
./build/lapisctl COMMIT 60 [IF <generation>] [LABEL <catatan>]
./build/lapisctl CANCEL-COMMIT [IF <commit_generation>]
./build/lapisctl CONFIRM [IF <generation>]
./build/lapisctl ROLLBACK [IF <generation>]
./build/lapisctl REVISIONS
./build/lapisctl "GET revisions json"
./build/lapisctl "GET revision <rev>"
./build/lapisctl "SET restore <rev>"
./build/lapisctl "SET label <catatan>"

# Runtime operational ACL (dynamic blocklist / L7-to-XDP hook, RFC 8342 operational state)
./build/lapisctl BLOCK 203.0.113.10 tcp 120
./build/lapisctl BLOCK 203.0.113.10 all 60
./build/lapisctl UNBLOCK 203.0.113.10 all
```

`COMMIT N` first queues preparation of the recovery journal and returns
`OK preparing-commit`. The running policy stays active until the journal is
ready and activation checks pass. Wait for `GET running` to report
`pending_confirm=1` before testing and confirming the new trial. Use
`CANCEL-COMMIT IF <commit_generation>` to cancel preparation before activation.
Preparation errors do not automatically retry. See [asynchronous COMMIT](ASYNC-COMMIT.md).

After preparation, COMMIT applies the candidate configuration, service policy, and model as
one frozen bundle. The kernel checks the `N`-second deadline against
`CLOCK_BOOTTIME`. If the deadline expires, the kernel selects the previous
confirmed bundle. `CONFIRM` makes the new bundle the fallback and saves the
running revision. `DISCARD` resets the draft to the running configuration
(RFC 6241 §8.3.4.2).

`OK confirmed persistence=pending` acknowledges kernel confirmation while
file persistence is still in progress. Wait for `pending_confirm=0` before
claiming the configuration is saved. See [asynchronous CONFIRM](ASYNC-CONFIRMATION.md).

The control plane exposes mode, window, model, feature flags, per-class floors
and reserves, GCRA values, TTL/backoff, flow lifetime, timer settle time,
heavy-hitter settings, LAPIS-R thresholds, network prefixes, allowlists,
reflection ports, and service policy entries. Operational maps (`blocked`, `ingress_blocks`, `ingress_prefix`,
`verified`, `tcp_flow`, `mode_map`, and GCRA budget state) follow RFC 8342
separation: they can be queried (`GET mode`, `GET blocked`) or signaled
(`BLOCK`/`UNBLOCK` or `BLOCK-IPV4`/`UNBLOCK-IPV4`) at runtime, are not serialized into configuration files, and
are not implicitly destroyed by configuration rollback.

## Blocklist

Open **Blocklist → Add block**. In **Traffic match**, choose the source,
destination, protocol, and destination ports when applicable. In **Activation**,
choose the lifetime. Only temporary blocks show a duration field. Select
**Review block** to check the match and scope before applying or staging it.
Both lifetimes match IPv4 traffic arriving on **Outside**. **Enforce** drops
matches and **Observe** counts them.

- **Temporary** acts on the running system when you click **Apply now**.
  It expires after the specified duration. **Remove** ends it early.
  Policy rollback leaves these entries in place.
- **Permanent** enters the candidate when you click **Stage for review**.
  Review and apply the candidate in **Change review**, verify connectivity, then
  choose **Confirm and save**. The saved rule survives restart. To delete
  it, stage removal and commit the change. Rollback restores the previous
  permanent rules and mode.

LAPIS draws the configuration workflow from
[RFC 6241, Sections 8.3–8.4](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.3)
and the state separation from [RFC 8342](https://www.rfc-editor.org/rfc/rfc8342.html).
[PAN-OS Monitor Block List](https://docs.paloaltonetworks.com/ngfw/administration/monitoring/monitor-block-list)
shows a similar separation between a configured DoS policy and the runtime
entries it produces. LAPIS applies that distinction to manual temporary blocks.

| Pemilih | Dukungan aturan manual |
| --- | --- |
| Sumber | Host IPv4, subnet IPv4, atau semua sumber |
| Tujuan | Host atau subnet IPv4 unicast, bisa berbeda dari target deteksi |
| TCP, UDP, TCP + UDP | Satu port, daftar dan rentang (mis. `80,443,8000-8100`), atau semua port tujuan |
| DNS standar | Preset TCP + UDP port tujuan 53, dengan pencocokan header transport |
| ICMP | Echo Request tanpa port. ICMP error untuk Path MTU tidak cocok dengan aturan ini |
| IPv6, ARP, OSPF, GRE, ESP, SCTP | Di luar cakupan aturan manual ini |

Aturan port dan ICMP Echo memeriksa pemilih transport pada fragmen IPv4
pertama. Parser XDP pada Outside mendukung hingga dua tag VLAN di header
frame. Mode enforce membuang frame dengan tag tambahan. Mode observe
mencatatnya sebagai `W_DROP_MALFORMED` dan meneruskan frame.
[RFC 8900 §3.4](https://www.rfc-editor.org/rfc/rfc8900.html#section-3.4)

Masukkan subnet dengan panjang prefix atau netmask berurutan. Contohnya
`192.168.30.0/24` dan `192.168.30.0/255.255.255.0` mencakup jaringan yang sama.
Form menampilkan jaringan yang akan dipasang sebelum konfirmasi. Input
`192.168.30.9/24` menjadi `192.168.30.0/24`. Tujuan wajib mempunyai cakupan
spesifik. Gunakan `any` atau `0.0.0.0/0` hanya pada sumber.
[RFC 4632](https://www.rfc-editor.org/rfc/rfc4632.html),
[RFC 8519](https://www.rfc-editor.org/rfc/rfc8519.html)

Contoh berikut memblokir TCP tujuan 443 antarsubnet selama lima menit.

```sh
sudo ./build/lapisctl BLOCK-IPV4 192.168.10.0/24 tcp 192.168.30.0/255.255.255.0 443 300
sudo ./build/lapisctl GET blocked
sudo ./build/lapisctl UNBLOCK-IPV4 192.168.10.0/24 tcp 192.168.30.0/24 443
```

CLI menerima `any` sebagai sumber atau port. Untuk `icmp-echo`, pakai `any` di
posisi port. Di API, kirim `ip`, `dst`, `protocol`, dan `dport` pada
`POST /api/block` atau `POST /api/unblock`. Gunakan `null` untuk semua port
atau ICMP, dan kirim `ttl` dalam detik saat menambah aturan. Perintah lama
`BLOCK` dan `BLOCK-PORT` tetap tersedia untuk klien yang sudah menggunakannya.

TCP and UDP rules accept up to eight destination ports or inclusive ranges.
LAPIS sorts the list and merges overlapping or adjacent ranges. A range
occupies one interval, regardless of how many ports it contains. Use
`ports` instead of `dport` when sending a list to the API. The equivalent
temporary CLI commands are `BLOCK-MULTI` and `UNBLOCK-MULTI`.
[PAN-OS service objects](https://docs.paloaltonetworks.com/network-security/security-policy/administration/objects/services),
[nftables intervals](https://wiki.nftables.org/wiki-nftables/index.php/Intervals)

```sh
sudo ./build/lapisctl BLOCK-MULTI any tcp 192.168.20.3 80,443,8000-8100 300
sudo ./build/lapisctl SET block add any tcp 192.168.20.3 80,443,8000-8100
sudo ./build/lapisctl GET config
sudo ./build/lapisctl COMMIT 60
# Wait until GET running reports pending_confirm=1, then verify services.
sudo ./build/lapisctl GET running
sudo ./build/lapisctl CONFIRM
# Wait until GET running reports pending_confirm=0 to verify durable completion.
```

Use `SET block delete` with the same selectors to stage removal.

Aturan berbasis port bisa mencocokkan fragmen IPv4 pertama yang membawa port.
Fragmen lanjutan tidak membawa port dan diteruskan ke kebijakan fragmen yang
berlaku. Aturan semua port mencocokkan nomor protokol IPv4, termasuk pada
fragmen lanjutan. Preset DNS memilih transport 53. DoT dan DoH memakai
transport lain. Port kustom tetap tersedia sebagai aturan TCP atau UDP.
Kelas deteksi DNS Reflection menggunakan port sumber UDP 53 untuk aliran
yang datang ke target adaptif. Preset DNS memakai port tujuan TCP dan UDP 53.
[RFC 8900](https://www.rfc-editor.org/rfc/rfc8900.html),
[RFC 9210](https://www.rfc-editor.org/rfc/rfc9210.html),
[RFC 7858](https://www.rfc-editor.org/rfc/rfc7858.html),
[RFC 8484](https://www.rfc-editor.org/rfc/rfc8484.html)

LAPIS mencocokkan alamat di header yang terlihat sebelum Linux memilih rute
atau melakukan DNAT. Router di belakang LAPIS dapat menjadi next hop walaupun
IP tujuan di paket adalah alamat host yang lebih jauh. Jika ada NAT atau
tunnel, gunakan alamat luar yang terlihat pada interface Outside. Aturan
manual tidak memilih chain `INPUT` atau `FORWARD` Linux. Alamat gateway dari
generasi yang efektif dikecualikan sebagai sumber dan tujuan ACL ingress.
Blok sumber manual dan otomatis juga melewati gateway tersebut. Validasi
paket dan limit trafik tetap berlaku. Entri lama bertahan sampai dihapus
atau kedaluwarsa dan dapat berlaku kembali saat rollback. OSPF dan GRE tidak
cocok dengan pilihan manual. BGP memakai TCP 179 dan bisa ikut terblokir jika
aturan cocok. Opsi **Other IPv4 protocols** pada kebijakan adaptif juga dapat
membuang protokol seperti OSPF atau GRE yang ditujukan ke IP target adaptif.
[RFC 1812](https://www.rfc-editor.org/rfc/rfc1812.html),
[Linux BPF program run](https://docs.kernel.org/bpf/bpf_prog_run.html),
[RouterOS Filter](https://help.mikrotik.com/docs/spaces/ROS/pages/48660574/Filter)

Model deteksi, state lalu lintas balik, dan budget rate limit tetap mempunyai
satu target IPv4 adaptif. Host lain dapat mempunyai aturan manual masing-masing.
Tabel host mempunyai 128 slot dan lookup hash langsung. Tabel subnet mempunyai
32 slot. Setiap subnet memakai satu slot, berapa pun jumlah alamatnya.
XDP melewati iterasi tabel subnet jika tenggat tertingginya telah lewat.
Saat menelusuri tabel, XDP berhenti pada aturan aktif pertama yang cocok
dengan kedua alamat, protokol, dan port. Prefix yang kedaluwarsa tidak
menutupi prefix aktif yang lebih luas. Blok permanen dan blok sementara
dengan daftar port masing-masing dibatasi 32 rule. Prioritas allow/deny,
banyak zona, dan HA berada di luar cakupan ini.
Simpan daftar aturan aktif dengan `lapisctl GET blocked` sebelum upgrade.
Daemon tanpa pinning memulai dengan map runtime kosong setelah restart.
Atur `LAPIS_LOCAL_PIN_DIR=/sys/fs/bpf/lapis/local-abi15` saat memakai
launcher lokal dengan ABI 15. Dengan pinning, link Inline yang sudah dikonfirmasi
bertahan saat proses mati dan diadopsi oleh proses berikutnya. Penghentian
normal tetap melepas attachment. Lihat [pemulihan proses](CRASH-RECOVERY.md)
untuk first attach, pemilihan konfigurasi, garbage collection dan batas pengujian.
`lapisctl STATUS` menampilkan `block_policy=1` saat pemblokiran tersedia.
[RFC 8519](https://www.rfc-editor.org/rfc/rfc8519.html),
[Linux hash maps](https://docs.kernel.org/bpf/map_hash.html),
[Cisco extended ACLs](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/sec_data_acl/configuration/xe-3s/sec-data-acl-xe-3s-book/sec-create-ip-apply.html),
[FortiGate firewall policy](https://docs.fortinet.com/document/fortigate/7.4.3/administration-guide/656084/firewall-policy),
[Palo Alto security policy](https://docs.paloaltonetworks.com/ngfw/getting-started/initial-setup-configuration-ngfws/set-up-a-basic-security-policy)

### Di mana LAPIS dipasang

LAPIS saat ini cocok diuji sebagai lapisan mitigasi ingress untuk layanan IPv4
di homelab atau segmen server pada edge Linux, selama paket masuk dan lalu
lintas balik target adaptif melewati pasangan interface yang sama. Jumlah
perangkat di belakang Inside tidak perlu tiga.

Untuk jaringan rumah dengan klien, gunakan firewall router untuk kebijakan
egress dan akses antarsubnet. Untuk perusahaan menengah, perlakukan LAPIS
sebagai komponen mitigasi di depan layanan tertentu. Pertahankan firewall
stateful, NAT, segmentasi, serta kebijakan egress pada perangkat yang
mengelolanya. Contoh egress adalah mengizinkan klien menggunakan resolver yang
ditetapkan dan membatasi koneksi keluar dari segmen server sesuai kebutuhan
layanannya. Untuk pusat data, ukur kapasitas NIC dan PPS dengan trafik nyata,
uji failover dan routing asimetris, dan rencanakan mitigasi upstream jika link
dapat jenuh. Pengujian repo ini belum menetapkan kapasitas produksi.
[Polycube, Miano et al., IEEE 2021](https://sebymiano.github.io/publication/2021-polycube/2021-polycube.pdf)

## Transaction guarantees

1. The daemon validates the complete draft, including G6
   `L3 + reserve <= L4`, threshold order, and model bounds. It checks that
   each saved L3 and L4 interval matches the declared rate and that the
   encoded rates leave room for the configured reserve.
2. The daemon assigns a generation ID and writes the staging configuration and
   model. It calls `fsync` on both files and their parent directory.
3. The daemon freezes a new inner map and installs it in the free slot of
   `bundle_outer`. Before `ADMIN_ARM_TX` selects the candidate, the daemon
   reconciles the operational service map and initializes the candidate's
   meters with the inherited defense mode and GCRA timestamps.
4. The kernel accepts `CONFIRM` before the deadline. After expiry or
   `ROLLBACK`, it selects the previous confirmed bundle and ignores automatic
   blocks created by the rejected generation.
5. After confirmation, the daemon replaces the running file with an atomic
   rename and calls `fsync` on the parent directory. On restart, it uses
   `tx_ctrl` to recover a confirmation that reached the kernel before the
   running file was replaced.

The timer invalidates an evaluation window if its generation changes between
phases. `PH_REBAL` updates the selected meters and preserves their GCRA
timestamps. A meter uses one atomic timestamp across CPUs if its smallest
configured burst would leave any CPU below one packet at the minimum share.
The scope stays fixed across defense modes within the generation. Larger
bursts use per-CPU meters and round each assigned burst down. The threshold
for choosing a shared meter is a LAPIS design decision.
[RFC 2697 §3, rate and burst model](https://www.rfc-editor.org/rfc/rfc2697.html#section-3)
[Linux 6.8, BPF per-CPU arrays](https://docs.kernel.org/6.8/bpf/map_array.html)
[Palo Alto NGFW, classified and aggregate DoS protection](https://docs.paloaltonetworks.com/ngfw/administration/zone-protection-and-dos-protection/zone-defense/dos-protection-profiles-and-policy-rules/classified-versus-aggregate-dos-protection)

Each policy slot has its own automatic block LRU and GCRA balances. The
daemon initializes a staging slot with a per-entry snapshot of the
incumbent while traffic continues. There is no single snapshot time for
all entries. The packet path and timer then charge only their selected
slot. On expiry, the fallback resumes with its own blocklist and GCRA
balances. A trial that fills its LRU cannot evict an entry in the
fallback LRU. `BLOCK` writes a per-class deadline to a separate hash map
that applies across generations. A full map rejects new rules after it
removes expired entries. `UNBLOCK` removes the manual rule and clears
the automatic block in both slots during a trial. Protocol observations
and their expiry continue across policy changes. The GCRA balance for
each grant follows the policy slot.

`GET mode` and `GET blocked` report the effective slot at the request's
transaction snapshot. When a trial deadline has passed, `GET blocked` reads
both permanent ACLs and automatic blocks from the fallback generation.
The block listing batches automatic entries and limits formatting to 5 ms
per request. The existing `(truncated)` marker indicates that the response
reached its time or size limit.
Manual source blocks match the IPv4 protocol on every TCP or ICMP fragment.
A first UDP fragment can match the DNS class by source port. Later UDP
fragments use the UDP class for manual blocks because they carry no ports.
Fragment rate limits still apply.
[RFC 8342 §5.3](https://www.rfc-editor.org/rfc/rfc8342.html#section-5.3) ·
[RFC 8900 §3.4](https://www.rfc-editor.org/rfc/rfc8900.html#section-3.4)

New `blocked` maps use a shared LRU with 65,536 entries. A pinned outer map
created by Prod-A keeps its per-CPU inner-map template. On that template,
staging fills the CPU shards available to the daemon first. Inserts beyond
their combined capacity can evict copied entries. A fresh shared-LRU outer
created in a maintenance window removes this affinity limit.

The eight packet-path LRU maps with per-CPU eviction have
`ceil(max_entries / possible_cpus)` entries per shard. On 64 and 128 possible
CPUs respectively, a 32,768-entry map has 512 and 256 entries per shard, a
65,536-entry map has 1,024 and 512, and `tcp_flow` has 2,048 and 1,024.
Qualification should measure the busiest RSS queue against its shard
capacity. Compatible shared-LRU pins keep their existing eviction mode.
[Linux LRU hash maps](https://docs.kernel.org/6.8/bpf/map_hash.html) ·
[Linux map-in-map](https://docs.kernel.org/6.8/bpf/map_of_maps.html)

For live JSONL telemetry, the exporter accepts `--state-file PATH` alongside
`--jsonl` or `--watch-dir`. Keep a separate writable checkpoint for each
exporter. It resumes at the last saved byte offset for the same file and
restarts at byte zero when rotation or truncation invalidates that offset.
Exporter counters start again with each process. The checkpoint also stores
the input verdict and challenge totals so the first sample after resume is
counted as a delta. An abrupt exit can replay records read since the last
checkpoint.

TCP source grants from passive handshakes and RST challenges apply to the
same source IPv4, local IPv4, and destination port. After upgrading, a
fresh proof is required for a service grant.

In attack mode, SYN challenges spend source and /24 allowances before
using the aggregate challenge pool. These GCRA allowances have separate
debt from ordinary unverified admission. The default /24 limit is 16
challenges per second with a burst of eight. Lower aggregate settings can
reduce both limits. [RFC 4987](https://www.rfc-editor.org/rfc/rfc4987.html)

UDP server verification requires two admitted request and reply exchanges.
Common reflection ports cannot earn server proof, and solicited replies
can still use a client association. A recognized undersized QUIC Initial
on UDP/443 cannot start or advance server proof.
[RFC 9000 §14.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-14.1)

For an active IPv4 TCP open, a local SYN records pending evidence for 30
seconds. A matching ACK emitted by the protected stack confirms the flow.
The pending entry leaves inbound ACKs in ordinary admission, and the
confirmed flow uses the normal idle timeout. If the pending entry expires
or is evicted, the connection continues through ordinary admission.
[RFC 9293 §3.10.7.3](https://www.rfc-editor.org/rfc/rfc9293.html#section-3.10.7.3)

The confirmed-commit timeout follows the configuration rollback model in
[RFC 6241 §8.4](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.4).
Separating the mutable dataplane state is a LAPIS design decision based on
[Linux map-in-map](https://docs.kernel.org/6.8/bpf/map_of_maps.html)
and [LRU eviction semantics](https://docs.kernel.org/6.8/bpf/map_hash.html).
The per-packet consistency and bounded-state considerations are discussed
in [Reitblatt et al.](https://doi.org/10.1145/2342356.2342427) and
[Wang et al.](https://doi.org/10.1145/3544912.3544914).

The generated LAPIS v5 service uses `/sys/fs/bpf/lapis/abi15` for BPF
pins. The daemon checks the schema hash and map flags before reuse. When a build changes the schema, detach
the running instance with its matching build and use a fresh pin directory.
The daemon loads saved configuration and model revisions that pass validation.

### Profil instalasi

Build dan instal dengan `make PROFILE=production all` serta
`make PROFILE=production install`. Untuk menyiapkan paket tanpa memasang
layanan, tambahkan `DESTDIR` pada perintah instalasi. Unit hasil build memakai
`/var/lib/lapis/config-abi15` dan `/sys/fs/bpf/lapis/abi15`. Build default dan
`PROFILE=production` memakai konfigurasi v5 yang sama dan menghasilkan `build/`.

Gunakan daemon dan objek BPF dari build yang sama. `GET config` menampilkan
`build_profile`, `v5_mode`, dan `macro_engine`. Jalankan skrip uji live
`tests/lifecycle_recovery_live.py`, `tests/tcp_observer_live.py`, `tests/host_tc_egress_live.py`,
dan `tests/overload_mgmt_live.py` dalam namespace privat.

The daemon locks the configuration store while it runs. At startup and
before a new generation, it removes obsolete staging files. It keeps
records referenced by the running file, retained history, draft, and
kernel routes used for recovery. [Linux `fsync(2)`](https://man7.org/linux/man-pages/man2/fsync.2.html)

The operational service map mirrors the
service policy in the active bundle. An empty saved service list stays empty.
The daemon registers the default UDP services on startup with no saved file.

WebUI submits each form in one `STAGE <generation> <SET ...>|<SET ...>`
transaction. The daemon restores the draft if any command or combined validation
fails. The generation also guards WebUI apply, confirm, rollback, and discard
against stale browser state. An unconfirmed commit expires automatically.

## Production operational lifecycle

`STATUS` checks whether the kernel still has both LAPIS XDP attachments.
Loss of an attachment degrades health and blocks traffic reporting, `COMMIT`,
and confirmation of a pending commit. Use `DETACH` to clear the old pair
before attaching a replacement. [Linux 6.8 XDP device cleanup](https://github.com/torvalds/linux/blob/v6.8/net/core/dev.c#L8675-L8702)

* **Crash-safe XDP attachment (`bpf_link`)**: On Linux 5.9+, `lapis_run` attaches
  XDP via `BPF_LINK_CREATE` (`BPF_XDP`) so the attachment lifetime is tied to the
  daemon process FD (`Documentation/bpf/bpf_link.rst`). An unexpected `SIGKILL` or
  OOM automatically detaches XDP so `systemd` `Restart=on-failure` recovers cleanly
  without wedging on `XDP program already attached`. Older kernels fall back to
  legacy `bpf_xdp_attach(..., XDP_FLAGS_UPDATE_IF_NOEXIST)`.
* **Control-client idle timeout**: Connected control-socket clients that remain
  idle for more than 5 seconds without completing a command are disconnected to
  prevent head-of-line blocking. The daemon also disconnects a client whose
  socket stays full for the 200 ms response deadline.
* **Log rotation (`SIGHUP`)**: Sending `SIGHUP` (or running `systemctl reload lapisd`)
  reopens the telemetry and audit logs. Each log uses a regular file and
  retains its previous stream if reopening fails. `--replace-log` truncates
  an existing regular file with a single link. `make install` installs
  `deploy/logrotate/lapis` to `/etc/logrotate.d/lapis`.
* **Baseline-first calibration**: Built-in defaults in `include/lapis_cfg.h` are
  scaled for the isolated lab testbed. Before enabling `enforce` in production,
  run in `observe` mode over representative peak benign traffic, tune `floor_pps`,
  `l3`/`l4` rates, and `svc_policy`, then validate and commit with a confirmation
  timeout (`COMMIT 60`).

The socket accepts only the root peer credential. It is root-owned and mode
`0600`; untrusted users cannot connect or inspect control state. The audit
record includes the actor UID, action, result, and timestamp.

## Security boundary

The BPF verifier protects the loaded program, not the meaning of policy
values. All client input therefore passes through userspace validation before
map publication. The daemon should run with the smallest practical Linux
capability set (`CAP_BPF` and `CAP_NET_ADMIN` where supported), with
`NoNewPrivileges`, filesystem restrictions, and a service-specific account.
Do not expose the Unix socket, BPF map FDs, or bpffs pins to untrusted users.

This design follows the staged/confirmed configuration ideas in
[RFC 6241](https://www.rfc-editor.org/rfc/rfc6241.html), the separation of
intended and operational state in
[RFC 8342](https://www.rfc-editor.org/rfc/rfc8342.html), and the libbpf/BPF
map ownership model documented by the
[Linux kernel](https://docs.kernel.org/bpf/maps.html).

The baseline and threshold workflow follows the vendor control-plane patterns
documented by
[Palo Alto zone and DoS protection](https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/zone-protection-and-dos-protection)
and
[Fortinet DoS policies](https://docs.fortinet.com/document/fortigate/7.4.0/administration-guide/954635):
baseline first, alarm/activate/max-style thresholds, observe before enforce,
service-specific policy, and tested rollback. GCRA uses the packet-policer
equivalence in ITU-T I.371 and RFC 2697 terminology, adapted to LAPIS integer
nanosecond units.


---

## WebUI

Buka `/` untuk melihat verdict XDP, memeriksa interval, dan membaca bukti keputusan V5.
Gunakan **Access rules**, **Protection policy**, **Interfaces**, dan **Change review**
dari menu konsol yang sama. Tautan `/admin` membuka Protection policy.

### Pemasangan WebUI

Jalankan dari Node 2 setelah memasang profil yang sesuai. Untuk produksi,
gunakan `sudo make PROFILE=production install`.
Periksa nama antarmuka di unit `lapisd` sebelum menjalankan layanan.

```bash
sudo systemd-sysusers /etc/sysusers.d/lapis.conf
sudo install -d -m 0750 /etc/lapis

# Create your administrator once. Password entry is hidden.
sudo python3 ui/lapis_webui.py --auth-file /etc/lapis/admin.json --init-admin

sudo systemctl daemon-reload
sudo systemctl enable --now lapisd.service lapis-webui.service
sudo tailscale serve --bg http://127.0.0.1:8080
```

Jika akun sudah ada, gunakan `--reset-admin` dengan berkas yang sama. Perintah
ini meminta kata sandi baru dan konfirmasinya, lalu WebUI perlu dimulai ulang.

```bash
sudo python3 ui/lapis_webui.py --auth-file /etc/lapis/admin.json --reset-admin
sudo systemctl restart lapis-webui.service
```

Untuk upgrade saat daemon sudah aktif, jadwalkan restart `lapisd` agar mendapat
protokol dan izin soket baru. Restart dapat membuka jeda proteksi XDP. Jalankan
`sudo systemctl restart lapisd.service lapis-webui.service` pada jendela yang dipilih.

Open the HTTPS URL provided by Tailscale Serve and sign in with the username and
password created during setup. The administrator record persists across restarts.
The password is stored as a salted scrypt hash. Browser sessions expire after eight
hours, logout, or a WebUI restart. The service runs as `lapis-webui` and receives
the account file through systemd `LoadCredential`.

The packaged backend rate-limits logins by socket peer address before
starting scrypt. It allows up to three concurrent scrypt operations and caps
operator and observer sessions independently. Requests forwarded by a local
proxy share the loopback rate limit. If you opt into
`--trust-tailscale-serve`, run the backend on a trusted loopback host.
The flag lets the backend use Tailscale Serve identities for role assignment
and audit attribution. LAPIS still checks the local credentials.
[Tailscale Serve identity headers](https://tailscale.com/docs/features/tailscale-serve#identity-headers)

For a source checkout with no installed service, build LAPIS and start the
daemon in standby from the repository directory.

```bash
make all
sudo ./build/lapis_run build/lapis.bpf.o --standby /tmp/lapis.jsonl
```

Leave the daemon running. Open a second terminal in the repository directory.
Create an administrator once, then start the WebUI with the same account file
each time. The default daemon socket requires root access.

```bash
sudo python3 ui/lapis_webui.py --auth-file "$PWD/.webui-admin.json" --init-admin
sudo python3 ui/lapis_webui.py --auth-file "$PWD/.webui-admin.json" \
  --bind 127.0.0.1:8080 --socket /run/lapis/lapisd.sock
```

Untuk akun checkout yang sudah ada, jalankan
`sudo python3 ui/lapis_webui.py --auth-file "$PWD/.webui-admin.json" --reset-admin`.

Open `http://127.0.0.1:8080/` on the host, or use the Tailscale Serve command
above for remote HTTPS access. For the installed service, use
`sudo systemctl start lapis-webui`.

### WebUI design and verification

- Use system fonts and a consistent type scale. Reserve monospace for numeric
  comparisons, addresses, and command output. Use color alongside text for
  enforcement, detections, and configuration state. Check text contrast in
  both themes. [USWDS typesetting](https://designsystem.digital.gov/design-tokens/typesetting/overview/),
  [WCAG 2.2 contrast](https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum.html)
- Put the live traffic chart and current detection state on **Overview**.
  Show the active Outside and Inside interface names next to the page title.
  Use both color and line style to separate packet series.
  Keep detailed runtime data under **Runtime details**. Show the running mode
  and the candidate mode separately in **DDoS policy**. Group controls that
  change the candidate with the candidate settings. [Grafana dashboard best practices](https://grafana.com/docs/grafana/latest/visualizations/dashboards/build-dashboards/best-practices/)
- At narrow widths, render policy classes, blocks, and policy diffs as labeled
  rows. Keep wider interface inventories scrollable inside their table. Test
  reflow at 320 CSS pixels. Aim for 44 CSS pixels on the main touch controls,
  and verify visible keyboard focus and Escape in dialogs.
  [WCAG 2.2 reflow](https://www.w3.org/WAI/WCAG22/Understanding/reflow.html),
  [WCAG 2.2 target size](https://www.w3.org/WAI/WCAG22/Understanding/target-size-minimum.html),
  [WAI modal dialog pattern](https://www.w3.org/WAI/ARIA/apg/patterns/dialog-modal/)

After changing only the WebUI source, restart the WebUI service. For the Node 2
checkout launcher use `sudo systemctl restart lapis-webui-local.service`. For
a service installed under `/usr/local`, deploy the updated WebUI first and
restart `lapis-webui.service`.

### LAPIS Operations Console

Command Center links current vector state and XDP verdicts to Network, Threats,
and History. The Outside and Inside hooks have separate verdict counters when
the daemon and attached BPF object support them. Inside RX represents traffic
arriving on the protected side. It can include return-path observations. XDP
pass means delivery to the Linux network stack. Check the Inside TX counter or
a service probe for evidence beyond the stack.

History indexes the active telemetry file, audit file, and each stream's four
`.lapis-N` archives into a local SQLite database. The installed WebUI unit uses
`/var/lib/lapis-webui/operations.sqlite3`. Set `--telemetry-log`, `--audit-log`,
and `--operations-db` for a custom launch. The default index retains at most
seven days, subject to its record and disk budgets. The replay displays actual
coverage and marks partial sources. Older rows without a UTC timestamp use
relative time. The installed WebUI can display history while lapisd is down.

The installed daemon unit uses `--console-logs` and the dedicated
`lapis-webui` group to grant read access to event and audit files it opens.
Standalone daemons use private 0600 logs unless explicitly started with
`--console-logs`. The SQLite database stays private to the WebUI user.
The Operations Console does not require Grafana.

Change Observe or Enforce in **Policy & ML**, then review the change in
**Commit**. Mutations sent from the console appear in the **Operation journal**.
An accepted reply records that the daemon accepted the request. Review the
last recorded phase for the outcome of a trial or a lifecycle change. When a
reply is lost, the journal can reconcile the request from a matching audit
record. A record with an unknown result stays visible across browser reloads.
Check the effective state before making another change.

Stage an update under a fresh `DESTDIR` and verify the daemon, BPF object,
frontend, and units as a single package. The deployment script snapshots the
previous software and ABI 15 configuration before upgrade. Its rollback
restores the software, saved configuration, and revision tree. The WebUI
history database is separate and remains available after re-upgrade. Check
the selected review revision and attachment after rollback on the testbed.

### WebUI operator guide

Open **Operator guide** from the sidebar after signing in. It works while the
daemon is offline.

#### Connect the data interfaces

In **Interfaces**, verify which Linux interface faces the traffic source
(**Outside**) and which faces the protected network (**Inside**). LAPIS suggests
candidates based on the configured IPv4 subnets. Keep the SSH and WebUI
management interface separate. Select **Auto** and click **Attach XDP**.

Auto prefers Native and can fall back to Generic if the driver or interface
configuration rejects Native. Select **Native** to require it on both
interfaces, or **Generic** to use the kernel networking path on both. The page
shows the effective mode of each interface. Older kernels leave Native support
unverified if they cannot report the driver's capabilities.

#### Check live traffic

In **Overview → Live XDP traffic**, Received, Passed, and Dropped show packets per second
across both attached interfaces. The WebUI calculates the rates from consecutive
counter samples. Select a protocol to view its detection baseline.

In the three-node testbed, open Overview and run this from Node 1 while LAPIS is
attached in **Observe**.

```bash
ping -c 12 192.168.20.3
```

Received and Passed should rise during the test. You can also test the Node 3
HTTP service with `curl -fsS -o /dev/null http://192.168.20.3:8080/small.bin`.
Requests to the WebUI travel through the management network in the testbed.

Overview shows active Suspect and Attack states and displays a notification
when it observes an escalation. For notifications with the browser closed,
Prometheus can alert on `lapis_class_mode == 2` through a configured
Alertmanager receiver.

#### Read past traffic

The Live chart keeps up to 80 seconds of samples in the current browser tab.
Reloading the page clears the chart. The daemon writes its historical telemetry
to the JSONL path it prints at startup. Standalone runs can create a new
filename when the requested log already exists. The installed systemd service
uses `/var/log/lapis/lapis.jsonl` and rotates that file.

To open past XDP counter samples over SSH, replace the path with the log you
want to read. Use sudo if the log is restricted.

```bash
sudo jq -c 'select(.ev == "verdict") | {t, epoch, rx, pass, drop}' /path/to/lapis.jsonl | less
```

The counters are totals. Compare successive records within the same attached
session to find how many packets passed or dropped. The `t` field is the daemon's
monotonic time in seconds. On a narrow screen **History** reads the local log
and **Open in Grafana** opens the full Prometheus dashboard if configured.
On desktop you can also view Grafana inside **History**. Keep the JSONL files
to read older raw samples.

#### Connect Grafana to History

Run the exporter on each appliance you want to monitor. Use the JSONL path
printed by that appliance's `lapis_run`. The exporter discovers local
interfaces, excluding loopback. Use `--ifaces` to restrict the list.

```bash
python3 monitoring/lapis_exporter.py --jsonl /path/to/active-lapis.jsonl
```

For a remote scraper, bind the exporter with `--host` to a management IP and
restrict access to the monitoring network. Add the exporter addresses to
`monitoring/prometheus.yml` and verify each target in Prometheus. Import
`monitoring/grafana-lapis-dashboard.json` and select the Prometheus data
source, **Scrape job**, **Appliance**, and **Interfaces**. Linux RX/TX counters
describe the entire selected interface. XDP verdicts describe LAPIS actions.
The automatic block events table is historical. Use **Blocklist** for manual
rules, expiry, and staged removal of permanent rules.
[Prometheus jobs and instances](https://prometheus.io/docs/concepts/jobs_instances/),
[Grafana Prometheus variables](https://grafana.com/docs/grafana/latest/datasources/prometheus/template-variables/)

For an embedded view, use self-managed Grafana with login enabled and an
authorized viewer account. Serve LAPIS and Grafana over HTTPS on separate
hostnames within the same site, such as `lapis.example.net` and
`grafana.example.net`. The browser can then use Grafana's session cookie
without sharing LAPIS's cookie across services.
In Grafana, enable embedding and restrict framing to the exact LAPIS origin.
This example adds a framing policy where Grafana has no existing CSP header.
If you already use CSP, add the directive to that policy.

```ini
[security]
allow_embedding = true

[auth.anonymous]
enabled = false

[server.custom_response_headers]
Content-Security-Policy = "frame-ancestors https://lapis.example.net"
```

Restart Grafana after saving its configuration. Append the dashboard URL to
your existing WebUI startup command, for example
`--grafana-url 'https://grafana.example.net/d/lapis-xdp-console'`. For the
installed service, set `LAPIS_GRAFANA_URL` in a systemd service override and
restart `lapis-webui`.

Open **History** in LAPIS. If the frame asks for a session, click **Open in
Grafana**, sign in there, and return to History. Use that link for deployments
where browser or Grafana settings block the iframe. Choose a range covered by
Prometheus retention. Scraping timestamps new samples, so JSONL files from
before scraping are still read separately. Restart the exporter after log
rotation or when the daemon starts writing to another file.
[Grafana embedding and cookies](https://grafana.com/blog/how-to-embed-grafana-dashboards-into-web-applications/),
[Grafana custom response headers](https://grafana.com/docs/grafana/latest/setup-grafana/configure-grafana/#servercustom_response_headers)

#### Edit and apply a policy

| Label | Meaning |
|---|---|
| **Running** | The policy LAPIS is using now, including any active trial. |
| **Candidate** | The policy proposed for deployment. **Stage to candidate** updates the draft. |
| **Observe** | LAPIS monitors traffic and records detection decisions. |
| **Enforce** | LAPIS applies mitigation decisions, including packet drops. |

**DDoS policy** shows the two modes separately. Use **Candidate gates and
presets** to edit gates or stage the strict preset. **Change review** lists changes
even when both policies use the same mode.

1. Edit **DDoS policy** and choose **Stage to candidate** where applicable.
2. Open **Change review** and compare **Running** and **Candidate**. Use **Validate**
   to check the candidate, then set a confirmation window and choose
   **Apply temporarily**.
3. Complete the TCP probe if the console requests it, then test access to the
   protected services while the timer runs. Choose **Confirm and save** if the
   checks pass or **Revert trial now** to restore the previous policy.
   LAPIS also restores the previous policy if the timer expires.

In **UDP services**, the Client role accepts replies to outbound requests.
Ports that also serve inbound requests follow the Server policy.

#### Troubleshoot the console

- **Daemon offline.** Check that `lapis_run` is running and that its control
  socket matches the WebUI socket. The default is `/run/lapis/lapisd.sock`.
- **XDP detached.** Attach the data interfaces to start collecting traffic.
- **Flat graph.** Select **Live** and check that the test uses the attached
  interfaces.

### API WebUI

API operasional memerlukan cookie sesi atau header `X-Lapis-Token`. Browser
yang mengirim `Origin` harus memakai origin yang sama dengan WebUI.

| Metode | Endpoint | Hasil |
|--------|----------|-------|
| GET | `/api/health` | Liveness proses WebUI |
| GET | `/api/ready` | Kesiapan LAPIS dari status attachment dan jendela timer |
| POST | `/api/login`, `/api/logout` | Membuat atau mengakhiri sesi browser |
| GET | `/api/snapshot`, `/api/status` | Mode aktif, attachment, kesehatan XDP, peran operator (`auth_role`, `auth_user`), dan sampel counter trafik ketika attached |
| GET | `/api/events` | Stream *Server-Sent Events* (`Accept: text/event-stream`) atau ring-poll JSON ringan berisi verdict/mode real-time dan event terbaru |
| GET | `/api/scaler` | Status dan rekomendasi *Shadow Adaptive Scaler* (`ewma_ver_pps`, `rec_floor_pps`, `rec_l3_rate`, `rec_l4_rate`) |
| POST | `/api/promote-scaler` | Men-stage rekomendasi *Shadow Adaptive Scaler* ke dalam `candidate_cfg` |
| GET | `/api/confirm-probe` | Endpoint dan token probe untuk trial aktif. Token tersedia melalui permintaan ini dan tidak muncul pada polling status. |
| GET | `/api/config`, `/api/review` | Draf atau perbandingan lengkap dengan aktif |
| GET | `/api/revision?rev=<N>` | Snapshot penuh satu revisi beserta daftar layanan pada Commit Tree |
| GET | `/api/interfaces`, `/api/blocked`, `/api/services`, `/api/mode` | Data operasional |
| GET | `/api/history?range=15m\|1h\|6h\|24h` | Sampel riwayat telemetri lokal JSONL (mode fallback tanpa/selain Grafana) |
| POST | `/api/stage` | `generation` dan daftar `commands` ke transaksi draf |
| POST | `/api/commit` | Terapkan dengan `generation`, `seconds`, dan opsional `label` |
| POST | `/api/confirm`, `/api/rollback`, `/api/discard` | Operasi terhadap `generation` yang sedang ditinjau |
| POST | `/api/attach`, `/api/block`, `/api/unblock`, `/api/validate` | Operasi antarmuka, blokir dan validasi. Untuk detach, jalankan `lapisctl DETACH` sebagai root. |
| POST | `/api/block-preview` | Pratinjau aturan dan cakupan blokir sebelum staging/apply |
| POST | `/api/block`, `/api/unblock` dengan `dst` dan `dport` | Blok port TCP/UDP. `ip` menerima IPv4 atau `any`. `ttl` opsional saat menambah. |
| POST | `/api/set` | Wajib menyertakan `generation` dan satu perintah `SET` atau `GET`. Daemon menolak perubahan `SET` jika generasi draf sudah berubah. |

### Pengujian sebelum rilis

Uji verifier, native XDP, UDP klien dan server, serta pemulihan setelah
restart dengan map yang dipin. Saat mengubah IPv6 atau kebijakan fragmen,
uji protokol yang berubah dan ulangi regresi IPv4. Untuk perbandingan
kapasitas, gunakan beban dan baseline yang setara. Rekam commit, SHA-256
artefak, serta konfigurasi yang digunakan. [Panduan evaluasi](../eval_suite/README.md)

Rujukan
[RFC 6241 §8.4](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.4),
[RFC 4787 §5](https://www.rfc-editor.org/rfc/rfc4787.html#section-5) sebagai
analogi filter UDP dua arah, [OWASP Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html),
[systemd.exec dan LoadCredential](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#LoadCredential=ID:PATH),
dan [RFC 9411](https://www.rfc-editor.org/info/rfc9411/).
