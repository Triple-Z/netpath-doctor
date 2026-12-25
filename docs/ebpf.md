English | [简体中文](ebpf.zh-CN.md)

# Kernel trace with eBPF (optional, Linux)

The normal probes tell you *that* a connection failed. With `--ebpf` the report
also shows what the kernel did with it: which interface the SYN left through,
whether an answer came back and on which interface, how often it was repeated,
and whether this machine dropped a packet itself, and why.

It is off by default and lives in a separate program, `netpath-doctor-ebpf`.
Without `--ebpf` that program is never started and the report is the same as
before.

## Install

Take `netpath-doctor-ebpf_<version>_linux_<arch>.tar.gz` from the **same
release** as `netpath-doctor` and put it next to it:

```sh
tar -xzf netpath-doctor-ebpf_<version>_linux_<arch>.tar.gz netpath-doctor-ebpf
sudo install -o root -g root -m 0755 netpath-doctor-ebpf /usr/local/bin/
```

`netpath-doctor` looks in its own directory only, never in `PATH`. Any other
place needs `--ebpf-helper <path>`. From source: `make build-ebpf`.

Loading eBPF programs needs `CAP_BPF` and `CAP_PERFMON`. There are two ways:

**Grant them to the helper (recommended).** The probes keep running as you, with
your proxy variables and your routing rules:

```sh
sudo setcap cap_bpf,cap_perfmon+ep /usr/local/bin/netpath-doctor-ebpf
sudo setcap -r /usr/local/bin/netpath-doctor-ebpf     # undo
```

The capabilities have no effect on a file system mounted `nosuid`.

This is a lasting change to your system, which is why netpath-doctor never makes
it for you. Every local user who may execute the file can then use it, although
only for processes of their own. To restrict it to one group:

```sh
sudo chown root:<group> /usr/local/bin/netpath-doctor-ebpf
sudo chmod 0750 /usr/local/bin/netpath-doctor-ebpf    # then run setcap again
```

**Run everything with sudo.** `sudo` usually drops `HTTP_PROXY` and friends, and
routing rules by user do not match any more, so you may be diagnosing a
different path. As root, only a helper is started that belongs to root, that
nobody else can write and that lies in directories only root can change:
`/usr/local` is group-writable on Debian and Ubuntu, so use a directory such as
`/opt/netpath-doctor`. The checks are made on the opened file, and that same
file is what runs.

## Use

```sh
netpath-doctor --ebpf github.com:22                 # why does this fail?
netpath-doctor --ebpf --proc claude --watch 10s     # what does this process open?
```

`--watch` follows the new outgoing TCP connections of running processes for up
to 60 seconds, including those that are too short-lived for a snapshot.

| Finding | Meaning |
| --- | --- |
| `KTRACE_LOCAL_DROP` | this machine dropped the packet, with the kernel's reason (firewall rule, reverse path filter, traffic control, …) |
| `KTRACE_SYN_NO_REPLY` | the SYN was handed to an interface, and the hooks recorded neither an answer nor a local drop: the problem is behind it or in a path they do not cover |
| `KTRACE_RST_RECEIVED` | the connection was refused, and on which interface the RST came in |
| `KTRACE_TUN_HANDLED` | a program behind a TUN handles the connection. A proxy and an ordinary VPN look the same here |
| `KTRACE_ROUTE_MISMATCH` | the SYN left through another interface than `ip route get` predicts |
| `KTRACE_DST_REWRITTEN` | the destination was changed on this machine (NAT redirect or an eBPF connect hook) |
| `PROC_CONN_FAILURES` | connections of the watched process that never came up |
| `KTRACE_UNAVAILABLE` | the trace could not run, and why |

The evidence explains the result of a probe and never overrules it. Conclusions
of the kind "nothing came back" are only drawn when no event was lost and the
observation was complete.

## What it does to your system

- It temporarily loads observation-only programs (`tp_btf`), which cannot drop,
  change or redirect traffic. CI checks the program types and the kernel
  functions they call.
- Nothing is pinned. When the helper ends, however it ends, the kernel removes
  the programs and their maps. Normal exit, Ctrl-C, SIGTERM and SIGKILL of either
  program are tested.
- The per-packet hooks are only active while the TCP probes of the target mode
  run, usually well under a second and at most two timeouts. `--watch` uses the
  socket state hook only.
- Only connections of netpath-doctor itself, or of the processes you named, are
  reported. Packet contents and command lines are never read. What is followed
  is the process instance that was checked when the helper started: the kernel
  checks its four UIDs and its start time again for every new connection, and
  nothing is reported once the process is gone, its PID is reused or its
  credentials change (it execs a set-uid program, for example).
- Every connection is bound to the identity the kernel gives its socket, and to
  its namespace, its owner and both of its addresses. When the kernel reuses
  the memory of a socket for another connection, the old entry is dropped at
  once: state changes, sent packets and dropped packets all check it. The
  entries of the address index name their socket as well and are checked before
  an answer or a drop is attributed; an entry that does not hold is dropped and
  attributes nothing.
- Attributing a packet also needs the socket to be a connection right now. A
  socket that is in state `CLOSE`, or that its file has already released, is
  not attributed to, although every one of its fields can still be read: a read
  that succeeds proves that the memory is readable, not that the connection is
  there. The kernel detaches a socket from its tables before it updates the
  state, so both are asked for. The state hook still reports the end of a
  connection; it is the only place that does.
- TCP packets that cannot be read (a fragment that is not the first one, more
  than four IPv6 extension headers, a header outside the linear part) are
  counted in `unparsed_packets`; like lost events they switch the "not seen"
  conclusions off. Software VLAN tags and up to four IPv6 extension headers are
  read, and no read leaves the linear part of the packet.
- When two connections claim the same addresses (on different devices, in
  different routing domains or namespaces), the index says so and keeps saying
  so; a third one does not get it back. Losing the registration to another CPU,
  or a full index, is treated the same way. That state does not depend on one
  entry staying in place: the addresses are recorded in a table that is only
  ever written, and every change of an index entry is made on the element
  itself. A read that compared an entry cannot remove what another CPU wrote
  afterwards, because a removal claims the element first and only the CPU that
  claimed it removes it. The marker is written before the owners are notified,
  and an answer or a drop reads the entry again right before it is reported.
  Those connections carry `ambiguous` in the report, and nothing recorded for
  them is used as evidence: not "not seen", and not a reply, a reset or a drop
  either.
- Should that record ever be full, no connection gets an address alone any
  more: an ambiguity could not be remembered, so every new connection is marked
  and the trace counts a loss. The same happens to a connection that starts
  while the entry of its socket is already committed for removal.
- The entry of a connection is removed in two steps, claimed and then
  committed, because a delete looks the current element up by key. A connection
  that starts on the same socket may take a claimed entry over, and nothing
  takes a committed one over, so an older removal never deletes the entry of a
  newer connection.
- `--redact` covers all new fields.

## Overhead

Measured during the feasibility study with a prototype that uses the same hooks:
two network namespaces joined by a veth pair, change of the median throughput
against no tracing, range over five CI runs.

| Load | Hooks | amd64 | arm64 | CPU per unit (amd64 / arm64) |
| --- | --- | --- | --- | --- |
| Bulk TCP | all | −0.4% … −4.7% | −2.9% … −3.6% | +2.8…6.5% / +1.7…4.2% |
| UDP, 64 bytes | all | −5.5% … −7.6% | −6.8% … −11.4% | +5.8…8.3% / +7.3…13.1% |
| Short connections of other processes | all | −2.1% … −4.6% | −3.3% … −6.4% | +1.2…2.3% / +2.9…6.9% |
| Short connections, followed | state only (`--watch`) | −5.9% … −7.1% | −8.3% … −9.2% | +8.0…15.6% / +11.0…14.6% |
| Short connections, followed | all | −8.1% … −10.2% | −12.5% … −14.3% | +11.7…19.5% / +16.6…21.3% |

With only the state hook, the change for bulk TCP and UDP was within the noise,
which was mostly ±1% and at most 2.2%.

Limits of these numbers: on a veth pair every packet passes both the sending and
the receiving hook on one machine; physical network cards and multiple queues
were not measured; the load is far above ordinary desktop use; the prototype
reported two drop reasons, the released program all that indicate a drop.
`ebpf/bench` repeats the measurement with the released program.

The released program was measured the same way, once per load with ten rounds:
one CI run on GitHub runners with kernel 7.0, and one run on a local arm64
virtual machine with 6.8. The amd64 loads ran on different CPU models, so a
rerun differs by a few percent. The short-connection loads lose a small number
of events per mode in most runs, mostly on arm64; the count depends on what else
the machine is doing and is printed by `ebpf/bench` with every sample. Event
rates reached about 160,000 per second.

| Load | Mode | amd64 runner | arm64 runner | arm64 local | CPU per unit (same order) |
| --- | --- | --- | --- | --- | --- |
| Bulk TCP | target mode | −1.1% | −2.1% | −2.3% | +3.3% / +2.4% / +2.4% |
| UDP, 64 bytes | target mode | −6.6% | −10.7% | −6.3% | +8.2% / +12.1% / +6.7% |
| UDP, 64 bytes | `--watch` | −1.8% | +0.2% | −0.3% | +2.0% / −0.1% / +0.2% |
| Short connections of other processes | target mode | −3.6% | −8.7% | −1.9% | +3.0% / +7.2% / +3.1% |
| Short connections of other processes | `--watch` | −1.7% | −4.6% | −1.1% | +2.6% / +2.8% / +1.2% |
| Short connections, followed | `--watch` | −0.7% | −4.4% | −2.1% | +12.0% / +23.7% / +24.5% |
| Short connections, followed | target mode | −2.0% | −10.1% | −3.0% | +20.0% / +39.6% / +28.7% |

The CPU figures include writing and reading the event stream, which the
prototype measurement left out.

Measured through the normal command line on the local arm64 virtual machine: a
60 s `--watch` window of a process that opened about 2,800 connections per
second while an `iperf3` stream kept the machine busy. It took 16 s of CPU in
60 s and 471 MB of memory at its peak, and it recorded 166,667 connections, two
of them without a usable outcome. A trace keeps 500,000 events and no more, so
the 6.5 million events after that are counted as lost, and the "not seen"
conclusions are switched off from the first lost event on.

## Where it works

Supported: **Linux 6.1 and later on amd64 and arm64**, with BTF. Kernels from
5.12 to 6.0 are not tested and are expected to work (the kernel offers the
socket cookie to tracing programs since 5.12); 5.8 to 5.11 lack that helper and
degrade to `kernel_unsupported` as a whole. What counts is what the kernel
offers, not its version number.

| Environment | State |
| --- | --- |
| 6.1 and current stable, amd64 and arm64 | every scenario tested in virtual machines; the VLAN reply only on the hosted runners and the local machine, because the kernels built here have no VLAN support |
| 6.6, 6.12, 6.18 | loading and cleanup tested |
| Ubuntu 22.04, 24.04, 26.04 (GitHub runners) | every scenario tested |
| A local arm64 virtual machine (Ubuntu 24.04, kernel 6.8) | every scenario tested, lockdown excepted |
| Kernel lockdown `integrity` | tested, works |
| Kernel lockdown `confidentiality` | **does not work**: it forbids eBPF from reading kernel memory |
| Inside a container | refused: process IDs would not match. Run it on the host |
| WSL2 | **not tested**, probably refused like a container; the Windows side is never visible |
| RHEL and its relatives, 5.x kernels with backports, SELinux in enforcing mode | **not tested** |
| Docker's default seccomp profile | **not tested**, expected to be refused |
| Real deployments of Tailscale, Cilium or mihomo | **not tested**: covered by equivalent setups with TUN devices, NAT and routing rules |

Whenever something is missing, the normal diagnosis runs unchanged and
`kernel_trace.reason_code` says why:

`not_linux`, `helper_not_found`, `helper_untrusted`, `version_mismatch`,
`no_permission`, `no_btf`, `kernel_unsupported`, `lockdown`, `pid_namespace`,
`process_not_found`, `load_failed`, `timeout`, `helper_exited`.

## Limits

- TCP only: no QUIC / HTTP3, no DNS.
- The kernel skips an eBPF program that interrupts itself on the same CPU. This
  counts as a lost event. How often it happens depends on what else the machine
  is doing: in the benchmark it ranged from once in a few thousand to once in
  several hundred thousand short connections, and in the small virtual machines
  up to 76 times during 255 connections. In those runs all 205 connections of
  the followed process were still recorded. The kernel does not say whose event
  was skipped, so the conclusions of the kind "not seen" are switched off
  either way.
- Outgoing connections only; processes started after `--watch` began are not
  covered, and connections opened earlier only appear in the socket list.
- Packets dropped by a network driver before the kernel builds its packet
  structure (native XDP) are invisible.
- The sending hook only proves that a packet was handed to the driver of a
  device, not that it left the machine.
- A fragment that is not the first one, a TCP packet behind more than four IPv6
  extension headers and a header outside the linear part cannot be read: they
  are counted in `unparsed_packets` and switch the "not seen" conclusions off.
- Addresses that two connections claim, or that could not be registered, are
  not attributed to either of them; those connections carry `ambiguous`, and
  what was recorded for them is not reported as evidence. A connection that
  registers while the entry of the same addresses is being removed is marked
  the same way, although it may be the only one that is left.
- A packet is not attributed to a connection that is over, even when its end
  was not seen and its entry is still there: a socket in state `CLOSE` or
  already released by its file attributes nothing.
- A connection that cannot be followed counts as a lost event, so the report
  concludes nothing from its absence: it does not claim that no SYN reached an
  interface, and it does not report a missing answer.
- The process instance is compared with the start time of `/proc`, which the
  kernel converts with 100 ticks per second; only amd64 and arm64 are
  supported. The 10 ms granularity means that a reuse within one tick can still
  be accepted, and a helper in a time namespace with a non-zero boottime offset
  can reject a legitimate process. Both end in "nothing is attributed".
- The outer packets of a tunnel are a different connection and are not linked to
  the inner one.
- The drop reasons `PKT_TOO_BIG` and `IP_OUTNOROUTES` lead to a conclusion but
  could not be provoked with a SYN, so they are not covered by a test. Drop
  reasons that newer kernels add are listed in the JSON without a conclusion.

## License

The eBPF programs in `ebpf/bpf` are licensed `MIT OR GPL-2.0-only`, because the
kernel only offers the functions they need to GPL-compatible programs. This
applies to that directory only; everything else, including the rest of the
helper, stays under the [license of the project](../LICENSE). The helper
additionally contains `cilium/ebpf` (MIT) and `golang.org/x/sys` (BSD-3-Clause);
see `ebpf/THIRD_PARTY_NOTICES`.
