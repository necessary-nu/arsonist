# Stack-network carriage: throughput benchmark

This gates the data path of [stack networks](../../docs/design/stack-networks.md)
("Throughput"): the userspace carriage (TUN with offloads, segmentation and
coalescing, UDP GSO/GRO, a permissive congestion controller, iroh) must
reach within 20% of kernel WireGuard's goodput on direct paths, or direct
paths move to kernel WireGuard with iroh as the control plane.

Everything here was measured on 2026-12-10 with the prototype in this
directory and `run.sh`; the raw results (one JSON line per measurement, with
every counter), the run's `env.txt`, `summary.md` and the profiles are in
`results/20261210T174343Z/`. During the run's `wan` phase the client got a
30 s read timeout on its control connection (it had hung on the first
`iroh-default` UDP measurement, which was then stopped by hand). Since the
run the sources have changed only for lint, formatting and unit tests (the
/proc and netlink parsing and the report moved into testable functions); a
short rerun afterwards gave figures in line with the tables.

## Verdict

On 1500-byte paths the design as specified meets the target, with room
to spare; on 9000-byte paths it misses badly, and with the changes it needs
in iroh and noq it still falls short.

| path | `iroh-permissive` vs kernel WireGuard, 1 / 4 TCP streams | CPU, carriage vs WireGuard |
|---|---|---|
| LAN, MTU 1500 | 129% / 145% (4.4 / 4.5 against 3.4 / 3.1 Gbit/s) | 0.74 against 1.60 cores per Gbit/s |
| LAN, MTU 9000 | 31% / 28% (4.5 / 4.6 against 14.6 / 16.4 Gbit/s) | |
| LAN, MTU 9000, `-patched` | 71% / 59% (10.3 / 9.7 Gbit/s) | 0.30-0.33 against 0.46-0.54 |
| WAN, units on CUBIC | 96% / 105% (all loss-bound at 3-16 Mbit/s, like `plain`) | |
| WAN, units on BBR | 103% / 139% (635 / 2204 against 614 / 1588 Mbit/s) | |

Fixed-rate UDP (2 Gbit/s on the LANs, 500 Mbit/s on `wan`) arrives in full
either way, the carriage using about half WireGuard's CPU, except when the
path MTU collapses on `wan` (below).

What these say, and what to do:

1. **Keep the userspace carriage for direct paths at ordinary MTUs** (the
   internet and most LANs). It is at or above kernel WireGuard on every
   1500-byte test here, at about half its CPU. The margin is measured on a
   busy KVM guest, which handicaps WireGuard's crypto spread across CPUs,
   so it would be smaller on bare metal; even so, WireGuard's best
   1500-byte LAN figure in any run that day (3.55 Gbit/s) is below the
   carriage's worst in the final run (3.68).
2. **The permissive controller is required, as designed.** With iroh's
   default CUBIC underneath, the carriage reached 0-1% of WireGuard on the
   lossy path with BBR units (3-4 Mbit/s instead of 600-1600) and 26% with
   four CUBIC streams, and under fixed-rate UDP it starved every other
   flow, the measurement's own control connection included.
3. **Changes needed in iroh and noq, not in arsonist:** iroh must let the
   endpoint's maximum UDP payload follow the uplink (iroh 1.6 fixes it at
   1472, the larger part of the 9000-byte shortfall); noq should fill
   GSO sends up to 64 KiB rather than 10 datagrams (+42% goodput and a third
   less CPU per Gbit/s on one connection), and must cap them at 64 KiB once
   jumbo datagrams are allowed; and the mesh needs noq's black-hole
   detection tuned, since on the lossy path it threw away the path MTU in 6
   of 20 UDP measurements, for a minute each time. A datagram send buffer
   sized to the path would also cut the 2-4 ms of queueing the units' TCP
   sees on LAN.
4. **Jumbo-frame LANs need the WireGuard fallback, if more than ~10 Gbit/s
   per pair of hosts matters there.** Even with every change above, one
   connection reached 59-71% of WireGuard on 9000-byte frames, because the
   design puts each pair of hosts on one noq connection, whose protocol
   work runs on one core, while WireGuard spreads its crypto over all of
   them. Flows hashed over four connections did not close the gap in these
   tests (the four test flows shared two or three connections). On a 10
   GbE jumbo-frame LAN the patched carriage is near line rate; on 25 GbE
   and up, Garage replication between two hosts would get about 10 Gbit/s
   through it, so those direct paths should use the kernel WireGuard data
   plane the design describes as its fallback.

Nothing in the WireGuard baseline is pending: the operator loaded the
wireguard module and it ran in every scenario. What remains open is a run
on bare-metal hosts with real NICs (1500 and 9000 MTU), which would settle
the 1500-byte margin and the jumbo-frame gap without this host's load and
virtualisation.

## Results

Medians of 5 repetitions, with the range. "vs wg" is the median's share of
kernel WireGuard's median on the same test. Configurations are described
under [the prototype](#the-prototype) and [method](#method): `plain` is the
topology with no tunnel, `wg` kernel WireGuard, `iroh-permissive` the design
as specified, `iroh-default` the same with iroh's default congestion
controller (CUBIC), and the rest variants that remove one limit each.

CPU is in cores (CPU-seconds per second) over the measured 10 s: the two
carriage processes, the host's kworker and ksoftirqd threads (where kernel
WireGuard does its crypto), and the load generators (whose system time
includes the kernel's packet processing done in their context: all of
`plain`, and the TUN and veth work of the others). "CPU pressure" is
/proc/pressure/cpu `some avg10` at the end of the window: how much of the
time something on the host was waiting for a CPU. The host was shared with
other work throughout (see [environment](#environment)).

### lan: veth, MTU 1500, no delay

| test | configuration | n | goodput, Mbit/s: median (min–max) | vs wg | UDP loss % | TCP retrans | CPU cores: carriage A / B | kernel threads | load gen. | total | cores per Gbit/s | CPU pressure % |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| tcp1 | plain | 5 | 60620 (40168–64541) | 1793% | – | 2 | – | 0.01 | 1.55 | 1.55 | 0.03 | 0 |
| tcp1 | wg | 5 | 3381 (3062–3472) | 100% | – | 148 | – | 4.85 | 0.56 | 5.42 | 1.60 | 14 |
| tcp1 | iroh-permissive | 5 | 4360 (4149–4757) | 129% | – | 191 | 1.42 / 1.60 | 0.01 | 0.17 | 3.21 | 0.74 | 5 |
| tcp1 | iroh-default | 5 | 4737 (4514–4809) | 140% | – | 108 | 1.43 / 1.61 | 0.00 | 0.16 | 3.20 | 0.68 | 0 |
| tcp1 | iroh-permissive-4conn | 5 | 3610 (3543–4388) | 107% | – | 139 | 1.45 / 1.62 | 0.02 | 0.16 | 3.26 | 0.90 | 0 |
| tcp1 | iroh-permissive-4conn-patched | 5 | 5368 (3062–6281) | 159% | – | 562 | 1.28 / 1.69 | 0.04 | 0.17 | 3.13 | 0.58 | 0 |
| tcp1 | iroh-permissive-patched | 5 | 6180 (5277–6473) | 183% | – | 541 | 1.28 / 1.61 | 0.00 | 0.20 | 3.10 | 0.50 | 0 |
| tcp4 | plain | 5 | 160789 (128716–175644) | 5126% | – | 4381 | – | 0.04 | 6.33 | 6.35 | 0.04 | 0 |
| tcp4 | wg | 5 | 3136 (3050–3548) | 100% | – | 175 | – | 5.01 | 0.60 | 5.61 | 1.79 | 20 |
| tcp4 | iroh-permissive | 5 | 4542 (3678–4766) | 145% | – | 2038 | 1.46 / 1.65 | 0.00 | 0.22 | 3.34 | 0.73 | 1 |
| tcp4 | iroh-default | 5 | 4664 (3538–4754) | 149% | – | 2078 | 1.45 / 1.63 | 0.00 | 0.21 | 3.30 | 0.71 | 0 |
| tcp4 | iroh-permissive-4conn | 5 | 5061 (4055–5601) | 161% | – | 2724 | 2.00 / 2.23 | 0.00 | 0.25 | 4.47 | 0.88 | 0 |
| tcp4 | iroh-permissive-4conn-patched | 5 | 7110 (4997–7350) | 227% | – | 6525 | 1.68 / 2.14 | 0.02 | 0.26 | 4.08 | 0.57 | 0 |
| tcp4 | iroh-permissive-patched | 5 | 6756 (5598–6917) | 215% | – | 13326 | 1.33 / 1.69 | 0.00 | 0.23 | 3.25 | 0.48 | 0 |
| udp | plain | 5 | 2000 (2000–2000) | 100% | 0.00 (0.00–0.00) | – | – | 0.00 | 0.68 | 0.68 | 0.34 | 0 |
| udp | wg | 5 | 2000 (1911–2005) | 100% | 0.00 (0.00–0.00) | – | – | 3.04 | 1.04 | 4.08 | 2.04 | 14 |
| udp | iroh-permissive | 5 | 2000 (1975–2000) | 100% | 0.00 (0.00–1.24) | – | 0.97 / 0.82 | 0.00 | 0.44 | 2.23 | 1.12 | 0 |
| udp | iroh-default | 5 | 1999 (1884–2000) | 100% | 0.05 (0.00–5.80) | – | 0.97 / 0.80 | 0.01 | 0.44 | 2.23 | 1.11 | 0 |
| udp | iroh-permissive-4conn | 5 | 1988 (1928–1999) | 99% | 0.59 (0.03–3.60) | – | 1.12 / 0.89 | 0.03 | 0.48 | 2.51 | 1.26 | 0 |
| udp | iroh-permissive-4conn-patched | 5 | 2000 (734–2000) | 100% | 0.00 (0.00–67.62) | – | 0.86 / 0.69 | 0.00 | 0.42 | 1.98 | 0.99 | 0 |
| udp | iroh-permissive-patched | 5 | 2000 (1582–2000) | 100% | 0.00 (0.00–23.69) | – | 0.83 / 0.69 | 0.00 | 0.44 | 1.94 | 0.97 | 0 |

### lan9000: veth, MTU 9000

| test | configuration | n | goodput, Mbit/s: median (min–max) | vs wg | UDP loss % | TCP retrans | CPU cores: carriage A / B | kernel threads | load gen. | total | cores per Gbit/s | CPU pressure % |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| tcp1 | plain | 5 | 57452 (39385–62236) | 393% | – | 0 | – | 0.00 | 1.54 | 1.55 | 0.03 | 0 |
| tcp1 | wg | 5 | 14601 (11620–16197) | 100% | – | 42 | – | 5.50 | 1.22 | 6.69 | 0.46 | 9 |
| tcp1 | iroh-permissive | 5 | 4480 (3960–4797) | 31% | – | 113 | 1.43 / 1.61 | 0.01 | 0.17 | 3.21 | 0.72 | 2 |
| tcp1 | iroh-default | 5 | 4422 (4192–4558) | 30% | – | 132 | 1.43 / 1.59 | 0.01 | 0.17 | 3.21 | 0.73 | 0 |
| tcp1 | iroh-permissive-4conn | 5 | 4247 (3707–4390) | 29% | – | 116 | 1.45 / 1.66 | 0.00 | 0.15 | 3.27 | 0.77 | 0 |
| tcp1 | iroh-permissive-4conn-patched | 5 | 9867 (6602–10105) | 68% | – | 298 | 1.24 / 1.66 | 0.00 | 0.26 | 3.17 | 0.32 | 0 |
| tcp1 | iroh-permissive-patched | 5 | 10323 (7748–10952) | 71% | – | 464 | 1.24 / 1.60 | 0.00 | 0.27 | 3.12 | 0.30 | 0 |
| tcp4 | plain | 5 | 155017 (151757–182070) | 948% | – | 1152 | – | 0.02 | 6.33 | 6.34 | 0.04 | 0 |
| tcp4 | wg | 5 | 16355 (14836–17784) | 100% | – | 634 | – | 7.41 | 1.45 | 8.88 | 0.54 | 18 |
| tcp4 | iroh-permissive | 5 | 4611 (4279–4733) | 28% | – | 2601 | 1.46 / 1.65 | 0.00 | 0.21 | 3.33 | 0.72 | 0 |
| tcp4 | iroh-default | 5 | 4716 (3756–4799) | 29% | – | 2274 | 1.45 / 1.63 | 0.01 | 0.22 | 3.31 | 0.70 | 0 |
| tcp4 | iroh-permissive-4conn | 5 | 4916 (4313–5623) | 30% | – | 3168 | 2.02 / 2.24 | 0.01 | 0.26 | 4.52 | 0.92 | 0 |
| tcp4 | iroh-permissive-4conn-patched | 5 | 8652 (6480–10412) | 53% | – | 832 | 1.66 / 1.84 | 0.02 | 0.42 | 3.94 | 0.46 | 1 |
| tcp4 | iroh-permissive-patched | 5 | 9686 (8035–10188) | 59% | – | 10065 | 1.26 / 1.61 | 0.00 | 0.35 | 3.23 | 0.33 | 0 |
| udp | plain | 5 | 2000 (1978–2000) | 100% | 0.00 (0.00–0.00) | – | – | 0.01 | 0.67 | 0.68 | 0.34 | 0 |
| udp | wg | 5 | 2000 (1957–2003) | 100% | 0.00 (0.00–0.00) | – | – | 3.20 | 1.09 | 4.29 | 2.14 | 13 |
| udp | iroh-permissive | 5 | 2000 (1995–2000) | 100% | 0.00 (0.00–0.23) | – | 0.98 / 0.80 | 0.00 | 0.42 | 2.19 | 1.10 | 0 |
| udp | iroh-default | 5 | 2000 (1999–2000) | 100% | 0.00 (0.00–0.03) | – | 0.97 / 0.79 | 0.00 | 0.42 | 2.19 | 1.09 | 0 |
| udp | iroh-permissive-4conn | 5 | 2000 (1504–2000) | 100% | 0.00 (0.00–24.79) | – | 1.09 / 0.84 | 0.00 | 0.45 | 2.39 | 1.20 | 0 |
| udp | iroh-permissive-4conn-patched | 5 | 1998 (1994–2000) | 100% | 0.09 (0.00–0.29) | – | 0.81 / 0.62 | 0.01 | 0.44 | 1.88 | 0.94 | 0 |
| udp | iroh-permissive-patched | 5 | 2000 (2000–2000) | 100% | 0.00 (0.00–0.00) | – | 0.73 / 0.59 | 0.00 | 0.42 | 1.74 | 0.87 | 0 |

### wan: 50 ms RTT, 0.5% loss each way, MTU 1500

| test | configuration | n | goodput, Mbit/s: median (min–max) | vs wg | UDP loss % | TCP retrans | CPU cores: carriage A / B | kernel threads | load gen. | total | cores per Gbit/s | CPU pressure % |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| tcp1 | plain | 5 | 4 (4–5) | 124% | – | 16 | – | 0.00 | 0.00 | 0.00 | 1.16 | 0 |
| tcp1 | wg | 5 | 3 (3–6) | 100% | – | 17 | – | 0.01 | 0.00 | 0.02 | 4.58 | 0 |
| tcp1 | iroh-permissive | 5 | 3 (3–4) | 96% | – | 17 | 0.01 / 0.01 | 0.01 | 0.00 | 0.04 | 13.46 | 3 |
| tcp1 | iroh-default | 5 | 3 (2–3) | 87% | – | 17 | 0.02 / 0.02 | 0.00 | 0.00 | 0.05 | 17.36 | 0 |
| tcp1 | iroh-permissive-4conn | 5 | 4 (3–6) | 128% | – | 18 | 0.02 / 0.02 | 0.00 | 0.00 | 0.05 | 10.50 | 0 |
| tcp1 | iroh-permissive-4conn-patched | 5 | 4 (3–4) | 104% | – | 17 | 0.01 / 0.01 | 0.00 | 0.00 | 0.03 | 8.01 | 0 |
| tcp1 | iroh-permissive-patched | 5 | 4 (3–5) | 117% | – | 17 | 0.01 / 0.01 | 0.02 | 0.00 | 0.05 | 12.02 | 0 |
| tcp1-bbr | plain | 5 | 665 (616–697) | 108% | – | 2949 | – | 0.00 | 0.03 | 0.03 | 0.04 | 0 |
| tcp1-bbr | wg | 5 | 614 (514–682) | 100% | – | 3102 | – | 0.73 | 0.03 | 0.76 | 1.24 | 1 |
| tcp1-bbr | iroh-permissive | 5 | 635 (582–675) | 103% | – | 3064 | 0.42 / 0.40 | 0.03 | 0.03 | 0.87 | 1.37 | 0 |
| tcp1-bbr | iroh-default | 5 | 3 (3–4) | 1% | – | 19 | 0.06 / 0.05 | 0.04 | 0.00 | 0.15 | 44.27 | 0 |
| tcp1-bbr | iroh-permissive-4conn | 5 | 648 (388–674) | 106% | – | 3142 | 0.35 / 0.34 | 0.00 | 0.02 | 0.71 | 1.10 | 0 |
| tcp1-bbr | iroh-permissive-4conn-patched | 5 | 660 (624–668) | 107% | – | 3052 | 0.27 / 0.30 | 0.00 | 0.02 | 0.60 | 0.91 | 0 |
| tcp1-bbr | iroh-permissive-patched | 5 | 656 (641–675) | 107% | – | 3023 | 0.28 / 0.30 | 0.00 | 0.02 | 0.60 | 0.92 | 0 |
| tcp4 | plain | 5 | 16 (15–19) | 107% | – | 65 | – | 0.00 | 0.00 | 0.01 | 0.44 | 0 |
| tcp4 | wg | 5 | 15 (12–15) | 100% | – | 65 | – | 0.05 | 0.01 | 0.05 | 3.66 | 0 |
| tcp4 | iroh-permissive | 5 | 15 (14–16) | 105% | – | 64 | 0.03 / 0.03 | 0.02 | 0.00 | 0.09 | 5.68 | 1 |
| tcp4 | iroh-default | 5 | 4 (4–5) | 26% | – | 15 | 0.08 / 0.09 | 0.02 | 0.01 | 0.20 | 52.24 | 1 |
| tcp4 | iroh-permissive-4conn | 5 | 14 (10–15) | 97% | – | 68 | 0.03 / 0.03 | 0.01 | 0.00 | 0.08 | 5.59 | 0 |
| tcp4 | iroh-permissive-4conn-patched | 5 | 15 (14–17) | 103% | – | 70 | 0.03 / 0.04 | 0.01 | 0.00 | 0.09 | 6.17 | 0 |
| tcp4 | iroh-permissive-patched | 5 | 15 (14–17) | 102% | – | 65 | 0.04 / 0.04 | 0.02 | 0.00 | 0.11 | 7.53 | 0 |
| tcp4-bbr | plain | 5 | 2592 (1574–2670) | 163% | – | 25900 | – | 0.01 | 0.10 | 0.11 | 0.04 | 0 |
| tcp4-bbr | wg | 5 | 1588 (917–1607) | 100% | – | 128743 | – | 1.70 | 0.08 | 1.78 | 1.12 | 4 |
| tcp4-bbr | iroh-permissive | 5 | 2204 (1284–2419) | 139% | – | 33897 | 1.11 / 1.09 | 0.01 | 0.09 | 2.34 | 1.06 | 0 |
| tcp4-bbr | iroh-default | 5 | 4 (3–4) | 0% | – | 16 | 0.05 / 0.04 | 0.06 | 0.01 | 0.15 | 43.82 | 0 |
| tcp4-bbr | iroh-permissive-4conn | 5 | 2421 (1600–2523) | 152% | – | 34711 | 1.39 / 1.42 | 0.02 | 0.09 | 2.94 | 1.21 | 1 |
| tcp4-bbr | iroh-permissive-4conn-patched | 5 | 2505 (2311–2596) | 158% | – | 18228 | 1.08 / 1.18 | 0.01 | 0.08 | 2.35 | 0.94 | 0 |
| tcp4-bbr | iroh-permissive-patched | 5 | 2439 (1741–2575) | 154% | – | 16359 | 0.92 / 0.97 | 0.01 | 0.08 | 1.97 | 0.81 | 0 |
| udp | plain | 5 | 498 (497–498) | 100% | 0.50 (0.49–0.53) | – | – | 0.02 | 0.18 | 0.23 | 0.46 | 0 |
| udp | wg | 5 | 497 (412–497) | 100% | 0.65 (0.51–17.54) | – | – | 1.38 | 0.43 | 1.81 | 3.64 | 8 |
| udp | iroh-permissive | 5 | 497 (0–497) | 100% | 0.51 (0.51–100.00) | – | 0.46 / 0.35 | 0.03 | 0.19 | 1.01 | 2.04 | 0 |
| udp | iroh-permissive-4conn | 5 | 0 (0–498) | 0% | 100.00 (0.50–100.00) | – | 0.16 / 0.00 | 0.01 | 0.17 | 0.41 | – | 1 |
| udp | iroh-permissive-4conn-patched | 5 | 498 (497–498) | 100% | 0.50 (0.47–0.51) | – | 0.45 / 0.34 | 0.00 | 0.17 | 0.96 | 1.94 | 0 |
| udp | iroh-permissive-patched | 5 | 497 (42–498) | 100% | 0.51 (0.48–91.62) | – | 0.45 / 0.35 | 0.00 | 0.18 | 1.01 | 2.03 | 0 |

`iroh-default` has no `wan` UDP row: in all 5 repetitions its measurement
failed (below). On `wan` the `iroh-*` UDP ranges reaching 0 are the path
MTU collapses described below; the medians are unaffected except for
`-4conn`, where it happened in 3 of 5 repetitions. Low CUBIC `wan` figures
(3-16 Mbit/s) are the loss-limited rate of the units' own TCP, the same
with no tunnel, and their CPU-per-Gbit/s ratios mean nothing.

## What limits the carriage

**One connection driver, one core.** noq does all of a connection's
protocol work in one task: assembling and encrypting every packet, the GSO
`sendmsg` calls, decrypting and processing every received packet and ACK.
In the LAN runs each carriage uses about 1.4-1.6 cores, of which iroh's
runtime threads (two workers) 1.15-1.25 and our TUN threads 0.1-0.3. The
profile of the 1-stream LAN run (`results/20261210T174343Z/profile-a.txt`, `-b.txt`)
puts 77% of the sending carriage's samples in the connection driver task
(of 1.41 cores: one core) and 62% of the receiving carriage's (of 1.61
cores: one core). Within the sender's driver, `drive_transmit` takes 68% of
samples: `poll_transmit` (packet assembly and AES-GCM; `_aesni_ctr32_ghash_6x`
alone 8%) 42%, `sendmsg` 24% (on veth this includes the receiving kernel's
UDP GRO and socket delivery). Segmentation, coalescing and checksums are
small: the `tun-tx` thread 0.17 cores, `tun-rx` 0.27, the checksum 2% of
samples. Four runtime workers instead of two change nothing (a trial run:
4.2 against 4.5 Gbit/s), and both controllers give the same LAN goodput.
The design's single connection per pair of hosts therefore caps a pair at
what one core can encrypt and send through noq: about 4.4-4.7 Gbit/s at
1434-byte datagrams on this CPU.

**Datagram size: iroh 1.6 caps it at 1472 bytes of UDP payload.** noq's
`EndpointConfig::max_udp_payload_size` defaults to 1472; iroh 1.6 builds
its `EndpointConfig` with that default (`iroh/src/socket.rs`) and has no
option to change it, and MTU discovery never exceeds what the peer
advertises. On the 9000-byte link the carriage still carries 1434-byte
packets while WireGuard carries 8940-byte ones, six times fewer packets for
the same bytes: 28-31% of WireGuard on `lan9000`. With the limit raised to
8972 (`-patched`), discovery reaches 8934-byte datagrams and one connection
carries 10.3 Gbit/s on one stream (71% of WireGuard).

**GSO batches of 10.** noq 1.6 sends at most 10 datagrams per `sendmsg`
(9.2 on average here). Filling each send to 64 KiB instead (44 datagrams of
1472 bytes; `-patched`) raises the same single connection from 4.4 to 6.2
Gbit/s on one LAN stream (+42%) and from 4.5 to 6.8 on four, while CPU per
Gbit/s falls from 0.74 to 0.50 cores. The 64 KiB cap matters: without it,
a 64-datagram send exceeds the GSO limit, fails with EMSGSIZE and noq-udp
drops it silently (a first try of the patch without the cap lost almost
everything), and stock noq would hit the same with ten jumbo datagrams if
the payload limit were raised alone.

**More connections help only as far as flows spread.** Four connections
with flows hashed onto them raise 4-stream goodput by 11% unpatched (4.5 to
5.1 Gbit/s) and 5% patched; in every run the four test flows landed on only
two or three of the four connections (one carried ~25 packets in 10 s). A
single flow always stays on one connection, so one connection driver bounds
it whatever the count.

**Queueing.** Through the carriage the units' TCP sees 2.3-4.3 ms of RTT on
LAN against 40-70 µs on the QUIC path: CUBIC fills the 2 MiB datagram send
buffer and the TUN queue until the oldest datagrams are dropped, which it
sees as loss (100-2000 retransmits per 10 s). WireGuard queues as much or
more (5-26 ms). This costs latency, not goodput; a send buffer sized to the
path rather than fixed at 2 MiB would cut it.

**A second controller in the reverse direction.** The receiving carriage
declares 3000-4000 of its own packets (the units' TCP ACKs) lost per 10 s
on LAN, though no socket or interface counter shows a drop: the saturated
sender acknowledges them later than noq's loss timer (1 ms or 9/8 RTT)
allows. With iroh's default CUBIC this pins the receiver's window at 2
packets (2944 bytes) for the whole run. At 50 µs RTT that still passes the
ACK stream; the permissive controller is not affected at all.

**On a lossy path the outer controller decides everything.** On `wan`,
the units' CUBIC is held by the 0.5% loss to about 4 Mbit/s per stream
(the Mathis bound, 1.22 x MSS / (RTT x sqrt(p)) = 4 Mbit/s at 1448 bytes,
50 ms and 0.5%) with no tunnel at all, and every configuration matches
`plain`. Units running BBR, which does not treat random loss as
congestion, get hundreds of Mbit/s per stream, and the permissive
controller passes that through: its window grows to tens of MB and the
units' RTT stays at the path's 51 ms. With iroh's default CUBIC
underneath, the sending carriage's window collapses to 15-34 KB (10-23
datagrams) at 50 ms, the units' packets queue behind it in the 2 MiB send
buffer (their RTT rises to 0.6-1.8 s), and goodput is 3-5 Mbit/s whatever
the units run: BBR's ~600 Mbit/s per stream becomes 3. At a fixed 500
Mbit/s of UDP the same window means the send buffer is always full and the
oldest datagram always dropped, so nothing else gets through: in every
repetition the client's control connection, which shares the tunnel, never
got a reply and the measurement failed (the table has no row for it). This
is the "second controller underneath" the design warns about, and why the
carriage needs a controller that does not back off on loss.

**Path MTU on a lossy path.** In 6 of the 20 `wan` UDP measurements of
the `iroh-permissive*` configurations (single and four connections,
patched or not), noq's black-hole detection took a burst of lost large
packets (the units' 500 Mbit/s of UDP starting at once, on a path already
dropping 0.5%) for a black hole and dropped one connection's path MTU to
the 1200-byte floor, so the carriage's `max_datagram_size` fell to 1162.
TCP is unaffected (the carriage splits its segments to fit), but the
units' 1400-byte datagrams carry DF and were answered with ICMP
fragmentation-needed instead (83 000-457 000 in 10 s), so those
measurements show 0-407 Mbit/s. That is the design's MTU rule working as
written; the trouble is the trigger and its length: noq waits a minute
(`black_hole_cooldown`) before searching upward again, so on a lossy
internet path a unit's UDP that ignores ICMP (most does) can lose every
datagram over 1162 bytes for a minute or more at a time. It never happened
on the LANs, or at the end of a TCP measurement. Kernel WireGuard has no
path MTU of its own to lose. The mesh should tune black-hole detection
(a higher threshold, a shorter cooldown) or keep a floor it has seen work.

**Kernel WireGuard on this host.** WireGuard spreads encryption and
decryption over kworkers on all 30 vCPUs: 4.9 cores for 3.4 Gbit/s at MTU
1500, 1.6 cores per Gbit/s against the carriage's 0.7. The host is a KVM
guest, where each cross-CPU wakeup this needs is a VM exit, and it was
shared with other work (CPU pressure 9-20% during WireGuard runs, 0-5%
during the carriage's, WireGuard's own spread-out work being part of it).
Its 1500-byte figures here are probably below what it does on bare metal,
which the hosts that run Firecracker are; at 9000 bytes, with six times
fewer packets, it reached 14.6-16.4 Gbit/s.

## The prototype

`src/` is one binary, `mesh-carriage`, with a subcommand per part.

`carriage` is one host's end of the data path the design describes:

- An iroh 1.6 endpoint (`default-features = false`, `features =
  ["tls-aws-lc-rs"]`, as cicada builds it; `cargo tree -i ring --target
  all` finds no ring, here or in `patched/`) with relays disabled, no
  address lookup, and one IP transport bound to the uplink address. One
  host connects to the other's EndpointId at an explicit address, so the
  only path is direct.
- MTU discovery searches up to the uplink MTU less 28 bytes. The carriage
  waits for it (up to 10 s) before it starts, and the run gives the TUN
  device and the units' links the resulting `max_datagram_size` as their
  MTU: 1434 bytes on every link, since iroh 1.6 never lets discovery pass
  1472 (see below).
- `arsmesh0` is a TUN device opened with `IFF_VNET_HDR` and `TUNSETOFFLOAD`
  `CSUM | TSO4 | TSO6 | USO4 | USO6` (USO needs Linux 6.2; it is on here).
- A `tun-tx` thread reads up to 64 packets per wakeup and segments TSO and
  USO super-packets into IPv4 packets no larger than the connection's
  current `max_datagram_size`: TCP at whatever size fits (rewriting IP
  length, ID and checksum and TCP sequence number, flags and checksum per
  segment), UDP at the sender's segment size. It answers a packet it cannot
  split with ICMP fragmentation-needed, drops anything that is not IPv4 or
  not addressed to the peer's block, and queues the batch with one
  `send_many_datagrams` call. When the 2 MiB datagram send buffer is full
  the oldest datagrams are dropped.
- A `tun-rx` thread takes up to 256 datagrams per `read_many_datagrams`,
  drops any whose source is outside the peer's block or destination
  outside its own, verifies each packet's checksum, and coalesces
  consecutive segments of a TCP or UDP flow (same addresses, ports, TOS, TTL
  and DF; for TCP the next sequence number, ACK or ACK|PSH only, and the
  same ack number, window and options) into one super-packet of at most 64
  segments and 64 KiB, written with a virtio header (`NEEDS_CSUM`,
  `GSO_TCPV4` or `GSO_UDP_L4`). Anything else is written as it came, in
  arrival order per flow. On LAN this writes ~25 segments per TUN write.
- UDP GSO and GRO on iroh's socket are noq-udp's: GRO is on (up to 64
  segments per read) and noq's connection driver sends up to 10 datagrams
  per GSO `sendmsg` and 20 per poll (`MAX_TRANSMIT_SEGMENTS` and
  `MAX_TRANSMIT_DATAGRAMS` in noq 1.6.0, constants).
- The permissive congestion controller (`src/cc.rs`, on noq-proto's
  `Controller` trait, which iroh re-exports): the window is the larger of 8
  MiB and 4 x the peak delivered rate x smoothed RTT, and never shrinks on
  loss; the pacing rate is the larger of 1 Gbit/s and 2 x the peak
  delivered rate over the last ten RTT-long samples, and noq paces with a
  token bucket at that rate. `--cc default` leaves iroh's default, noq's
  CUBIC (iroh 1.6 does not set one), with everything else the same.
- A stats file and, between SIGUSR1 and SIGUSR2, a CPU profile (pprof).

The other subcommands: `wire` (the WAN link, below); `server` and `client`,
standing in for iperf3, which is not installed (bulk TCP over 1 or 4
streams with the sender's congestion control chosen per socket, and
fixed-rate UDP sent with `sendmmsg` every millisecond and counted on
receipt; the client takes two marks over a control connection after the
warm-up and reports what the receiver counted between them, with the CPU
and counters of everything involved, as one JSON line); `wg-setup`
(configures kernel WireGuard over generic netlink, since wireguard-tools is
not installed either); `report` (the tables above).

Variants, each removing one limit of the design as specified:

- `-4conn`: four iroh connections between the same two endpoints, each
  inner flow (addresses, protocol, ports) hashed onto one, and four runtime
  workers. The design has one connection per pair of hosts.
- `-patched`: built (`patched/`, `prepare-patched.sh`) against copies of
  noq and noq-proto 1.6.0 with three changes: up to 64 datagrams per GSO
  send and 128 per poll; no GSO send over 65507 bytes of payload (stock
  1.6.0 does not cap it: ten 8972-byte datagrams would fail with EMSGSIZE,
  which noq-udp drops silently); and an endpoint maximum UDP payload of
  8972 bytes instead of noq's default 1472, which iroh 1.6 neither changes
  nor exposes.

## Method

`run.sh` does everything without root. It re-runs itself in `unshare --user
--map-root-user --net --pid --mount-proc` as init of the PID namespace, so
that whatever way it ends, even killed outright, every process it started
dies, and with them the network namespaces they hold. Per scenario it makes
four network namespaces:

```text
unit-a 10.77.1.2 -veth- host-a 10.77.1.1 | 192.168.50.1 =link= 192.168.50.2 | host-b 10.77.2.1 -veth- unit-b 10.77.2.2
```

- `lan`: the link is a veth pair, MTU 1500, no delay.
- `lan9000`: the same with MTU 9000.
- `wan`: the link is two TAP devices joined by `mesh-carriage wire`, which
  delays every frame 25 ms in each direction (50 ms RTT) and drops 0.5% in
  each direction, with a 100 000-frame queue. The brief asked for netem,
  but `sch_netem` is not loaded on this host and loading it (including the
  kernel's automatic module loading that `tc qdisc add ... netem` triggers
  from a user namespace) is a root decision nobody took; only the
  wireguard module was approved. The emulator needs no module and costs the
  same for every configuration (0.2-0.5 cores at these rates). Its queue
  is deep on purpose: netem's default 1000-packet limit alone would cap a
  50 ms path near 480 Mbit/s.

Each configuration carries 10.77.0.0/16 between the hosts its own way, and
the units' link MTU is set to what it carries:

- `plain`: routed as is (MTU 1500 or 9000), the topology's ceiling.
- `wg`: kernel WireGuard, `wg0` on each host, MTU link - 60 (1440, 8940).
- `iroh-*`: the prototype, MTU `max_datagram_size` (1434, or 8934 for
  `-patched` on `lan9000`).

Each repetition runs every configuration in turn, so that drift in the
host's load falls on all of them, and each configuration runs: TCP with 1
and 4 streams (CUBIC, the guests' default; on `wan` BBR too), and UDP at a
fixed rate (2 Gbit/s on the LANs, 500 Mbit/s on `wan`; 1372-byte payloads,
which fit every configuration's MTU). Each test has 2 s of warm-up and 10 s
measured. One more LAN run of `iroh-permissive`, 1 stream, is profiled.

On veth nothing limits throughput but the CPUs: the LAN figures are each
configuration's ceiling on this machine, and "cores per Gbit/s" is its
cost. A 1 or 10 Gbit/s NIC would cap every configuration whose ceiling is
above it at the line rate. veth also delivers in the sender's context, so
the sending side pays for the receiving kernel's work too; the per-side
carriage figures lean towards the sender, the totals do not.

## Environment

- Linux 6.12.121+deb13-amd64 (Debian 13), a KVM guest with 30 vCPUs of an
  AMD Ryzen 9 5950X, 41 GB RAM; `net.core.rmem_max` 16 MiB (iroh asks for 7
  MiB socket buffers and gets them).
- iroh 1.6.0, noq 1.6.0, noq-proto 1.6.0, noq-udp 1.6.0, aws-lc-rs 1.19.0
  (the versions cicada locks), rustc 1.100.1.
- The wireguard module was loaded by the operator for this run; sch_netem
  was not loaded and was not used.
- iperf3, wireguard-tools and perf are not installed; the prototype's own
  load generator, netlink configuration and pprof profiles stand in.
- The host was shared with other agents' Rust builds the whole time (load
  average 20-35 for much of the day; 7-12 during the final run's LAN
  phases, see `env.txt` and each result's `loadavg`). Trial runs under the
  heavier load gave 0.7-4 Gbit/s for the carriage and 1.2-3.5 for
  WireGuard on LAN, with both suffering. Repetitions are interleaved across
  configurations so that the load falls on all of them; the final run's
  ranges are tight enough that the medians' order does not depend on it.
  No CPU weight or priority was given to the benchmark: a higher cgroup
  weight would favour the carriage over WireGuard's kworkers, which stay
  in the root cgroup (`run.sh --cpu-weight` exists to try it).

## Reproducing

```sh
bench/mesh-carriage/run.sh --reps 5 --duration 10 --omit 2 \
    --scenarios 'lan lan9000 wan' \
    --configs 'plain wg iroh-permissive iroh-default iroh-permissive-4conn iroh-permissive-patched iroh-permissive-4conn-patched' \
    --profile
```

It builds the prototype (and, for `-patched` configurations, the patched
copies via `prepare-patched.sh`), needs `unshare`, `nsenter`, `ip`, `ping`
and `python3` (for `prepare-patched.sh`), and, for `wg`, the wireguard
module already loaded; without it `wg` is reported pending and skipped. It
writes `results/<timestamp>/`: `env.txt` (versions and load),
`results.jsonl`, `summary.md` (`mesh-carriage report results.jsonl`), the
profiles (`profile-a` sends, `profile-b` receives; `.txt`, and SVG flame
graphs and logs, which are not committed). Unit tests of segmentation, coalescing
and checksums: `cargo test --release`.
