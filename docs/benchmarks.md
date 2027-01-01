# Release benchmark — W6

Measured on 2027-01-01 on the development workstation (Windows 11, x86-64). Both servers ran on
`127.0.0.1` over the same live network, one after the other, against the same four domains. Rust
was built with `cargo build --release --locked --offline --workspace --bins` (rustc 1.101.0).

This is a single-host, small-N engineering snapshot, **not** a controlled network experiment. Cold
check latency is dominated by remote DNS/TLS/HTTP and varies widely; the Node oracle still runs
**seven** checks (including `who-holds`) while the Rust server runs the v1 **six**. Numbers below
are medians from three alternating Node/Rust server rounds, with min–max ranges shown so the noise
is visible.

## Reproduce

```bash
# 1. build the release binary
cargo build --release --locked --offline --workspace --bins

# 2. start the oracle (checkout of the Node service) and the Rust server on separate ports
PORT=18080 HOST=127.0.0.1 node src/server.mjs
PORT=18081 HOST=127.0.0.1 target/release/hoelee-check-server.exe

# 3. cold report (runs every check), warm-up, then cached report samples
for d in hoelee.com google.com sifumail.com expired.badssl.com; do
  curl -s -o /dev/null -w "$d cold %{time_total}s\n" "http://127.0.0.1:18081/check/report/$d?fresh=1"
  curl -s -o /dev/null -w "$d warmup %{time_total}s\n" "http://127.0.0.1:18081/check/report/$d"
  for i in 1 2 3 4 5; do
    curl -s -o /dev/null -w "$d warm-%{time_total}s\n" "http://127.0.0.1:18081/check/report/$d"
  done
done

# 4. peak working set of each server process (PowerShell)
#    (Get-Process -Id <pid>).PeakWorkingSet64
```

## Methodology

- **Rounds**: 3 independent server processes per implementation, alternating Node and Rust rounds.
- **Cold**: one `GET /check/report/<domain>?fresh=1` per domain per round (3 samples/domain);
  median and [min–max] in ms.
- **Warm**: after the cold request and one warm-up request, five cached `GET /check/report/<domain>`
  samples per domain per round (15 samples/domain); median and [min–max] in ms. Each request used a
  fresh Python `urllib` connection, so client/socket noise is included (ranges show it).
- **Peak working set**: Windows `(Get-Process -Id <pid>).PeakWorkingSet64` after each round's
  workload; median and [min–max] over the 3 processes.
- The earlier single-run snapshot was superseded by these 3-round medians.

## Binary size

| Binary | Size |
|---|---:|
| `target/release/hoelee-check-server.exe` | 5,623,296 B (5.4 MiB) |
| `target/release/hoelee-check.exe` | 3,619,328 B (3.5 MiB) |
| `target/debug/hoelee-check-server.exe` (for comparison) | 12,622,336 B (12.0 MiB) |

## Cold latency — `?fresh=1`, median [min–max] ms

| Domain | Node | Rust release |
|---|---:|---:|
| hoelee.com | 717.1 [696.3–1301.7] | 550.8 [522.9–603.2] |
| google.com | 922.8 [256.9–951.3] | 242.1 [233.9–283.8] |
| sifumail.com | 2560.6 [1930.4–3577.6] | 1998.8 [1758.7–2177.9] |
| expired.badssl.com | 3240.3 [2410.8–5881.9] | 4081.2 [3182.1–6232.0] |

Rust was faster in 3 of 4 median samples (hoelee.com, google.com, sifumail.com) and slower on
expired.badssl.com; ranges overlap heavily. Cold timings are network-bound and do **not** establish
a language-level speed advantage.

## Warm cached latency — median [min–max] ms

| Domain | Node | Rust release |
|---|---:|---:|
| hoelee.com | 2.7 [2.1–26.0] | 2.0 [1.6–15.5] |
| google.com | 2.9 [1.9–25.6] | 2.3 [1.8–26.4] |
| sifumail.com | 13.1 [1.7–24.2] | 1.9 [1.6–25.9] |
| expired.badssl.com | 13.5 [1.8–26.6] | 15.4 [1.6–16.7] |

Warm numbers are the cached report response, not outbound I/O; socket/client variance is visible in
the wide [min–max] ranges (similar minima near 1.6–2 ms on both sides).

## Peak working set — median [min–max]

| Server | PeakWorkingSet64 |
|---|---:|
| Node v24.18.1 oracle | 82,255,872 B (78.4 MiB) [81,911,808–82,288,640] |
| Rust 1.101.0 release server | 14,831,616 B (14.1 MiB) [14,807,040–14,979,072] |

The Rust release server's median peak working set is about **5.5× lower** than the Node oracle on
this Windows 11 single host (82.3 MB vs 14.8 MB). This is `PeakWorkingSet64`, not Linux RSS, and not
a long-running heap profile; the Node process runs seven checks versus Rust's six.
