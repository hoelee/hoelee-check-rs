# Release benchmark — W6

Measured on 2027-01-01 on the development workstation (Windows 11, x86-64). Both servers ran on
`127.0.0.1` over the same live network, one after the other, against the same four domains. Rust
was built with `cargo build --release --locked --offline --workspace --bins` (rustc 1.101.0).

This is an engineering snapshot, not a controlled network experiment: cold-check latency is
dominated by the remote sites and DNS, and the Node oracle runs **seven** checks (it still includes
`who-holds`) while the Rust server runs the v1 **six**. Treat the medians below as evidence of
memory footprint and cached-response speed, and as a sanity check on check latency.

## Reproduce

```bash
# 1. build the release binary
cargo build --release --locked --offline --workspace --bins

# 2. start the oracle (checkout of the Node service) and the Rust server on separate ports
PORT=18080 HOST=127.0.0.1 node src/server.mjs
PORT=18081 HOST=127.0.0.1 target/release/hoelee-check-server.exe

# 3. cold report (runs every check), then warm report (served from the report cache)
for d in hoelee.com google.com sifumail.com expired.badssl.com; do
  curl -s -o /dev/null -w "$d cold %{time_total}s\n" "http://127.0.0.1:18081/check/report/$d?fresh=1"
  curl -s -o /dev/null -w "$d warm %{time_total}s\n" "http://127.0.0.1:18081/check/report/$d"
done

# 4. peak working set of each server process (PowerShell)
#    (Get-Process -Id <pid>).PeakWorkingSet64
```

## Binary size

| Binary | Size |
|---|---:|
| `target/release/hoelee-check-server.exe` | 5,623,296 B (5.4 MiB) |
| `target/release/hoelee-check.exe` | 3,619,328 B (3.5 MiB) |
| `target/debug/hoelee-check-server.exe` (W5 comparison) | 12,622,336 B (12.0 MiB) |

## Latency and memory

Cold = `GET /check/report/<domain>?fresh=1` (one request per domain, single run).
Warm = the same report immediately afterwards, served from cache.

| Domain | Node cold (ms) | Rust release cold (ms) | Node warm (ms) | Rust release warm (ms) |
|---|---:|---:|---:|---:|
| hoelee.com | 398.7 | 435.1 | 26.1 | 1.9 |
| google.com | 285.7 | 247.5 | 13.4 | 2.3 |
| sifumail.com | 3479.7 | 1813.0 | 2.2 | 1.7 |
| expired.badssl.com | 7959.0 | 4348.9 | 2.4 | 1.7 |

| Server | Peak working set (PeakWorkingSet64) |
|---|---:|
| Node v24.18.1 oracle | 81,768,448 B (78.0 MiB) |
| Rust 1.101.0 release server | 17,330,176 B (16.5 MiB) |

The Rust release server holds roughly **4.7× less peak working set (PeakWorkingSet64)** than the Node oracle on this run,
and cached reports answer in ~2 ms instead of ~2–26 ms. Cold latency is network-bound and noisy:
Rust was faster on three of four domains; `hoelee.com` was slightly slower in this single run.
