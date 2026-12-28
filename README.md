# Sentience

Linux resource pressure intelligence, version 1.0.0.
A read-only terminal diagnostic tool for PSI, system resource counters and
cgroup v2 telemetry. Licensed under GPL-3.0-or-later.

## Requirements

- Python 3.9 or newer (standard library only).
- Linux. PSI-capable kernel and readable `/proc/pressure` for pressure reports.
- A readable unified cgroup v2 hierarchy at `/sys/fs/cgroup` for cgroup reports.

No root privileges, third-party packages, network access or changes to
kernel/controller configuration are required. If a metric is not exposed
or readable, it is unavailable rather than treated as zero.

## Usage

```bash
python3 main.py
python3 main.py scan --cgroups 100
python3 main.py sample --interval 5 --cgroups 100
python3 main.py dashboard --interval 2 --cgroups 100
python3 main.py dashboard --interval 2 --cgroups 100 --top 10
python3 main.py scan --json --cgroups 100
python3 main.py snapshot baseline.json --cgroups 100
python3 main.py compare baseline.json --cgroups 100 --text
python3 main.py snapshot later.json --cgroups 100
python3 main.py compare baseline.json later.json
python3 main.py --version
```

| Command | Behavior |
| --- | --- |
| `scan` | One instantaneous report (default). |
| `sample` | Two observations separated by the sampling interval. |
| `dashboard` | Continuously refreshed terminal or newline-delimited JSON report. |
| `snapshot FILE` | Save an atomic JSON baseline. |
| `compare OLD [NEW]` | Compare two snapshots, or a snapshot and a live observation. |

### Options

| Option | Default | Description |
| --- | --- | --- |
| `--interval SECONDS` | 2 | Interval between collections (positive, at most 3600 seconds). |
| `--count N` | 0 | Dashboard frame count; zero runs until interrupted. |
| `--cgroups LIMIT` | 0 | Maximum cgroup directories visited (0–10000); zero disables cgroup traversal. |
| `--top N` | 15 | Groups shown in terminal, ordered by largest current some PSI avg10 (0–100). |
| `--threshold PERCENT` | 10 | Heuristic PSI alert threshold (positive, at most 100). |
| `--json` | — | Structured output; sample and dashboard use one JSON object per line. |
| `--text` | — | Force human-readable output; compare otherwise defaults to JSON. |

Ctrl-C stops the dashboard with exit status 130. Incompatible snapshot
comparisons or invalid snapshots return 1, invalid arguments return 2.
Ordinary missing kernel metrics are reported as unavailable and do not by
themselves cause a failed scan.

## Metrics

### System-wide PSI and resource context

- CPU, memory and I/O `some` and `full` rolling averages (10, 60 and 300 seconds).
- Interval PSI percentages derived from cumulative microsecond differences.
- Aggregate CPU tick breakdown: busy time, idle, I/O wait and steal.
- Memory quantity fields in KiB and separate unitless `/proc/meminfo` counts.
- A selected set of cumulative VM-event rates (pages or events per second,
  according to the particular kernel counter).
- Load average, boot ID, namespace identifiers and collection duration.

System CPU `full` is a compatibility placeholder, not a meaningful pressure
metric. Its raw row may be present in JSON, but it is excluded from human
output, threshold findings and rate calculations. Cgroup CPU `full` is
retained.

CPU busy time excludes idle, I/O wait and steal. Guest accounting is not
added again because it is included in user/nice ticks. Decreasing
per-counter values are not interpreted as negative rates.

### Cgroup v2

- Per-resource PSI and interval stall percentages.
- CPU quota in equivalent cores, usage in average cores during the interval,
  throttled-period percentage and cumulative throttling time rates.
- `cpu.stat.local` throttling time rates where the kernel exposes them.
- Current memory bytes, local `memory.max`, local `memory.high`, and memory
  as a percentage of the group's own finite limit.
- Hierarchical and local memory-event deltas separately.
- Per-device read/write/discard throughput in bytes/s and IO operations/s,
  derived from comparable `io.stat` counters.

A quota of `max` means unlimited **at the current cgroup level**, not that
ancestors impose no limit. The reported memory utilization is the ratio
against the group's own finite `memory.max`; inherited limits are not
calculated. CPU usage in cores can exceed one. Throttling time in
microseconds per second is a cumulative accounting rate, not a percentage
of wall time, and can exceed one million for multi-CPU workloads.

Device numbers are Linux major:minor identifiers. A newly seen device or
reset counter has no valid interval rate until a comparable later sample.

## Snapshots and comparison reliability

Version 1.0.0 uses **snapshot schema 2**. Capture fresh baselines after
upgrading from 0.1.0; schema 1 files are explicitly rejected because they
lack the namespace context and stronger group identity needed for safe
comparison.

A valid comparison requires the same known boot identifier, matching
PID/mount namespace context (and cgroup/time namespace identifiers when
available), and forward monotonic time. Group identity matching additionally
requires the same relative path, device and inode. Identity matching is
best effort; namespace, inode and device numbers can be reused.

Each counter family is timestamped around its read. Samples are not atomic.
Reset counters, non-positive intervals and PSI interval values above 100%
are excluded rather than silently clamped or converted into real pressure.
The omitted PSI fields carry a reason in the JSON comparison. Missing
interfaces, newly appearing counters and incomplete group coverage are also
not interpreted as zero.

Cgroup traversal is bounded and deterministic; coverage reports visited,
collected, truncated, race and traversal error counts. A missing group in a
comparison might mean it was outside the scan limit, not that it was
deleted. Parent/child group counters overlap and must not be summed.
Local memory-event counters are preferred for findings when available;
hierarchical ones may otherwise describe descendant activity.

Snapshot files are validated before comparison and capped at 64 MiB.
Writes atomically replace the supplied destination. Snapshots expose boot
and namespace identifiers and cgroup paths; review before sharing.

### Signals

Signals are heuristic observations, not health verdicts. The PSI threshold
is configurable; memory use at 90% or more of the local hard limit and new
memory events or throttled periods are reported as additional context.
Concurrent pressure does not prove causation. Guest metrics do not directly
measure hypervisor contention.

## Tests

```bash
python3 -m unittest -v
```

Tests include synthetic procfs/cgroup fixtures, exact interval calculations,
CPU throttling, memory and I/O accounting, reset detection, distinct
dot-prefixed cgroup names, coverage limits, invalid snapshots, namespace
separation, atomic snapshot round trips and live CLI smoke tests.

Validated with Python 3.12 on x86-64 Linux. The release environment did not
expose live system PSI or a unified cgroup v2 hierarchy, so these metrics
were verified with filesystem fixtures; live Fedora validation is still
needed.

## References

- [Linux kernel PSI documentation](https://docs.kernel.org/accounting/psi.html)
- [Linux kernel cgroup v2 documentation](https://docs.kernel.org/admin-guide/cgroup-v2.html)

## License

GNU General Public License, version 3 or later. See [LICENSE](LICENSE).
