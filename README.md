# Sentience

Linux resource pressure intelligence, v0.1.0. GPL-3.0-or-later.

Python 3.9+; standard library only. Linux with PSI enabled. No root required for readable interfaces. No system configuration changes.

```bash
python3 main.py
python3 main.py sample --interval 5
python3 main.py dashboard --interval 2 --cgroups 100
python3 main.py scan --json
python3 main.py snapshot baseline.json --cgroups 100
python3 main.py compare baseline.json --cgroups 100
```

PSI `some` measures time when at least one task is stalled; `full` measures time when all non-idle tasks are stalled. System CPU full is not meaningful and is omitted from the terminal. Rolling averages are percentages; interval stall percentages derive from microsecond counter differences and monotonic elapsed time. Sampling is not atomic; short intervals and collection overhead can introduce error. Counter decreases and cross-boot deltas are excluded. Cgroup inode matching is best effort. Cgroup traversal is bounded, not exhaustive; parent and child values overlap and must not be summed. Memory event counters can be hierarchical. VM counters are events or pages per second depending on the kernel field, not bytes. Concurrent pressure is not proof of causality. Thresholds are heuristic. Guest PSI cannot directly measure host contention. Missing interfaces are not zero pressure. Snapshots contain boot identifiers and cgroup paths; review before sharing. Snapshot writes replace the named destination atomically. Dashboard JSON is newline-delimited. Ctrl-C stops monitoring.
