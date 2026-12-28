"""Standard-library tests with deterministic mock procfs and cgroup v2 data."""

import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import main


SCRIPT = Path(__file__).with_name("main.py")


def write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def psi(some_total, full_total=0, avg=4.5):
    return (f"some avg10={avg} avg60=2.00 avg300=1.00 total={some_total}\n"
            f"full avg10=0.10 avg60=0.05 avg300=0.00 total={full_total}\n")


def stamp(snapshot, nanoseconds):
    """Make fixture observations exactly two seconds apart."""
    for key in ("monotonic_ns", "vmstat_ns", "cpu_ns"):
        snapshot[key] = nanoseconds
    snapshot["pressure_ns"] = dict.fromkeys(main.RESOURCES, nanoseconds)
    for group in snapshot["groups"].values():
        group["pressure_ns"] = dict.fromkeys(main.RESOURCES, nanoseconds)
        for key in ("cpu_ns", "cpu_local_ns", "io_ns", "memory_events_ns", "memory_events_local_ns"):
            group[key] = nanoseconds
    return snapshot


class FixtureTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.proc, self.cg = root / "proc", root / "cgroups"
        self.group = self.cg / ".worker"
        (self.proc / "self/ns").mkdir(parents=True)
        for name in main.NAMESPACES:
            (self.proc / "self/ns" / name).symlink_to(name + ":[100]")
        write(self.proc / "sys/kernel/random/boot_id", "boot-fixture")
        write(self.proc / "loadavg", "0.12 0.10 0.08 1/100 42")
        write(self.proc / "meminfo", "MemAvailable: 100000 kB\nHugePages_Total: 8\n")
        write(self.cg / "cgroup.controllers", "cpu memory io")
        self.group.mkdir()
        (self.cg / "worker").mkdir()

    def populate(self, second=False):
        for resource in main.RESOURCES:
            write(self.proc / "pressure" / resource,
                  psi(500000 if second else 100000, 120000 if second else 100000))
            write(self.group / (resource + ".pressure"),
                  psi(600000 if second else 200000, 120000 if second else 100000))
        write(self.proc / "stat", "cpu 120 0 60 540 30 15 15 15 0 0\n" if second else
              "cpu 100 0 50 500 20 10 10 5 0 0\n")
        write(self.proc / "vmstat", "pgfault 120\nnr_free_pages 200\n" if second else
              "pgfault 100\nnr_free_pages 100\n")
        write(self.group / "cpu.stat",
              "usage_usec 3000000\nnr_periods 20\nnr_throttled 7\nthrottled_usec 500000\n" if second else
              "usage_usec 1000000\nnr_periods 10\nnr_throttled 2\nthrottled_usec 100000\n")
        write(self.group / "cpu.stat.local", "throttled_usec 300000\n" if second else "throttled_usec 100000\n")
        write(self.group / "cpu.max", "200000 100000\n")
        write(self.group / "memory.current", "950\n" if second else "800\n")
        write(self.group / "memory.max", "1000\n")
        write(self.group / "memory.high", "max\n")
        write(self.group / "memory.stat", "anon 600\nfile 300\n")
        write(self.group / "memory.events", "oom 3\nhigh 7\n" if second else "oom 0\nhigh 4\n")
        write(self.group / "memory.events.local", "oom 1\nhigh 2\n" if second else "oom 0\nhigh 1\n")
        write(self.group / "io.stat", "8:0 rbytes=5000 wbytes=9000 rios=30 wios=14 dbytes=100 dios=1\n8:1 rbytes=1 rios=1\n"
              if second else "8:0 rbytes=1000 wbytes=1000 rios=10 wios=4 dbytes=0 dios=0\n")

    def snapshots(self):
        self.populate()
        old = stamp(main.collect(10, self.proc, self.cg), 1_000_000_000)
        self.populate(second=True)
        new = stamp(main.collect(10, self.proc, self.cg), 3_000_000_000)
        main.validate_snapshot(old)
        main.validate_snapshot(new)
        return old, new

    def test_collection_and_distinct_dot_names(self):
        old, _ = self.snapshots()
        self.assertIn("/", old["groups"])
        self.assertIn("/.worker", old["groups"])
        self.assertIn("/worker", old["groups"])
        self.assertNotEqual(old["groups"]["/.worker"]["identity"], old["groups"]["/worker"]["identity"])
        self.assertEqual(old["group_scan"]["visited"], 3)
        self.assertFalse(old["group_scan"]["truncated"])
        self.assertEqual(old["meminfo_kib"], {"MemAvailable": 100000})
        self.assertEqual(old["meminfo_counts"], {"HugePages_Total": 8})
        self.assertIsNone(old["groups"]["/worker"]["cpu"])
        self.assertIsNone(old["groups"]["/worker"]["io"])
        self.assertEqual(old["groups"]["/.worker"]["memory_high_bytes"], "max")

    def test_scan_limit(self):
        groups, scan = main.collect_groups(self.cg, 1)
        self.assertEqual(set(groups), {"/"})
        self.assertEqual(scan["visited"], 1)
        self.assertTrue(scan["truncated"])

    def test_missing_interfaces_are_not_zero(self):
        empty = main.collect(0, self.proc, self.cg)
        self.assertEqual(empty["pressure"], {"cpu": {}, "memory": {}, "io": {}})
        self.assertIsNone(empty["vmstat"])
        self.assertEqual(empty["cpu_ticks"], [])
        self.assertFalse(empty["group_scan"]["enabled"])

    def test_pressure_rates_and_cpu_accounting(self):
        old, new = self.snapshots()
        delta = main.compare(old, new)
        self.assertIsNone(delta["invalid_reason"])
        self.assertEqual(delta["seconds"], 2)
        self.assertEqual(delta["stall_pct"]["cpu.some"], 20.0)
        self.assertEqual(delta["stall_pct"]["memory.full"], 1.0)
        self.assertNotIn("cpu.full", delta["stall_pct"])
        self.assertEqual(delta["groups"]["/.worker"]["stall_pct"]["cpu.full"], 1.0)
        self.assertEqual(delta["cpu"], {"busy_pct": 40.0, "idle_pct": 40.0,
                                        "iowait_pct": 10.0, "steal_pct": 10.0})
        self.assertEqual(delta["vmstat_per_second"], {"pgfault": 10.0})

    def test_cgroup_cpu_memory_and_io(self):
        old, new = self.snapshots()
        d = main.compare(old, new)["groups"]["/.worker"]
        self.assertEqual(d["cpu_usage_cores"], 1)
        self.assertEqual(d["cpu_quota_cores"], 2)
        self.assertEqual(d["throttled_period_pct"], 50)
        self.assertEqual(d["throttled_usec_per_second"], 200000)
        self.assertEqual(d["local_throttled_usec_per_second"], 100000)
        self.assertEqual(d["memory_utilization_pct_of_local_max"], 95)
        self.assertEqual(d["memory_event_delta"]["oom"], 3)
        self.assertEqual(d["memory_event_local_delta"]["oom"], 1)
        self.assertTrue(d["memory_local_comparable"])
        self.assertEqual(d["io_per_device"]["8:0"], {
            "read_bytes_per_second": 2000, "write_bytes_per_second": 4000,
            "read_iops": 10, "write_iops": 5,
            "discard_bytes_per_second": 50, "discard_iops": 0.5,
        })
        self.assertNotIn("8:1", d["io_per_device"])

    def test_counter_resets_are_omitted(self):
        old, new = self.snapshots()
        new["pressure"]["cpu"]["some"]["total"] = 1
        new["pressure"]["io"]["some"]["total"] = 3_000_000
        new["groups"]["/.worker"]["io"]["8:0"]["rbytes"] = 1
        new["groups"]["/.worker"]["cpu"]["usage_usec"] = 1
        d = main.compare(old, new)
        self.assertNotIn("cpu.some", d["stall_pct"])
        self.assertEqual(d["omitted_pressure"]["cpu.some"], "counter decreased")
        self.assertNotIn("io.some", d["stall_pct"])
        self.assertIn("exceeds", d["omitted_pressure"]["io.some"])
        group = d["groups"]["/.worker"]
        self.assertIsNone(group["cpu_usage_cores"])
        self.assertNotIn("read_bytes_per_second", group["io_per_device"]["8:0"])

    def test_cross_boot_scope_and_time(self):
        old, new = self.snapshots()
        for key, value, reason in (
            ("boot_id", "other", "different or unknown boot"),
            ("scope", dict.fromkeys(main.NAMESPACES, None), "different or unknown namespace context"),
            ("monotonic_ns", old["monotonic_ns"], "non-positive observation interval"),
        ):
            with self.subTest(key=key):
                bad = copy.deepcopy(new)
                bad[key] = value
                result = main.compare(old, bad)
                self.assertEqual(result["invalid_reason"], reason)
                self.assertEqual(result["groups"], {})
                self.assertEqual(result["stall_pct"], {})

    def test_replaced_group_identity(self):
        old, new = self.snapshots()
        new["groups"]["/.worker"]["identity"]["inode"] += 1
        result = main.compare(old, new)
        self.assertEqual(result["group_matching"]["replaced"], 1)
        self.assertNotIn("/.worker", result["groups"])

    def test_memory_limit_special_cases(self):
        old, _ = self.snapshots()
        group = old["groups"]["/.worker"]
        group["memory_max_bytes"] = "max"
        self.assertIsNone(main.memory_ratio(group))
        group["memory_max_bytes"] = 0
        self.assertIsNone(main.memory_ratio(group))
        group["cpu_max"] = {"quota_usec": "max", "period_usec": 100000}
        self.assertIsNone(main.quota_cores(group))

    def test_findings_use_local_memory_events(self):
        old, new = self.snapshots()
        signals = main.findings(new, main.compare(old, new), 10)
        self.assertIn("/.worker: memory.events.local oom +1", signals)
        self.assertNotIn("/.worker: memory.events (possibly hierarchical) oom +3", signals)
        self.assertTrue(any("95.0%" in s for s in signals))
        self.assertTrue(any("throttled periods +5" in s for s in signals))

    def test_render_and_json(self):
        old, new = self.snapshots()
        d = main.compare(old, new)
        text = main.render(new, d, 10)
        self.assertIn("/.worker", text)
        self.assertIn("I/O 8:0", text)
        self.assertIn("throttled periods 50.00%", text)
        json.dumps({"snapshot": new, "delta": d}, allow_nan=False)

    def test_snapshot_round_trip(self):
        old, _ = self.snapshots()
        path = Path(self.temp.name) / "snapshot.json"
        main.save(path, old)
        self.assertEqual(main.load(path), old)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_reject_malformed_snapshot(self):
        old, _ = self.snapshots()
        for key, value in (("schema", 1), ("pressure", []), ("cpu_ticks", [1]),
                           ("monotonic_ns", -1), ("vmstat", {"pgfault": True}),
                           ("collection_ms", float("nan"))):
            with self.subTest(key=key):
                broken = copy.deepcopy(old)
                broken[key] = value
                with self.assertRaises(ValueError):
                    main.validate_snapshot(broken)
        bad = copy.deepcopy(old)
        bad["groups"]["/.worker"]["io"]["8:0"]["rbytes"] = "invalid"
        with self.assertRaises(ValueError):
            main.validate_snapshot(bad)

    def test_load_rejects_nonregular_files(self):
        path = Path(self.temp.name) / "fifo"
        os.mkfifo(path)
        with self.assertRaises(ValueError):
            main.load(path)
        with self.assertRaises(ValueError):
            main.load(path.parent)

    def test_load_schema_one_duplicate_and_nonfinite(self):
        path = Path(self.temp.name) / "bad.json"
        for text in ('{"schema": 1}', '{"schema":2,"schema":2}', '{"schema":NaN}'):
            with self.subTest(text=text):
                path.write_text(text)
                with self.assertRaises(ValueError):
                    main.load(path)


class ParserTests(unittest.TestCase):
    def test_invalid_psi_rows(self):
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory) / "pressure"
            for bad in (
                "some avg10=101 avg60=2 avg300=1 total=10",
                "some avg10=nan avg60=2 avg300=1 total=10",
                "some avg10=0 avg60=2 avg300=1 total=-1",
                "some avg10=0 avg60=2 total=10",
            ):
                p.write_text(bad)
                self.assertEqual(main.pressure(p), {})

    def test_cpu_and_io_parsers(self):
        self.assertEqual(main.cpu_limit("max 100000"), {"quota_usec": "max", "period_usec": 100000})
        self.assertIsNone(main.cpu_limit("1000 0"))
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory) / "io.stat"
            p.write_text("8:0 rbytes=50 wbytes=-1 rios=3 unknown=2\nwrong rbytes=10\n")
            self.assertEqual(main.io_counters(p), {"8:0": {"rbytes": 50, "rios": 3}})

    def test_zero_and_reset_tick_deltas(self):
        self.assertEqual(main.cpu_percentages([0] * 8, [0] * 8), {})
        self.assertEqual(main.cpu_percentages([10] * 8, [9] * 8), {})


class CLITests(unittest.TestCase):
    def cli(self, *args):
        return subprocess.run([sys.executable, str(SCRIPT), *map(str, args)],
                              capture_output=True, text=True, timeout=15)

    def test_scan(self):
        result = self.cli("scan", "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        main.validate_snapshot(json.loads(result.stdout))

    def test_dashboard_ndjson(self):
        result = self.cli("dashboard", "--interval", 0.02, "--count", 2, "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        frames = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual(len(frames), 2)
        self.assertIn("delta", frames[0])

    def test_snapshot_compare(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "snapshot.json"
            result = self.cli("snapshot", path)
            self.assertEqual(result.returncode, 0, result.stderr)
            loaded = main.load(path)
            result = self.cli("compare", path)
            delta = json.loads(result.stdout)
            if not loaded["boot_id"] or not all(loaded["scope"][k] for k in ("pid", "mnt")):
                self.assertEqual(result.returncode, 1)
                self.assertIsNotNone(delta["invalid_reason"])
            else:
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIsNone(delta["invalid_reason"])
            result = self.cli("compare", path, "--text")
            self.assertIn("SENTIENCE", result.stdout)

    def test_invalid_arguments(self):
        for args in (("--cgroups", 10001), ("--threshold", 101), ("--interval", "nan"),
                     ("--top", 101), ("snapshot",)):
            with self.subTest(args=args):
                self.assertEqual(self.cli(*args).returncode, 2)


if __name__ == "__main__":
    unittest.main()
