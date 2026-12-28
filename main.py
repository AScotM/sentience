#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Sentience: read-only Linux resource pressure and cgroup intelligence."""

import argparse
from collections import deque
import datetime as dt
import json
import math
import os
from pathlib import Path
import stat
import sys
import tempfile
import time

VERSION = "1.0.0"
SCHEMA = 2
PROC = Path("/proc")
CGROUP = Path("/sys/fs/cgroup")
RESOURCES = ("cpu", "memory", "io")
NAMESPACES = ("pid", "mnt", "cgroup", "time")
MAX_GROUPS = 10000
MAX_SNAPSHOT_BYTES = 64 * 1024 * 1024
MAX_COUNTER = (1 << 64) - 1
IO_FIELDS = {
    "rbytes": "read_bytes_per_second", "wbytes": "write_bytes_per_second",
    "rios": "read_iops", "wios": "write_iops",
    "dbytes": "discard_bytes_per_second", "dios": "discard_iops",
}
# Only known cumulative /proc/vmstat counters are used for rates.
VM_EVENTS = (
    "pgfault", "pgmajfault", "pgpgin", "pgpgout", "pswpin", "pswpout",
    "pgscan_kswapd", "pgscan_direct", "pgscan_khugepaged",
    "pgsteal_kswapd", "pgsteal_direct", "pgsteal_khugepaged",
    "pgactivate", "pgdeactivate", "pgrefill", "oom_kill",
    "compact_stall", "compact_success", "compact_fail",
    "workingset_refault_anon", "workingset_refault_file",
)


def read(path):
    try:
        return path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        return None


def uint(value):
    """Parse a nonnegative kernel counter without accepting overflow."""
    try:
        number = int(value)
    except (ValueError, TypeError):
        return None
    return number if 0 <= number <= MAX_COUNTER else None


def is_uint(value):
    return type(value) is int and 0 <= value <= MAX_COUNTER


def scalar(text, unlimited=False):
    if unlimited and text == "max":
        return "max"
    return uint(text)


def pressure(path):
    """Missing or malformed PSI rows stay unavailable, never zero."""
    result = {}
    for line in (read(path) or "").splitlines():
        fields = line.split()
        if not fields or fields[0] not in ("some", "full"):
            continue
        try:
            values = dict(item.split("=", 1) for item in fields[1:])
            row = {key: float(values[key]) for key in ("avg10", "avg60", "avg300")}
            total = uint(values["total"])
            if total is not None and all(math.isfinite(v) and 0 <= v <= 100 for v in row.values()):
                row["total"] = total
                result[fields[0]] = row
        except (ValueError, KeyError):
            continue
    return result


def counters(path):
    text = read(path)
    if text is None:
        return None
    result = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) == 2:
            value = uint(fields[1])
            if value is not None:
                result[fields[0]] = value
    return result


def memory_info(path):
    kib, counts = {}, {}
    for line in (read(path) or "").splitlines():
        name, sep, body = line.partition(":")
        fields = body.split()
        if not sep or not fields:
            continue
        value = uint(fields[0])
        if value is None:
            continue
        if len(fields) == 2 and fields[1] == "kB":
            kib[name] = value
        elif len(fields) == 1:
            counts[name] = value
    return kib, counts


def cpu_ticks(path):
    lines = (read(path) or "").splitlines()
    if not lines or not lines[0].startswith("cpu "):
        return []
    values = [uint(x) for x in lines[0].split()[1:9]]
    return values if len(values) == 8 and all(v is not None for v in values) else []


def cpu_limit(text):
    if text is None:
        return None
    fields = text.split()
    if len(fields) != 2:
        return None
    quota, period = scalar(fields[0], unlimited=True), uint(fields[1])
    if quota is None or not period or quota == 0:
        return None
    return {"quota_usec": quota, "period_usec": period}


def device_id(text):
    fields = text.split(":")
    return len(fields) == 2 and all(f.isascii() and f.isdecimal() for f in fields)


def io_counters(path):
    text = read(path)
    if text is None:
        return None
    devices = {}
    for line in text.splitlines():
        fields = line.split()
        if not fields or not device_id(fields[0]):
            continue
        values = {}
        for field in fields[1:]:
            key, sep, value = field.partition("=")
            count = uint(value)
            if sep and key in IO_FIELDS and count is not None:
                values[key] = count
        if values:
            devices[fields[0]] = values
    return devices


def timed(function, *args):
    before = time.monotonic_ns()
    result = function(*args)
    after = time.monotonic_ns()
    return result, (before + after) // 2


def namespace_context(proc):
    context = {}
    for name in NAMESPACES:
        try:
            context[name] = os.readlink(proc / "self" / "ns" / name)
        except OSError:
            context[name] = None
    return context


def identity(path):
    try:
        value = path.lstat()
        if stat.S_ISDIR(value.st_mode):
            return {"device": value.st_dev, "inode": value.st_ino}
    except OSError:
        pass
    return None


def collect_group(path):
    before = time.monotonic_ns()
    initial = identity(path)
    if initial is None:
        return None
    psi, psi_ns = {}, {}
    for resource in RESOURCES:
        psi[resource], psi_ns[resource] = timed(pressure, path / (resource + ".pressure"))
    cpu, cpu_ns = timed(counters, path / "cpu.stat")
    cpu_local, cpu_local_ns = timed(counters, path / "cpu.stat.local")
    devices, io_ns = timed(io_counters, path / "io.stat")
    events, events_ns = timed(counters, path / "memory.events")
    events_local, events_local_ns = timed(counters, path / "memory.events.local")
    group = {
        "identity": initial,
        "pressure": psi, "pressure_ns": psi_ns,
        "cpu": cpu, "cpu_ns": cpu_ns,
        "cpu_local": cpu_local, "cpu_local_ns": cpu_local_ns,
        "cpu_max": cpu_limit(read(path / "cpu.max")),
        "memory_current_bytes": scalar(read(path / "memory.current")),
        "memory_max_bytes": scalar(read(path / "memory.max"), unlimited=True),
        "memory_high_bytes": scalar(read(path / "memory.high"), unlimited=True),
        "memory_events": events, "memory_events_ns": events_ns,
        "memory_events_local": events_local, "memory_events_local_ns": events_local_ns,
        "memory_stat": counters(path / "memory.stat"),
        "io": devices, "io_ns": io_ns,
    }
    # If the directory disappeared or was replaced during collection, ignore it.
    if identity(path) != initial:
        return None
    group["collection_ms"] = (time.monotonic_ns() - before) / 1e6
    return group


def group_name(path, root):
    relative = path.relative_to(root)
    return "/" if relative == Path(".") else "/" + relative.as_posix()


def collect_groups(root, limit):
    groups = {}
    coverage = {
        "enabled": bool(limit), "cgroup_v2_available": (root / "cgroup.controllers").is_file(),
        "limit": limit, "visited": 0, "collected": 0,
        "truncated": False, "raced_or_unreadable": 0, "walk_errors": 0,
    }
    if not limit or not coverage["cgroup_v2_available"]:
        return groups, coverage

    def on_error(_):
        coverage["walk_errors"] += 1

    for directory, dirs, _ in os.walk(root, followlinks=False, onerror=on_error):
        if coverage["visited"] >= limit:
            coverage["truncated"] = True
            break
        dirs.sort()
        coverage["visited"] += 1
        path = Path(directory)
        group = collect_group(path)
        if group is None:
            coverage["raced_or_unreadable"] += 1
            continue
        groups[group_name(path, root)] = group
    coverage["collected"] = len(groups)
    return groups, coverage


def collect(limit=0, proc=PROC, cgroup=CGROUP):
    start = time.monotonic_ns()
    psi, psi_ns = {}, {}
    for resource in RESOURCES:
        psi[resource], psi_ns[resource] = timed(pressure, proc / "pressure" / resource)
    vm, vm_ns = timed(counters, proc / "vmstat")
    ticks, cpu_ns = timed(cpu_ticks, proc / "stat")
    mem, counts = memory_info(proc / "meminfo")
    groups, coverage = collect_groups(cgroup, limit)
    return {
        "schema": SCHEMA, "version": VERSION,
        "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(),
        "boot_id": read(proc / "sys/kernel/random/boot_id"),
        "scope": namespace_context(proc),
        "kernel": os.uname().release, "monotonic_ns": start,
        "collection_ms": (time.monotonic_ns() - start) / 1e6,
        "pressure": psi, "pressure_ns": psi_ns,
        "vmstat": vm, "vmstat_ns": vm_ns,
        "meminfo_kib": mem, "meminfo_counts": counts,
        "cpu_ticks": ticks, "cpu_ns": cpu_ns,
        "loadavg": read(proc / "loadavg"),
        "groups": groups, "group_scan": coverage,
    }


def elapsed(old_ns, new_ns):
    return (new_ns - old_ns) / 1e9 if new_ns > old_ns else None


def differences(old, new):
    if old is None or new is None:
        return {}
    return {key: value - old[key] for key, value in new.items()
            if key in old and is_uint(value) and is_uint(old[key]) and value >= old[key]}


def pressure_delta(old, new, old_ns, new_ns, system=False):
    result, omitted = {}, {}
    for resource, modes in new.items():
        seconds = elapsed(old_ns[resource], new_ns[resource])
        for mode, row in modes.items():
            key = resource + "." + mode
            if system and key == "cpu.full":
                continue
            previous = old.get(resource, {}).get(mode)
            if previous is None:
                omitted[key] = "no previous sample"
            elif seconds is None:
                omitted[key] = "non-positive sample interval"
            elif row["total"] < previous["total"]:
                omitted[key] = "counter decreased"
            else:
                value = (row["total"] - previous["total"]) / (seconds * 10000)
                if value > 100:
                    # PSI is a fraction of wall time; asynchronous samples can
                    # occasionally give implausible interval estimates.
                    omitted[key] = "interval estimate exceeds 100 percent"
                else:
                    result[key] = value
    return result, omitted


def rates(old, new, old_ns, new_ns):
    seconds = elapsed(old_ns, new_ns)
    return ({key: value / seconds for key, value in differences(old, new).items()}
            if seconds is not None else {})


def cpu_percentages(old, new):
    if len(old) != 8 or len(new) != 8:
        return {}
    ticks = [b - a for a, b in zip(old, new)]
    total = sum(ticks)
    if min(ticks) < 0 or total <= 0:
        return {}
    # Guest time is already counted inside user/nice. Steal is not busy time.
    return {
        "busy_pct": 100 * (total - ticks[3] - ticks[4] - ticks[7]) / total,
        "idle_pct": 100 * ticks[3] / total,
        "iowait_pct": 100 * ticks[4] / total,
        "steal_pct": 100 * ticks[7] / total,
    }


def memory_ratio(group):
    current, maximum = group["memory_current_bytes"], group["memory_max_bytes"]
    return 100 * current / maximum if is_uint(current) and is_uint(maximum) and maximum else None


def quota_cores(group):
    limit = group["cpu_max"]
    if limit is None or limit["quota_usec"] == "max":
        return None
    return limit["quota_usec"] / limit["period_usec"]


def group_delta(old, new):
    psi, omitted = pressure_delta(old["pressure"], new["pressure"],
                                  old["pressure_ns"], new["pressure_ns"])
    cpu = rates(old["cpu"], new["cpu"], old["cpu_ns"], new["cpu_ns"])
    cpu_changes = differences(old["cpu"], new["cpu"])
    local_cpu = rates(old["cpu_local"], new["cpu_local"],
                      old["cpu_local_ns"], new["cpu_local_ns"])
    usage = cpu.get("usage_usec")
    periods, throttled = cpu_changes.get("nr_periods"), cpu_changes.get("nr_throttled")
    ratio = (100 * throttled / periods if periods and throttled is not None
             and throttled <= periods else None)
    if elapsed(old["cpu_ns"], new["cpu_ns"]) is None:
        ratio = None
        cpu_changes = {}
    devices = {}
    if old["io"] is not None and new["io"] is not None:
        for device, values in new["io"].items():
            if device not in old["io"]:
                continue
            result = rates(old["io"][device], values, old["io_ns"], new["io_ns"])
            if result:
                devices[device] = {IO_FIELDS[key]: value for key, value in result.items()
                                   if key in IO_FIELDS}
    event_changes = (
        differences(old["memory_events"], new["memory_events"])
        if elapsed(old["memory_events_ns"], new["memory_events_ns"]) is not None else {})
    local_changes = (
        differences(old["memory_events_local"], new["memory_events_local"])
        if elapsed(old["memory_events_local_ns"], new["memory_events_local_ns"]) is not None else {})
    return {
        "stall_pct": psi, "omitted_pressure": omitted,
        "cpu_delta": cpu_changes,
        "cpu_usage_cores": usage / 1e6 if usage is not None else None,
        "cpu_quota_cores": quota_cores(new),
        "throttled_period_pct": ratio,
        "throttled_usec_per_second": cpu.get("throttled_usec"),
        "local_throttled_usec_per_second": local_cpu.get("throttled_usec"),
        "memory_utilization_pct_of_local_max": memory_ratio(new),
        "memory_event_delta": event_changes,
        "memory_event_local_delta": local_changes,
        "memory_local_comparable": (old["memory_events_local"] is not None
                                    and new["memory_events_local"] is not None
                                    and elapsed(old["memory_events_local_ns"], new["memory_events_local_ns"]) is not None),
        "io_per_device": devices,
    }


def compare(old, new):
    same_boot = bool(old["boot_id"]) and old["boot_id"] == new["boot_id"]
    # PID and mount namespace identifiers are necessary to verify the view;
    # compare cgroup and time namespaces as well when the kernel exposes them.
    same_scope = (all(old["scope"].get(key) for key in ("pid", "mnt"))
                  and old["scope"] == new["scope"])
    seconds = elapsed(old["monotonic_ns"], new["monotonic_ns"])
    reason = (None if same_boot and same_scope and seconds is not None else
              "different or unknown boot" if not same_boot else
              "different or unknown namespace context" if not same_scope else
              "non-positive observation interval")
    result = {
        "schema": SCHEMA, "same_boot": same_boot, "same_scope": same_scope,
        "seconds": seconds if reason is None else None, "invalid_reason": reason,
        "avg10_change_percentage_points": {}, "stall_pct": {}, "omitted_pressure": {},
        "vmstat_per_second": {}, "cpu": {}, "groups": {},
        "group_matching": {"matched": 0, "new": 0, "missing": 0, "replaced": 0},
    }
    if reason:
        return result

    result["stall_pct"], result["omitted_pressure"] = pressure_delta(
        old["pressure"], new["pressure"], old["pressure_ns"], new["pressure_ns"], system=True)
    for resource, modes in new["pressure"].items():
        for mode, row in modes.items():
            if resource == "cpu" and mode == "full":
                continue
            previous = old["pressure"].get(resource, {}).get(mode)
            if previous:
                result["avg10_change_percentage_points"][resource + "." + mode] = row["avg10"] - previous["avg10"]
    vm_rates = rates(old["vmstat"], new["vmstat"], old["vmstat_ns"], new["vmstat_ns"])
    result["vmstat_per_second"] = {key: value for key, value in vm_rates.items()
                                  if key in VM_EVENTS or key.startswith("allocstall_")}
    if elapsed(old["cpu_ns"], new["cpu_ns"]) is not None:
        result["cpu"] = cpu_percentages(old["cpu_ticks"], new["cpu_ticks"])

    matching = result["group_matching"]
    matching["missing"] = len(old["groups"].keys() - new["groups"].keys())
    for name, group in new["groups"].items():
        previous = old["groups"].get(name)
        if previous is None:
            matching["new"] += 1
        elif previous["identity"] != group["identity"]:
            matching["replaced"] += 1
        else:
            matching["matched"] += 1
            result["groups"][name] = group_delta(previous, group)
    return result


def findings(snapshot, delta, threshold):
    result = []
    for resource, modes in snapshot["pressure"].items():
        if not modes or "some" not in modes:
            result.append(f"{resource}: system PSI some unavailable")
        for mode, row in modes.items():
            if resource == "cpu" and mode == "full":
                continue
            if row["avg10"] >= threshold:
                result.append(f"{resource}.{mode}: elevated 10s pressure ({row['avg10']:.2f}%)")
    if delta is not None:
        if delta["invalid_reason"]:
            result.append("Interval comparison unavailable: " + delta["invalid_reason"])
        active = [r for r in RESOURCES if delta["stall_pct"].get(r + ".some", -1) >= threshold]
        if len(active) > 1:
            result.append("Concurrent pressure: " + ", ".join(active) + " (not proof of causation)")
        for name, group in delta["groups"].items():
            # Prefer the local event counter if available at both samples.
            events = group["memory_event_local_delta"]
            scope = "memory.events.local"
            if not group["memory_local_comparable"]:
                events = group["memory_event_delta"]
                scope = "memory.events (possibly hierarchical)"
            for key in ("oom", "oom_kill", "oom_group_kill", "high", "max"):
                value = events.get(key, 0)
                if value:
                    result.append(f"{name}: {scope} {key} +{value}")
            throttled = group["cpu_delta"].get("nr_throttled", 0)
            if throttled:
                result.append(f"{name}: CPU throttled periods +{throttled}")
    for name, group in snapshot["groups"].items():
        ratio = memory_ratio(group)
        if ratio is not None and ratio >= 90:
            result.append(f"{name}: memory.current at {ratio:.1f}% of local memory.max")
    return result


def clean(text):
    return "".join(char if char.isprintable() else repr(char)[1:-1] for char in str(text))


def fmt(value, suffix="", precision=2):
    if value is None:
        return "—"
    if isinstance(value, str):
        return clean(value)
    return f"{value:.{precision}f}{suffix}"


def fmt_bytes(value):
    if value is None or isinstance(value, str):
        return fmt(value)
    number = float(value)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"):
        if number < 1024 or unit == "EiB":
            return f"{number:.1f} {unit}"
        number /= 1024


def bar(value, width=24):
    filled = round(max(0, min(100, value)) * width / 100)
    return "█" * filled + "░" * (width - filled)


def render(snapshot, delta, threshold, history=(), top=15):
    lines = [f"SENTIENCE {VERSION} | RESOURCE PRESSURE INTELLIGENCE", "─" * 76,
             f"{clean(snapshot['timestamp'])} | Linux {clean(snapshot['kernel'])}",
             f"Collection time: {snapshot['collection_ms']:.2f} ms",
             "", f"{'RESOURCE':<15} {'AVG10':>8} {'AVG60':>8} {'AVG300':>8}  {'STALL WINDOW':>13}"]
    for resource, modes in snapshot["pressure"].items():
        if not modes:
            lines.append(f"{resource:<15} unavailable")
        for mode, row in modes.items():
            key = resource + "." + mode
            if key == "cpu.full":
                continue
            value = (delta or {}).get("stall_pct", {}).get(key)
            lines.append(f"{key:<15} {row['avg10']:8.2f} {row['avg60']:8.2f} {row['avg300']:8.2f}  {fmt(value, '%'):>13}")
            lines.append("  " + bar(row["avg10"]))
    lines += ["", "SYSTEM CONTEXT", f"Load: {clean(snapshot['loadavg'] or 'unavailable')}"]
    mem = snapshot["meminfo_kib"]
    if "MemAvailable" in mem:
        lines.append(f"Memory available: {fmt_bytes(mem['MemAvailable'] * 1024)}")
    if delta:
        cpu = delta["cpu"]
        if cpu:
            lines.append("CPU: " + "  ".join(
                f"{key.removesuffix('_pct')}={value:.2f}%" for key, value in cpu.items()))
        for key in VM_EVENTS:
            if key in delta["vmstat_per_second"]:
                lines.append(f"  {key:<25} {delta['vmstat_per_second'][key]:10.2f}/s")
        if delta["omitted_pressure"]:
            lines.append(f"Unusable system PSI interval fields: {len(delta['omitted_pressure'])}")
    if history:
        lines += ["", "RECENT PRESSURE | interval some stall %"]
        for resource in RESOURCES:
            values = [d.get(resource + ".some") for d in history]
            spark = "".join("·" if v is None else "▁▂▃▄▅▆▇█"[min(7, int(v * 8 / 100))]
                            for v in values)
            lines.append(f"{resource:<8} {spark}")

    scan = snapshot["group_scan"]
    if scan["enabled"]:
        lines += ["", "CGROUP V2",
                  f"Visited {scan['visited']}, collected {scan['collected']} (limit {scan['limit']})"]
        if not scan["cgroup_v2_available"]:
            lines.append("Unified cgroup v2 interface unavailable")
        if scan["truncated"] or scan["walk_errors"] or scan["raced_or_unreadable"]:
            lines.append("Scan incomplete: "
                         f"truncated={scan['truncated']}, walk errors={scan['walk_errors']}, "
                         f"raced/unreadable={scan['raced_or_unreadable']}")
        if delta and delta["invalid_reason"] is None:
            lines.append("Matching: " + ", ".join(f"{key}={value}"
                         for key, value in delta["group_matching"].items()))

        def rank(item):
            values = [v["some"]["avg10"] for v in item[1]["pressure"].values() if "some" in v]
            return (-max(values, default=-1), item[0])

        for name, group in sorted(snapshot["groups"].items(), key=rank)[:top]:
            change = (delta or {}).get("groups", {}).get(name, {})
            metrics = "  ".join(f"{r}={fmt(group['pressure'][r].get('some', {}).get('avg10'), '%')}"
                                for r in RESOURCES)
            lines.append(f"{clean(name)}  {metrics}")
            lines.append("  memory " + fmt_bytes(group["memory_current_bytes"]) + " / "
                         + fmt_bytes(group["memory_max_bytes"])
                         + " (" + fmt(memory_ratio(group), "%") + " of local max)")
            limit = group["cpu_max"]
            quota = ("max" if limit and limit["quota_usec"] == "max" else fmt(quota_cores(group), " cores"))
            lines.append("  CPU quota " + quota + ", usage "
                         + fmt(change.get("cpu_usage_cores"), " cores")
                         + ", throttled periods " + fmt(change.get("throttled_period_pct"), "%"))
            if change.get("throttled_usec_per_second") is not None:
                lines.append("  throttled time " + fmt(change["throttled_usec_per_second"], " µs/s")
                             + ", local runqueues " + fmt(change.get("local_throttled_usec_per_second"), " µs/s"))
            devices = change.get("io_per_device", {})
            for device, values in sorted(devices.items())[:3]:
                lines.append(f"  I/O {device}: read {fmt_bytes(values.get('read_bytes_per_second'))}/s "
                             f"write {fmt_bytes(values.get('write_bytes_per_second'))}/s "
                             f"R/W IOPS {fmt(values.get('read_iops'))}/{fmt(values.get('write_iops'))}")
            if len(devices) > 3:
                lines.append(f"  +{len(devices) - 3} more I/O devices (see JSON)")
        if len(snapshot["groups"]) > top:
            lines.append(f"+{len(snapshot['groups']) - top} more groups (see JSON or --top)")
    signals = findings(snapshot, delta, threshold)
    lines += ["", "SIGNALS (heuristic, not health verdicts)"]
    lines.extend(clean(s) for s in signals[:30])
    if len(signals) > 30:
        lines.append(f"+{len(signals) - 30} more signals (see JSON)")
    if not signals:
        lines.append("No threshold crossings in available metrics.")
    lines.append("─" * 76)
    return "\n".join(lines)


def require(condition, label):
    if not condition:
        raise ValueError(f"invalid snapshot field: {label}")


def number(value):
    return ((type(value) is int and 0 <= value <= MAX_COUNTER) or
            (type(value) is float and math.isfinite(value) and value >= 0))


def validate_counters(value, label, nullable=True):
    if value is None and nullable:
        return
    require(isinstance(value, dict), label)
    require(all(isinstance(key, str) and is_uint(count) for key, count in value.items()), label)


def validate_pressure(value, stamps, label):
    require(isinstance(value, dict) and set(value) == set(RESOURCES), label)
    require(isinstance(stamps, dict) and set(stamps) == set(RESOURCES), label + "_ns")
    require(all(is_uint(t) for t in stamps.values()), label + "_ns")
    for resource, modes in value.items():
        require(isinstance(modes, dict), label + "." + resource)
        for mode, row in modes.items():
            name = label + "." + resource + "." + mode
            require(mode in ("some", "full") and isinstance(row, dict), name)
            require(is_uint(row.get("total")), name + ".total")
            for key in ("avg10", "avg60", "avg300"):
                value = row.get(key)
                require(number(value) and value <= 100, name + "." + key)


def validate_snapshot(data):
    require(isinstance(data, dict), "root")
    if data.get("schema") == 1:
        raise ValueError("schema 1 baseline is obsolete; capture a new snapshot with Sentience 1.0.0")
    require(type(data.get("schema")) is int and data["schema"] == SCHEMA, "schema")
    for key in ("version", "timestamp", "kernel"):
        require(isinstance(data.get(key), str), key)
    for key in ("boot_id", "loadavg"):
        require(key in data and (data[key] is None or isinstance(data[key], str)), key)
    require(number(data.get("collection_ms")), "collection_ms")
    for key in ("monotonic_ns", "vmstat_ns", "cpu_ns"):
        require(is_uint(data.get(key)), key)
    scope = data.get("scope")
    require(isinstance(scope, dict) and set(scope) == set(NAMESPACES), "scope")
    require(all(value is None or isinstance(value, str) for value in scope.values()), "scope")
    validate_pressure(data.get("pressure"), data.get("pressure_ns"), "pressure")
    for key in ("vmstat", "meminfo_kib", "meminfo_counts"):
        require(key in data, key)
        validate_counters(data[key], key, nullable=(key == "vmstat"))
    ticks = data.get("cpu_ticks")
    require(isinstance(ticks, list) and len(ticks) in (0, 8)
            and all(is_uint(v) for v in ticks), "cpu_ticks")

    groups = data.get("groups")
    require(isinstance(groups, dict) and len(groups) <= MAX_GROUPS, "groups")
    scan = data.get("group_scan")
    require(isinstance(scan, dict), "group_scan")
    for key in ("enabled", "cgroup_v2_available", "truncated"):
        require(type(scan.get(key)) is bool, "group_scan." + key)
    for key in ("limit", "visited", "collected", "raced_or_unreadable", "walk_errors"):
        require(is_uint(scan.get(key)), "group_scan." + key)
    require(scan["limit"] <= MAX_GROUPS and scan["visited"] <= scan["limit"]
            and scan["collected"] == len(groups) <= scan["visited"], "group_scan counts")

    for name, group in groups.items():
        label = "groups." + name
        require(name.startswith("/") and isinstance(group, dict), label)
        ident = group.get("identity")
        require(isinstance(ident, dict) and is_uint(ident.get("device"))
                and is_uint(ident.get("inode")), label + ".identity")
        validate_pressure(group.get("pressure"), group.get("pressure_ns"), label + ".pressure")
        require(number(group.get("collection_ms")), label + ".collection_ms")
        for key in ("cpu", "cpu_local", "memory_events", "memory_events_local", "memory_stat"):
            require(key in group, label + "." + key)
            validate_counters(group[key], label + "." + key)
        for key in ("cpu_ns", "cpu_local_ns", "io_ns", "memory_events_ns", "memory_events_local_ns"):
            require(is_uint(group.get(key)), label + "." + key)
        for key in ("memory_current_bytes", "memory_max_bytes", "memory_high_bytes"):
            require(key in group, label + "." + key)
            value = group[key]
            require(value is None or is_uint(value) or
                    (key != "memory_current_bytes" and value == "max"), label + "." + key)
        require("cpu_max" in group, label + ".cpu_max")
        limit = group["cpu_max"]
        if limit is not None:
            require(isinstance(limit, dict) and is_uint(limit.get("period_usec"))
                    and limit["period_usec"] > 0, label + ".cpu_max")
            quota = limit.get("quota_usec")
            require(quota == "max" or (is_uint(quota) and quota > 0), label + ".cpu_max.quota")
        require("io" in group, label + ".io")
        if group["io"] is not None:
            require(isinstance(group["io"], dict), label + ".io")
            for device, values in group["io"].items():
                require(device_id(device), label + ".io." + device)
                validate_counters(values, label + ".io." + device, nullable=False)
                require(set(values).issubset(IO_FIELDS), label + ".io." + device)

    return data


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key: " + key)
        result[key] = value
    return result


def invalid_constant(text):
    raise ValueError("invalid JSON number: " + text)


def load(path):
    if not stat.S_ISREG(os.stat(path).st_mode):
        raise ValueError("snapshot must be a regular file")
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise ValueError("snapshot must be a regular file")
        with os.fdopen(descriptor, "rb", closefd=False) as handle:
            raw = handle.read(MAX_SNAPSHOT_BYTES + 1)
    finally:
        os.close(descriptor)
    if len(raw) > MAX_SNAPSHOT_BYTES:
        raise ValueError("snapshot exceeds the 64 MiB input limit")
    data = json.loads(raw, object_pairs_hook=unique_object, parse_constant=invalid_constant)
    return validate_snapshot(data)


def save(path, data):
    path = Path(path)
    validate_snapshot(data)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8",
                                         dir=path.parent, delete=False) as handle:
            temporary = Path(handle.name)
            json.dump(data, handle, indent=2, allow_nan=False)
            handle.write("\n")
            handle.flush()
            if os.fstat(handle.fileno()).st_size > MAX_SNAPSHOT_BYTES:
                raise ValueError("snapshot exceeds the 64 MiB input limit")
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def positive(value):
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("must be positive and finite")
    return number


def nonnegative(value):
    number = int(value)
    if number < 0:
        raise argparse.ArgumentTypeError("must be nonnegative")
    return number


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=VERSION)
    parser.add_argument("action", nargs="?", default="scan",
                        choices=("scan", "sample", "dashboard", "snapshot", "compare"))
    parser.add_argument("files", nargs="*")
    parser.add_argument("--interval", type=positive, default=2, help="sample interval in seconds")
    parser.add_argument("--count", type=nonnegative, default=0,
                        help="dashboard frames; zero means continuous")
    parser.add_argument("--cgroups", type=nonnegative, default=0, metavar="LIMIT",
                        help="maximum cgroups visited; zero disables scanning")
    parser.add_argument("--top", type=nonnegative, default=15, help="groups shown in terminal (0–100)")
    parser.add_argument("--threshold", type=positive, default=10, help="PSI some/full threshold in percent")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", help="JSON; dashboard/sample use NDJSON")
    output.add_argument("--text", action="store_true", help="human-readable output (including compare)")
    args = parser.parse_intermixed_args(argv)
    if args.threshold > 100:
        parser.error("threshold must be <= 100")
    if args.interval > 3600:
        parser.error("interval must be <= 3600 seconds")
    if args.cgroups > MAX_GROUPS:
        parser.error(f"cgroup limit must be <= {MAX_GROUPS}")
    if args.top > 100:
        parser.error("top must be <= 100")
    expected = {"snapshot": (1,), "compare": (1, 2)}.get(args.action, (0,))
    if len(args.files) not in expected:
        parser.error("incorrect number of snapshot filenames")

    def as_json(data):
        print(json.dumps(data, indent=2, allow_nan=False))

    if args.action == "compare":
        old = load(args.files[0])
        new = load(args.files[1]) if len(args.files) == 2 else collect(args.cgroups)
        delta = compare(old, new)
        if args.text:
            print(render(new, delta, args.threshold, top=args.top))
        else:
            as_json(delta)
        return 1 if delta["invalid_reason"] else 0

    current = collect(args.cgroups)
    if args.action == "snapshot":
        save(args.files[0], current)
        return 0
    if args.action == "scan":
        if args.json:
            as_json(current)
        else:
            print(render(current, None, args.threshold, top=args.top))
        return 0

    history = deque(maxlen=40)
    count = 1 if args.action == "sample" else args.count
    frame = 0
    while not count or frame < count:
        time.sleep(args.interval)
        new = collect(args.cgroups)
        delta = compare(current, new)
        history.append(delta["stall_pct"])
        if args.json:
            print(json.dumps({"snapshot": new, "delta": delta,
                              "signals": findings(new, delta, args.threshold)},
                             allow_nan=False), flush=True)
        else:
            if args.action == "dashboard" and sys.stdout.isatty() and os.getenv("TERM") != "dumb":
                print("\033[2J\033[H", end="")
            print(render(new, delta, args.threshold, history, args.top), flush=True)
        current = new
        frame += 1
    return 0


if __name__ == "__main__":
    try:
        code = main()
        sys.stdout.flush()
        sys.exit(code)
    except KeyboardInterrupt:
        sys.exit(130)
    except BrokenPipeError:
        with open(os.devnull, "w") as sink:
            os.dup2(sink.fileno(), sys.stdout.fileno())
        sys.exit(0)
    except (OSError, ValueError, KeyError, TypeError, RecursionError, OverflowError) as error:
        print(f"sentience: {clean(error)}", file=sys.stderr)
        sys.exit(1)
