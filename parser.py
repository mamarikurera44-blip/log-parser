#!/usr/bin/env python3
"""
Log Parser — Parse log files, detect anomalies, generate reports.
"""

import sys
import re
import argparse
import json
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path


# Common log patterns
PATTERNS = {
    "apache": re.compile(r'(\S+) \S+ \S+ \[(.+?)\] "(\S+) (\S+) \S+" (\d+) (\d+)'),
    "nginx": re.compile(r'(\S+) - \S+ \[(.+?)\] "(\S+) (\S+) \S+" (\d+) (\d+)'),
    "syslog": re.compile(r'(\w+\s+\d+\s+\d+:\d+:\d+) (\S+) (\S+?)(?:\[\d+\])?: (.+)'),
    "generic": re.compile(r'\[?(\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2})\]?\s*\[?(\w+)\]?\s*(.+)'),
}

LEVELS = {"ERROR", "WARN", "WARNING", "CRITICAL", "FATAL", "INFO", "DEBUG"}


def detect_format(lines):
    """Auto-detect log format."""
    for name, pattern in PATTERNS.items():
        matches = sum(1 for line in lines[:20] if pattern.match(line))
        if matches > 5:
            return name
    return "generic"


def parse_line(line, fmt):
    """Parse a single log line."""
    pattern = PATTERNS.get(fmt, PATTERNS["generic"])
    match = pattern.match(line)
    if not match:
        return None
    groups = match.groups()

    if fmt in ("apache", "nginx"):
        return {"ip": groups[0], "time": groups[1], "method": groups[2], "path": groups[3], "status": int(groups[4]), "size": int(groups[5])}
    elif fmt == "syslog":
        return {"time": groups[0], "host": groups[1], "service": groups[2], "message": groups[3]}
    else:
        return {"time": groups[0], "level": groups[1].upper() if len(groups) > 1 else "INFO", "message": groups[-1]}


def analyze(entries, fmt):
    """Analyze parsed entries."""
    report = {"total_lines": len(entries), "format": fmt}

    if fmt in ("apache", "nginx"):
        status_codes = Counter(e["status"] for e in entries if e)
        top_paths = Counter(e["path"] for e in entries if e)
        top_ips = Counter(e["ip"] for e in entries if e)
        errors = [e for e in entries if e and e["status"] >= 400]

        report["status_codes"] = dict(status_codes.most_common(10))
        report["top_paths"] = dict(top_paths.most_common(10))
        report["top_ips"] = dict(top_ips.most_common(10))
        report["error_count"] = len(errors)
        report["error_rate"] = f"{len(errors)/len(entries)*100:.1f}%" if entries else "0%"
    else:
        levels = Counter(e.get("level", "UNKNOWN") for e in entries if e)
        report["levels"] = dict(levels)
        report["errors"] = levels.get("ERROR", 0) + levels.get("CRITICAL", 0) + levels.get("FATAL", 0)
        report["warnings"] = levels.get("WARN", 0) + levels.get("WARNING", 0)

    return report


def main():
    parser = argparse.ArgumentParser(description="Parse and analyze log files")
    parser.add_argument("logfile", help="Log file to analyze")
    parser.add_argument("--format", choices=["apache", "nginx", "syslog", "generic", "auto"], default="auto")
    parser.add_argument("--json", action="store_true", help="Output as JSON")
    parser.add_argument("--errors-only", action="store_true", help="Show only errors")
    args = parser.parse_args()

    lines = Path(args.logfile).read_text(errors="replace").splitlines()
    fmt = args.format if args.format != "auto" else detect_format(lines)

    entries = [parse_line(line, fmt) for line in lines]
    entries = [e for e in entries if e is not None]

    if args.errors_only:
        if fmt in ("apache", "nginx"):
            entries = [e for e in entries if e["status"] >= 400]
        else:
            entries = [e for e in entries if e.get("level") in ("ERROR", "CRITICAL", "FATAL")]
        for e in entries[:50]:
            print(json.dumps(e))
        return

    report = analyze(entries, fmt)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"\n📋 Log Analysis — {args.logfile}")
        print(f"{'='*40}")
        print(f"Format: {fmt}")
        print(f"Total entries: {report['total_lines']}")
        if "error_count" in report:
            print(f"Errors: {report['error_count']} ({report['error_rate']})")
            print(f"\nStatus codes: {report['status_codes']}")
            print(f"Top paths: {list(report['top_paths'].keys())[:5]}")
        elif "levels" in report:
            print(f"Levels: {report['levels']}")
            print(f"Errors: {report['errors']}, Warnings: {report['warnings']}")


if __name__ == "__main__":
    main()
