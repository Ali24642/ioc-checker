"""
IOC Checker
-----------
Compares indicators of compromise (IOCs) from a threat feed against:
  1. a log file  -> finds known bad IPs and domains
  2. a folder    -> finds files whose SHA-256 hash is known malware

Usage:
    python ioc_checker.py --iocs samples/iocs.csv --log samples/proxy.log
    python ioc_checker.py --iocs samples/iocs.csv --folder samples/files
"""

import argparse
import csv
import hashlib
from pathlib import Path


def load_iocs(path):
    """Read the IOC CSV file into a dict: {"ip": {value: description}, ...}"""
    iocs = {"ip": {}, "domain": {}, "sha256": {}}
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            ioc_type = row["type"].strip().lower()
            value = row["value"].strip().lower()
            if ioc_type in iocs:
                iocs[ioc_type][value] = row["description"].strip()
    return iocs


def check_log(log_path, iocs):
    hits = []
    with open(log_path, encoding="utf-8", errors="ignore") as f:
        for line_no, line in enumerate(f, start=1):
            lower = line.lower()
            for ioc_type in ("ip", "domain"):
                for value, description in iocs[ioc_type].items():
                    if value in lower:
                        hits.append((line_no, ioc_type, value, description, line.strip()))
    return hits


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            h.update(chunk)
    return h.hexdigest()


def check_folder(folder, iocs):
    hits = []
    for file in Path(folder).rglob("*"):
        if file.is_file():
            digest = sha256_of(file)
            if digest in iocs["sha256"]:
                hits.append((file, digest, iocs["sha256"][digest]))
    return hits


def main():
    parser = argparse.ArgumentParser(description="Check logs and files against an IOC list")
    parser.add_argument("--iocs", required=True, help="CSV file with columns: type,value,description")
    parser.add_argument("--log", help="log file to scan for bad IPs/domains")
    parser.add_argument("--folder", help="folder to scan for known malicious file hashes")
    args = parser.parse_args()

    if not args.log and not args.folder:
        parser.error("give --log, --folder, or both")

    iocs = load_iocs(args.iocs)
    print(f"Loaded IOCs: {len(iocs['ip'])} IPs, {len(iocs['domain'])} domains, "
          f"{len(iocs['sha256'])} hashes\n")

    if args.log:
        hits = check_log(args.log, iocs)
        print(f"[LOG SCAN] {args.log} -> {len(hits)} match(es)")
        for line_no, ioc_type, value, description, line in hits:
            print(f"  line {line_no}: {ioc_type.upper()} {value} ({description})")
            print(f"    {line}")
        print()

    if args.folder:
        hits = check_folder(args.folder, iocs)
        print(f"[FILE SCAN] {args.folder} -> {len(hits)} match(es)")
        for file, digest, description in hits:
            print(f"  {file}")
            print(f"    SHA-256: {digest}")
            print(f"    Known as: {description}")


if __name__ == "__main__":
    main()
