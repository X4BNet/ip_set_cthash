#!/usr/bin/env python3
"""Require live-set references and bounded release after asynchronous destroy."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import time
import uuid

sys.path.insert(0, "/usr/local/lib/x4b-module-ci")
from fixture import expect, run, unload_module
from ipset_netlink import IPSet

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--report", type=Path)
args = parser.parse_args()
module = "ip_set_cthash_ipport"
namespace = "km-ctlife-" + uuid.uuid4().hex[:8]
rows = []
run("ip", "netns", "add", namespace)
try:
    for family in (4, 6):
        for cycle in range(8):
            run("modprobe", module)
            sets = IPSet(namespace)
            try:
                name = "lifetime"
                sets.create(name, "cthash:ip,port", family, revision=5)
                reference_count = int(Path("/sys/module/" + module + "/refcnt").read_text())
                expect(reference_count > 0, "live set holds module reference")
                refused = run("modprobe", "-r", module, check=False)
                expect(refused.returncode != 0 and "in use" in refused.stderr,
                       "unload refuses a live set")
            finally:
                sets.close()
            # Destroy acknowledgement precedes RCU work and module_put().
            # Retry only EBUSY-like 'in use' failures, with the shared 15s bound.
            started = time.monotonic()
            unload_module(module)
            elapsed = time.monotonic() - started
            expect(not Path("/sys/module/" + module).exists(),
                   "destroyed set releases module within deadline")
            rows.append(dict(family=family, cycle=cycle,
                             live_reference_count=reference_count,
                             held_reference_unload_exit=refused.returncode,
                             release_seconds=elapsed, unloaded=True))
finally:
    run("ip", "netns", "delete", namespace)
run("modprobe", module)
record = dict(status="PASS", module=module, cases=rows,
              fixture_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              cycles_per_family=8, unload_timeout_seconds=15,
              forced_unload=False)
if args.report:
    with args.report.open("x") as stream:
        json.dump(record, stream, indent=2)
        stream.write("\n")
print("CTHASH_MODULE_LIFETIME_PASS " + json.dumps(record), flush=True)
