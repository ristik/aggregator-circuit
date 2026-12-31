"""Find the minimum passing pthread stack in whole pages, in child processes."""
import os
import resource
import subprocess
import sys

resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
page = os.sysconf("SC_PAGESIZE")
low = 0
failure = "no smaller page tested"
high = 524288 // page
while high - low > 1:
    mid = (high + low) // 2
    result = subprocess.run([sys.argv[1], sys.argv[2], str(mid * page)],
                            stdout=subprocess.DEVNULL, timeout=60)
    if result.returncode == 0:
        high = mid
    elif result.returncode == 2:
        failure = "stack size rejected by pthread"
        low = mid
    elif result.returncode in (-11, -10, -7, -6):
        failure = f"worker terminated by signal {-result.returncode}"
        low = mid
    else:
        raise SystemExit(f"unexpected worker status {result.returncode}")
print(f"page_bytes={page} minimum_passing_bytes={high * page} previous_failure_bytes={low * page} ({failure})")
