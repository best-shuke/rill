"""Sample an isolated rill process on Darwin without changing host routes."""
import argparse
import ctypes as c
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time


class Usage(c.Structure):
    # rusage_info_v0 in <sys/resource.h>
    _fields_ = [("uuid", c.c_uint8 * 16)] + [
        (field, c.c_uint64) for field in (
            "user", "system", "package_wakes", "interrupt_wakes", "pageins",
            "wired", "rss", "physical", "started", "exited"
        )
    ]


def measure(binary, seconds):
    lib = c.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    timebase = (c.c_uint32 * 2)()
    if lib.mach_timebase_info(c.byref(timebase)):
        raise OSError("mach_timebase_info failed")

    def usage(pid):
        stats = Usage()
        if lib.proc_pid_rusage(pid, 0, c.byref(stats)):
            raise OSError(c.get_errno(), "proc_pid_rusage failed")
        return stats

    with tempfile.TemporaryDirectory() as tmp:
        cfg = Path(tmp, "config.yaml")
        cfg.write_text("log-level: warning\nlisteners:\n  - {name: idle, type: mixed, "
                       "listen: 127.0.0.1, port: 0}\nrules: ['MATCH,DIRECT']\n")
        with subprocess.Popen([str(binary.resolve()), "-d", tmp, "-f", str(cfg)],
                              env=dict(os.environ, XDG_CONFIG_HOME=tmp),
                              stdout=subprocess.DEVNULL) as proc:
            try:
                time.sleep(2)
                before = usage(proc.pid)
                start = time.monotonic()
                time.sleep(seconds)
                after = usage(proc.pid)
                wall = time.monotonic() - start
                ticks = after.user + after.system - before.user - before.system
                return dict(binary=binary.name, seconds=round(wall, 3),
                            cpu_ms=round(ticks * timebase[0] / timebase[1] / 1e6, 3),
                            package_wakes=after.package_wakes - before.package_wakes,
                            interrupt_wakes=after.interrupt_wakes - before.interrupt_wakes,
                            rss=after.rss, footprint=after.physical)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, nargs="+")
    parser.add_argument("--seconds", type=int, default=60)
    opts = parser.parse_args()
    for exe in opts.binary:
        print(json.dumps(measure(exe, opts.seconds)), flush=True)
