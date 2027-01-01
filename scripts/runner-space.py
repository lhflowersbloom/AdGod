"""Record free space on each runner volume, including temporary linker peaks."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

temp = Path(os.environ['RUNNER_TEMP'])
state = temp / 'adgod-space.json'
stage = sys.argv[1]
drives = {Path.cwd().anchor, temp.anchor, Path.home().anchor}
data = json.loads(state.read_text()) if state.exists() and stage != 'start' else {}


def sample():
    for drive in drives:
        free = shutil.disk_usage(drive).free
        stats = data.setdefault(drive, dict(initial=free, minimum=free))
        stats['minimum'] = min(stats['minimum'], free)
        stats['last'] = free


sample()
code = 0
if len(sys.argv) > 2:
    child = subprocess.Popen(sys.argv[2:])
    while child.poll() is None:
        sample()
        time.sleep(2)
    sample()
    code = child.returncode
state.write_text(json.dumps(data))
with open(os.environ['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as report:
    for drive, d in sorted(data.items()):
        gib = 1024 ** 3
        used = (d['initial'] - d['minimum']) / gib
        msg = (f"{stage} {drive} initial {d['initial']/gib:.2f} GiB, "
               f"now {d['last']/gib:.2f} GiB, minimum {d['minimum']/gib:.2f} GiB, "
               f"peak delta {used:.2f} GiB")
        print(msg)
        print('- ' + msg, file=report)
        if d['minimum'] < 3*gib or used > 10:
            print('::warning::Check runner disk budget: ' + msg)
sys.exit(code)
