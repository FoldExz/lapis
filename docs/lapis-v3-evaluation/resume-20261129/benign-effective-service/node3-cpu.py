
import json
import time
from pathlib import Path
while True:
    before = time.monotonic_ns()
    cpu = Path('/proc/stat').read_text().splitlines()[0].split()[1:9]
    print(json.dumps([before, time.monotonic_ns(), list(map(int, cpu))]), flush=True)
    time.sleep(0.1)
