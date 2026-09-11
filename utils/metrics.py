#!/usr/bin/env python3
"""
metrics.py
==========
Lightweight, dependency-minimal helpers for collecting the runtime
evaluation metrics requested on top of PLUTO's detection/mitigation path:

  - inference_time_ms   : time spent inside model.predict()/predict_proba()
  - processing_time_ms  : total time to turn one Detection Window into a
                           verdict (feature extraction + inference)
  - response_time_ms    : detection -> P4 dataplane enforcement latency
                           (AUHT burst confirmation -> table_add returns)
  - cpu_percent/mem_pct : resource usage of the defense process itself
  - (throughput/jitter/latency/packet_loss are collected separately by
     utils/network_probe.py, since they're link-level measurements, not
     something the defense process can observe about itself)

All writers are append-only CSV, so a run can be evaluated even if it's
still in progress. Nothing here talks to Mininet/P4 — it's pure
instrumentation, kept in one place so pluto_defense_system.py and
evaluate.py agree on file formats.
"""

import csv
import os
import threading
import time

try:
    import psutil
except ImportError:
    psutil = None


class CsvMetricWriter:
    """Minimal append-only CSV writer that (re)creates the file with a header."""

    def __init__(self, path: str, fieldnames: list[str]):
        self.path = path
        self.fieldnames = fieldnames
        d = os.path.dirname(path)
        if d and not os.path.exists(d):
            os.makedirs(d, exist_ok=True)
        self._f = open(path, "w", newline="", buffering=1)
        self._w = csv.DictWriter(self._f, fieldnames=fieldnames)
        self._w.writeheader()
        self._lock = threading.Lock()

    def write(self, **row):
        with self._lock:
            self._w.writerow(row)

    def close(self):
        try:
            self._f.close()
        except Exception:
            pass


class ResourceMonitor:
    """
    Samples CPU% / memory% of the current process on a background thread.
    cpu_percent() needs one warm-up call to establish a baseline, which is
    done here at construction time so the first real sample is meaningful.
    """

    def __init__(self, csv_path: str, interval_s: float = 1.0, label: str = "pluto_defense"):
        self.interval_s = interval_s
        self.label = label
        self.writer = CsvMetricWriter(
            csv_path, ["timestamp", "elapsed_s", "cpu_percent", "mem_percent", "mem_mb", "process"]
        )
        self._start = time.time()
        self._stop_evt = threading.Event()
        self._thread = None
        self._proc = psutil.Process(os.getpid()) if psutil else None
        if self._proc:
            self._proc.cpu_percent(interval=None)  # prime the baseline

    def start(self):
        if psutil is None:
            print("[!] psutil not installed — CPU%/MEM% resource metrics will be skipped "
                  "(pip install psutil).")
            return
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self):
        while not self._stop_evt.is_set():
            try:
                cpu = self._proc.cpu_percent(interval=None)
                mem_info = self._proc.memory_info()
                mem_pct = self._proc.memory_percent()
                self.writer.write(
                    timestamp=time.strftime("%H:%M:%S"),
                    elapsed_s=round(time.time() - self._start, 3),
                    cpu_percent=round(cpu, 2),
                    mem_percent=round(mem_pct, 3),
                    mem_mb=round(mem_info.rss / (1024 * 1024), 2),
                    process=self.label,
                )
            except Exception:
                pass
            self._stop_evt.wait(self.interval_s)

    def stop(self):
        self._stop_evt.set()
        if self._thread is not None:
            self._thread.join(timeout=2)
        self.writer.close()


class Timer:
    """`with Timer() as t: ...` then t.ms holds elapsed milliseconds."""

    def __enter__(self):
        self._t0 = time.perf_counter()
        return self

    def __exit__(self, *exc):
        self.ms = (time.perf_counter() - self._t0) * 1000.0
        return False
