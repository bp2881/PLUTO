#!/usr/bin/env python3
"""
p4_mininet.py
=============
Mininet Switch subclass that runs BMv2's `simple_switch` instead of
Open vSwitch. This is the direct replacement for `OVSKernelSwitch` that
topo.py used to import from `mininet.node`.

Adapted from the standard pattern used across the official p4lang/tutorials
exercises (utils/p4_mininet.py) — kept minimal and dependency-free.
"""

import os
import tempfile

from mininet.node import Switch
from mininet.moduledeps import pathCheck
from mininet.log import info, warn


SWITCH_START_TIMEOUT = 10


class P4Switch(Switch):
    """BMv2 `simple_switch` instance controlled over its Thrift CLI port."""

    device_id = 0

    def __init__(self, name, json_path, thrift_port=None,
                 pcap_dump=False, log_console=True, verbose=False,
                 sw_path="simple_switch", enable_debugger=False, **kwargs):
        Switch.__init__(self, name, **kwargs)
        assert json_path is not None, "P4Switch requires a compiled json_path"
        if not os.path.isfile(json_path):
            raise RuntimeError(f"Compiled P4 json not found: {json_path}")

        self.sw_path = sw_path
        self.json_path = json_path
        self.verbose = verbose
        self.pcap_dump = pcap_dump
        self.enable_debugger = enable_debugger
        self.log_console = log_console

        self.thrift_port = thrift_port if thrift_port is not None else (9090 + P4Switch.device_id)
        self.device_id = P4Switch.device_id
        P4Switch.device_id += 1

        self.log_dir = "/tmp/bmv2_logs"
        os.makedirs(self.log_dir, exist_ok=True)
        self.logfile = os.path.join(self.log_dir, f"{name}.log")

    def check_switch_started(self, pid):
        for _ in range(SWITCH_START_TIMEOUT * 2):
            if not os.path.exists(os.path.join("/proc", str(pid))):
                return False
            with open(f"/proc/{pid}/status") as f:
                if "zombie" not in f.read().lower():
                    return True
        return False

    def start(self, controllers):
        pathCheck(self.sw_path)

        args = [self.sw_path]
        for port, intf in list(self.intfs.items()):
            if intf.name == "lo":
                continue
            args.extend(["-i", f"{port}@{intf.name}"])

        args.extend(["--device-id", str(self.device_id)])
        args.extend(["--thrift-port", str(self.thrift_port)])

        if self.pcap_dump:
            args.append("--pcap")
        if self.enable_debugger:
            args.append("--debugger")
        if self.log_console:
            args.append("--log-console")
        else:
            args.extend(["--log-file", self.logfile, "--log-flush"])

        args.append(self.json_path)

        info(f"[P4Switch] Starting {self.name}: {' '.join(args)}\n")
        cmd = " ".join(args) + f" > {self.logfile}.stdout 2>&1 &"
        self.cmd(cmd)
        pid_line = self.cmd(f"echo $!")
        self.pid = int(pid_line.strip()) if pid_line.strip().isdigit() else None

        import time
        time.sleep(1)  # give simple_switch a moment to bind its Thrift port

    def stop(self):
        self.cmd(f"kill %{self.sw_path}" if False else "true")
        self.cmd(f"pkill -f 'thrift-port {self.thrift_port}'" if False else "true")
        try:
            self.cmd(f"kill -9 {self.pid}" if self.pid else "true")
        except Exception:
            pass
        Switch.stop(self)

    def describe(self):
        print(f"{self.name} -> Thrift port: {self.thrift_port}  device_id: {self.device_id}")
