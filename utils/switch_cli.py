#!/usr/bin/env python3
"""
switch_cli.py
=============
Small helper around BMv2's `simple_switch_CLI` (a Thrift client shipped
with behavioral-model). This is the direct replacement for shelling out
to `ovs-ofctl` / `ovs-vsctl` against an OVS bridge.

    ovs-ofctl add-flow s7 priority=65000,ip,nw_src=X,actions=drop
        becomes
    simple_switch_CLI --thrift-port <port>  <<  "table_add blocklist pluto_block X => <idx>"

NOTE: simple_switch_CLI is itself a Python script (shebang: #!/usr/bin/env python3).
When run via subprocess with just the binary name, the system's /usr/bin/env python3
is used — which may NOT have the 'thrift' package installed (e.g. when running under
pyenv or a virtualenv). We therefore invoke it explicitly under sys.executable so it
always runs under the same interpreter that has thrift available.
"""

import os
import shutil
import subprocess
import sys


def _find_simple_switch_CLI() -> str:
    """
    Locate simple_switch_CLI, preferring the bin/ dir next to sys.executable
    (covers pyenv, venv, and local BMv2 installs) before falling back to PATH.
    """
    # 1. Same bin/ directory as our Python interpreter (most reliable)
    candidate = os.path.join(os.path.dirname(sys.executable), "simple_switch_CLI")
    if os.path.isfile(candidate):
        return candidate

    # 2. System PATH
    found = shutil.which("simple_switch_CLI")
    if found:
        return found

    raise RuntimeError(
        "simple_switch_CLI not found next to Python executable or on PATH.\n"
        "Install BMv2 (p4lang/behavioral-model) so its CLI tools are available."
    )


def run_cli(thrift_port: int, commands: list[str], timeout: float = 5.0) -> str:
    """Send a batch of commands to a running simple_switch's Thrift CLI.

    Returns the CLI's combined stdout+stderr so callers can detect errors.
    Returns "" on timeout (switch not yet ready).
    """
    payload = "\n".join(commands) + "\n"
    cli_bin = _find_simple_switch_CLI()
    try:
        result = subprocess.run(
            # Invoke via sys.executable so the correct Python (with thrift) is used,
            # regardless of what /usr/bin/env python3 resolves to on this machine.
            [sys.executable, cli_bin, "--thrift-port", str(thrift_port)],
            input=payload, text=True, capture_output=True, timeout=timeout,
        )
        # Merge stdout + stderr: CLI errors are often on stderr, successes on stdout
        return result.stdout + (result.stderr or "")
    except subprocess.TimeoutExpired:
        return ""


def add_forward_entry(thrift_port: int, dst_ip: str, dst_mac: str, src_mac: str, egress_port: int):
    """Static L3 route: dst_ip/32 -> rewrite MACs, send out egress_port."""
    cmd = (f"table_add ipv4_lpm ipv4_forward {dst_ip}/32 "
           f"=> {dst_mac} {src_mac} {egress_port}")
    return run_cli(thrift_port, [cmd])


def add_blocklist_entry(thrift_port: int, src_ip: str, counter_idx: int):
    """PLUTO mitigation: unconditionally drop this attacker source IP."""
    cmd = f"table_add blocklist pluto_block {src_ip} => {counter_idx}"
    return run_cli(thrift_port, [cmd])


def dump_blocklist(thrift_port: int) -> str:
    return run_cli(thrift_port, ["table_dump blocklist"])


def dump_forwarding(thrift_port: int) -> str:
    return run_cli(thrift_port, ["table_dump ipv4_lpm"])
