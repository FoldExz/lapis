"""Record the wire with tcpdump for one run, then check it against the schedule.

start() begins a capture on an interface and returns a handle; stop_with_stats() ends it with SIGINT so tcpdump
flushes its stdio buffer, fsyncs the resulting PCAP file to disk, and parses kernel capture statistics.

Measurement and kernel grounding:
- The project records ingress offered load and egress delivery as separate measurement points; this is a
  project-specific measurement design, not a claim that RFC 9411 defines this exact accounting equation.
- tcpdump's -B option sets the OS capture buffer in KiB (default 32768 KiB = 32 MiB). A larger buffer and
  buffered file writes (avoiding -U per-packet write syscalls unless explicitly requested) reduce disk I/O
  stalls during bursts, while the kernel-drop statistic must be collected and must equal zero for a PASS.
"""
from pathlib import Path as _Path
import sys as _sys

_sys.path.insert(0, str(_Path(__file__).resolve().parents[1] / "common"))
import env as _env  # noqa: E402
import os
import re
import select
import signal
import subprocess
import time


def bpf_filter_for(profile, target_ip=None, gateway_ip=None, include_benign=False):
    """Return an appropriate libpcap BPF filter string for the given workload profile."""
    if target_ip is None:
        target_ip = _env.get_env('LAPIS_PROTECTED_IP', '192.168.20.3')
    if gateway_ip is None:
        gateway_ip = _env.get_env('LAPIS_GATEWAY_IP', '192.168.10.2')
    if include_benign:
        return f'host {target_ip} or (arp and host {gateway_ip})'
    if profile == 'arp':
        return f'arp and host {gateway_ip}'
    if profile in ('icmp', 'icmp6'):
        protocol = 'icmp6' if profile == 'icmp6' or ':' in target_ip else 'icmp'
        return f'{protocol} and host {target_ip}'
    if profile in ('syn', 'tcp', 'tcpack', 'synjitter', 'tcpflow_long'):
        return f'tcp and host {target_ip}'
    if profile == 'udp':
        return f'(udp or proto 47) and host {target_ip}'
    if profile in ('dns-amp', 'dns-response', 'udpfrag', 'udpjitter'):
        return f'udp and host {target_ip}'
    if profile == 'ipproto':
        return f'ip and host {target_ip}'
    return f'host {target_ip} or (arp and host {gateway_ip})'


def start(iface, out_path, bpf='udp', buffer_kib=32768, ready_timeout=5.0, extra_args=(),
          packet_buffered=False, snaplen=0):
    if not iface or type(buffer_kib) is not int or buffer_kib <= 0:
        raise ValueError('iface and a positive integer capture buffer are required')
    if type(snaplen) is not int or not 0 <= snaplen <= 262144:
        raise ValueError('invalid capture snaplen')
    os.makedirs(os.path.dirname(out_path) or '.', exist_ok=True)
    cmd = ['tcpdump', '-i', iface, '-n', '-s', str(snaplen), '-B', str(buffer_kib), '-w', out_path]
    if packet_buffered:
        cmd.insert(4, '-U')
    cmd[1:1] = [str(a) for a in extra_args]
    if bpf:
        cmd.append(bpf)
    env = dict(os.environ, LC_ALL='C')
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env)
    deadline = time.monotonic() + ready_timeout
    captured = b''
    try:
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                err = proc.stderr.read() if proc.stderr else b''
                if isinstance(err, bytes):
                    err = err.decode(errors='replace')
                proc.wait()
                raise RuntimeError(f'tcpdump failed to start on {iface}: {(captured.decode(errors="replace") + err)[-400:]}')
            ready, _, _ = select.select([proc.stderr], [], [], max(0, min(.1, deadline - time.monotonic())))
            if ready:
                captured += os.read(proc.stderr.fileno(), 4096)
                if b'listening on ' in captured:
                    proc._lapis_start_stderr = captured.decode(errors='replace')
                    return proc, out_path
                if len(captured) > 65536:
                    raise RuntimeError('excessive tcpdump startup diagnostics')
        raise RuntimeError(f'tcpdump readiness timeout on {iface}')
    except BaseException:
        if proc.poll() is None:
            proc.kill()
        proc.communicate()
        raise


def parse_kernel_drops(stderr_text):
    """Extract tcpdump's kernel-drop counter; return None when evidence is absent."""
    if not stderr_text:
        return None
    m = re.search(r'(\d+)\s+packets?\s+dropped\s+by\s+kernel', stderr_text)
    return int(m.group(1)) if m else None


def parse_capture_stats(stderr_text):
    """Extract (captured, received_by_filter, dropped_by_kernel) from tcpdump stderr."""
    if not stderr_text:
        return {'packets_captured': None, 'packets_received_by_filter': None, 'kernel_drops': None}
    cap = re.search(r'(\d+)\s+packets?\s+captured', stderr_text)
    rcv = re.search(r'(\d+)\s+packets?\s+received\s+by\s+filter', stderr_text)
    drp = re.search(r'(\d+)\s+packets?\s+dropped\s+by\s+kernel', stderr_text)
    return {
        'packets_captured': int(cap.group(1)) if cap else None,
        'packets_received_by_filter': int(rcv.group(1)) if rcv else None,
        'kernel_drops': int(drp.group(1)) if drp else None,
    }


def _fsync_file(path):
    """Ensure the recorded PCAP file and its directory entry are flushed to disk."""
    try:
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        parent = os.path.dirname(os.path.abspath(path))
        if parent and os.path.isdir(parent):
            dfd = os.open(parent, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
    except OSError:
        pass


def stop_with_stats(handle):
    """Stop cleanly, fsync the PCAP file, and return PCAP path plus capture-loss evidence."""
    proc, out_path = handle
    if proc.poll() is None:
        proc.send_signal(signal.SIGINT)
    try:
        _, err = proc.communicate(timeout=20)
        if isinstance(err, bytes):
            err = err.decode(errors='replace')
        err = getattr(proc, '_lapis_start_stderr', '') + err
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        raise RuntimeError('tcpdump did not stop cleanly; capture is incomplete')
    if proc.returncode != 0:
        raise RuntimeError(f'tcpdump exited with status {proc.returncode}; capture is incomplete: {err[-400:]}')
    if not os.path.exists(out_path) or os.path.getsize(out_path) < 24:
        raise RuntimeError(f'empty capture: {out_path} ({err[-200:]})')
    _fsync_file(out_path)
    stats = parse_capture_stats(err)
    drops = stats['kernel_drops']
    if drops is None:
        raise RuntimeError(f'tcpdump did not report capture-drop statistics; refusing incomplete evidence: {err[-400:]}')
    return {
        'path': out_path,
        'kernel_drops': drops,
        'packets_captured': stats['packets_captured'],
        'packets_received_by_filter': stats['packets_received_by_filter'],
        'stderr': err,
        'returncode': proc.returncode,
    }


def stop(handle):
    """Backward-compatible path-only stop; prefer stop_with_stats for evidence runs."""
    return stop_with_stats(handle)['path']
