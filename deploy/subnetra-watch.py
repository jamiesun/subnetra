#!/usr/bin/env python3
"""External, opt-in two-port recovery for a single supervised Subnetra spoke."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess as sp
import sys
import tempfile
import time

COOLDOWN = 1800
PORTS = re.compile(rb'"listen_ports"\s*:\s*\[\s*([0-9]+)(\s*,\s*)([0-9]+)\s*\]')
ERRORS = (OSError, ValueError, KeyError, TypeError, IndexError, sp.SubprocessError)


def require(ok):
    if not ok:
        raise ValueError('watch precondition failed')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def swap_ports(raw):
    """An involution. The journal needs only digests, never a PSK or config copy."""
    matches = list(PORTS.finditer(raw))
    require(len(matches) == 1)
    m = matches[0]
    ports = [int(m[1]), int(m[3])]
    require(ports == json.loads(raw)['listen_ports'] and ports[0] != ports[1])
    require(all(0 < p <= 65535 for p in ports))
    return raw[:m.start(1)] + m[3] + m[2] + m[1] + raw[m.end(3):]


def read_private(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
            and info.st_size <= 65536)
    return path.read_bytes()


def replace(path, data, expected=None, validate=None):
    """Stage and sync in the same private directory. All writers must take the lock."""
    fd, name = tempfile.mkstemp(dir=path.parent, prefix='.watch-')
    temp = Path(name)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if validate:
            validate(temp)
        if expected is not None:
            require(read_private(path) == expected)
        os.replace(temp, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temp.unlink(missing_ok=True)


class Journal:
    def __init__(self, config):
        self.path = config
        self.file = config.with_name(config.name + '.watch.json')
        try:
            state = json.loads(read_private(self.file))
        except FileNotFoundError:
            state = dict(pending=None, until=0)
        self.pending = state['pending']
        self.until = state['until']

    def save(self, pending):
        state = dict(pending=pending, until=self.until)
        replace(self.file, json.dumps(state).encode())
        self.pending = pending

    def prepare(self, before, after, hot=False):
        require(not self.pending and time.time() >= self.until)
        self.until = time.time() + COOLDOWN
        self.save(dict(old=digest(before), new=digest(after), restoring=False, hot=hot))

    def rollback(self, restart, validate=None):
        p = self.pending
        require(p and not p['restoring'])
        raw = read_private(self.path)
        if digest(raw) == p['new']:
            old = swap_ports(raw)
            require(digest(old) == p['old'])
            replace(self.path, old, raw, validate)
        require(digest(read_private(self.path)) == p['old'])
        # A failed or interrupted rollback restart needs operator attention.
        self.save(dict(p, restoring=True))
        restart()
        self.save(None)


class Guard:
    def __init__(self):
        self.identity = None
        self.armed = False
        self.misses = 0
        self.last = 0
        self.tx = 0

    def step(self, sample, revision, results, witness, now):
        peer = sample['peers'][0]
        identity = (revision, sample['started_ns'], sample['tun'], peer['local_port'])
        if identity != self.identity or not 0 < now - self.last <= 5:
            self.armed = False
            self.misses = 0
        sent = peer['tx_packets'] > self.tx
        self.identity, self.last, self.tx = identity, now, peer['tx_packets']
        if all(results):
            self.armed = True
            self.misses = 0
            return 'healthy'
        if any(results) or not self.armed or not witness or not sent:
            self.misses = 0
            if any(results):
                return 'partial'
            if not self.armed:
                return 'unarmed'
            return 'underlay_unknown' if not witness else 'no_egress'
        self.misses += 1
        return 'switch' if self.misses >= 3 else 'suspect'


def event(name, **fields):
    print(json.dumps(dict(event=name, at=int(time.time()), **fields)), flush=True)


def command(argv, **kwargs):
    return sp.run(argv, timeout=15, check=True, stdout=sp.PIPE, stderr=sp.DEVNULL,
                  stdin=sp.DEVNULL, **kwargs).stdout


def ping(tun, address, fast=False, integer_ping=False):
    # Darwin waits one send interval before its final reply window, even
    # with -c 1. Shorten that interval without sending more packets per probe.
    if sys.platform == 'darwin':
        flags = ['-b', tun, '-i', '0.02', '-W', '250' if fast else '700']
    else:
        window = '0.25' if fast else '0.7'
        flags = ['-I', tun, '-W', '1' if integer_ping else window]
    # On macOS, waiting on pipe EOF avoids timed waitpid polling after ping
    # exits. Output is bounded by -c 1 and never interpreted as a reply.
    output = sp.PIPE if fast or sys.platform == 'darwin' else sp.DEVNULL
    result = sp.run(['ping', '-n', '-c', '1', *flags, address], timeout=2,
                    stdout=output, stderr=sp.DEVNULL)
    # Tool/config errors must never be counted as lost replies.
    require(result.returncode in (0, 2 if sys.platform == 'darwin' else 1))
    return result.returncode == 0


def mac_status(path):
    """Avoid spawning the CLI twice per 100 ms sample. Never reuse a reply address."""
    with tempfile.TemporaryDirectory(dir='/tmp') as private, \
            socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as client:
        reply = private + '/r'
        client.bind(reply)
        os.chmod(reply, 0o600)
        client.settimeout(0.5)
        client.connect(str(path))
        request = b'status --json'
        require(client.send(request) == len(request))
        data, sender = client.recvfrom(65537)
        require(sender == str(path) and len(data) <= 65536)
        return data


def icmp_checksum(packet):
    # Fixed, even-length ICMP echo messages in network byte order.
    total = sum(int.from_bytes(packet[i:i+2], 'big') for i in range(0, len(packet), 2))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return 0xffff - total


def mac_echo(tun, address, window):
    """One interface-bound Darwin ICMP datagram. Only a missed reply is loss."""
    peer = socket.inet_aton(address)
    # Darwin delivers other callers' ICMP replies too. Match the complete
    # identifier, sequence and random payload, even across overlapping probes.
    token = os.urandom(20)
    request = b'\x08\x00\x00\x00' + token
    request = request[:2] + icmp_checksum(request).to_bytes(2, 'big') + token
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP) as sock:
        sock.setsockopt(socket.IPPROTO_IP, 25, socket.if_nametoindex(tun))  # Darwin IP_BOUND_IF
        sock.connect((address, 0))
        sock.settimeout(window)
        require(sock.send(request) == len(request))
        deadline = time.monotonic() + window
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            sock.settimeout(remaining)
            try:
                packet = sock.recv(256)
            except socket.timeout:
                return False
            if (len(packet) < 20 or packet[0] >> 4 != 4 or packet[9] != socket.IPPROTO_ICMP
                    or packet[12:16] != peer):
                continue
            offset = (packet[0] & 15) * 4
            if offset < 20 or len(packet) != offset + len(request):
                continue
            reply = packet[offset:]
            if reply[:2] == b'\x00\x00' and reply[4:] == token and icmp_checksum(reply) == 0:
                return True


def poll_delay(state, elapsed, fast=False, mac=False):
    if mac and state in ('healthy', 'suspect', 'partial'):
        return max(0, 0.1 - elapsed)
    if fast and state in ('healthy', 'suspect'):
        return max(0, 0.25 - elapsed)
    if sys.platform == 'darwin' and state in ('healthy', 'suspect'):
        # A missed pair already took longer than the sampling period.
        return max(0, 0.5 - elapsed)
    return max(0.1, 1 - elapsed)


class Watch:
    def __init__(self, args):
        self.args = args
        self.guard = Guard()
        self.journal = Journal(args.config)
        self.mac = getattr(args, 'mac_low_latency', False)
        self.pool = ThreadPoolExecutor(max_workers=3 if self.mac else 2)
        self.evidence = {}
        self.first_miss = None

    @property
    def hot(self):
        return getattr(self.args, 'hot_switch', False)

    def status(self, config, reconcile=False):
        info = self.args.socket.lstat()
        require(stat.S_ISSOCK(info.st_mode) and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o600)
        if self.mac:
            raw = mac_status(self.args.socket)
        else:
            raw = command([self.args.bin_dir/'subnetra', 'status', '--json'],
                          env=dict(os.environ, SUBNETRA_SOCK=str(self.args.socket)))
        s = json.loads(raw)
        require(s['schema_version'] == 1 and s['local_id'] == config['local_id']
                and s['started_ns'] > 0 and (reconcile or s['listen_port'] == config['listen_ports'][0])
                and len(s['peers']) == 1 and s['tun'])
        if self.hot:
            ports = config['listen_ports']
            require(len(ports) == 2 and {s['listen_port'], s.get('standby_port')} == set(ports))
        if self.args.apply:
            require(s.get('pin_spoke_tx') is True and config.get('pin_spoke_tx') is True)
        p = s['peers'][0]
        require(p['id'] == config['peers'][0]['id'] and p['local_port'] == s['listen_port']
                and p['endpoint'] == config['peers'][0]['endpoint'])
        return s

    def validate(self, file):
        command([self.args.bin_dir/'subnetrad', '--check', '--config', file])

    def probes(self, status, window=0.11):
        if self.mac:
            jobs = [self.pool.submit(mac_echo, status['tun'], target, window)
                    for target in self.args.target]
        else:
            jobs = [self.pool.submit(ping, status['tun'], target, self.args.fast_probes,
                                     self.args.linux_integer_ping) for target in self.args.target]
        return tuple(job.result() for job in jobs)

    def witness(self, config):
        address = config['peers'][0]['endpoint'].split(':')[0]
        try:
            with socket.create_connection((address, self.args.witness_port), timeout=0.5):
                return True
        except OSError:
            return False

    def restart(self):
        # The operator's synchronous supervisor hook must also restore TUN routes.
        config = json.loads(read_private(self.args.config))
        command([self.args.restart_hook])
        return self.status(config)

    def switch(self, current, target):
        require(current['standby_port'] == target)
        reply = command([self.args.bin_dir/'subnetra', 'port', 'switch', str(current['started_ns']),
                         str(current['listen_port']), str(target)],
                        env=dict(os.environ, SUBNETRA_SOCK=str(self.args.socket)))
        require(reply == b'switched\n')

    def restore_port(self):
        # The reply may have been lost, or the daemon may have booted from
        # either side of the atomic rename. Reconcile before sending a command.
        cfg = json.loads(read_private(self.args.config))
        live = self.status(cfg, reconcile=True)
        target = cfg['listen_ports'][0]
        if live['listen_port'] != target:
            self.switch(live, target)
            self.status(cfg)

    def rollback(self):
        require(self.journal.pending.get('hot', False) == self.hot)
        self.journal.rollback(self.restore_port if self.hot else self.restart, self.validate)

    def recover(self, raw, before):
        cfg = json.loads(raw)
        candidate = swap_ports(raw)
        # Validate before recording intent. Recheck identity and reachability right
        # before activation, so a late recovery or operator edit cancels the change.
        def check(path):
            self.validate(path)
            live = self.status(cfg)
            require(live['started_ns'] == before['started_ns'] and live['tun'] == before['tun'])
            if self.mac:
                witness = self.pool.submit(self.witness, cfg)
                replies = self.probes(live, window=0.16)
                require(witness.result() and not any(replies))
            else:
                require(self.witness(cfg) and not any(self.probes(live)))
            final = self.status(cfg)
            require(final['started_ns'] == live['started_ns'] and final['tun'] == live['tun']
                    and final['peers'][0]['tx_packets'] > live['peers'][0]['tx_packets'])
            require(read_private(self.args.config) == raw)
            self.journal.prepare(raw, candidate, hot=self.hot)

        recheck_start = time.monotonic()
        try:
            replace(self.args.config, candidate, raw, check)
            restart_start = time.monotonic()
            if self.hot:
                updated = json.loads(candidate)
                self.switch(before, updated['listen_ports'][0])
                active = self.status(updated)
                require(active['started_ns'] == before['started_ns'] and active['tun'] == before['tun'])
            else:
                active = self.restart()
                require(active['started_ns'] != before['started_ns'])
            verify_start = time.monotonic()
            require(all(self.probes(active, window=0.25)))
            verified = self.status(json.loads(candidate))
            require(verified['started_ns'] == active['started_ns'] and
                    verified['peers'][0].get('last_rx_port') == active['listen_port'] and
                    verified['peers'][0]['rx_packets'] > active['peers'][0]['rx_packets'] and
                    verified['peers'][0]['tx_packets'] > active['peers'][0]['tx_packets'])
            require(read_private(self.args.config) == candidate)
        except ERRORS:
            if not self.journal.pending:
                return 'cancelled'
            self.rollback()
            return 'rolled_back'
        self.journal.save(None)
        self.evidence = dict(old_port=before['listen_port'], port=active['listen_port'],
                             tx=verified['peers'][0]['tx_packets'], rx=verified['peers'][0]['rx_packets'],
                             recheck_ms=round(1000 * (restart_start - recheck_start)),
                             restart_ms=0 if self.hot else round(1000 * (verify_start - restart_start)),
                             switch_ms=round(1000 * (verify_start - restart_start)) if self.hot else 0,
                             verify_ms=round(1000 * (time.monotonic() - verify_start)))
        return 'recovered'

    def tick(self):
        raw = read_private(self.args.config)
        cfg = json.loads(raw)
        require(cfg['role'] in ('spoke', 'routed_spoke') and len(cfg['peers']) == 1)
        swap_ports(raw)
        net = ipaddress.IPv4Network(cfg['virtual_subnet'])
        local = ipaddress.IPv4Interface(cfg['local_tun_ip']).ip
        require(all(ipaddress.IPv4Address(t) in net and ipaddress.IPv4Address(t) != local
                    for t in self.args.target))
        require(ipaddress.IPv4Address(cfg['peers'][0]['endpoint'].split(':')[0]) not in net)
        s = self.status(cfg)
        probe_start = time.monotonic()
        # Avoid TCP traffic while healthy. After the first confirmed miss,
        # overlap each fresh witness with its pair instead of adding an RTT.
        pending = self.pool.submit(self.witness, cfg) if self.mac and self.guard.misses else None
        results = self.probes(s)
        after = self.status(cfg)
        require(after['started_ns'] == s['started_ns'] and after['tun'] == s['tun'])
        witness = None
        if not any(results):
            witness = pending.result() if pending else self.witness(cfg)
        state = self.guard.step(after, digest(raw), results, witness, time.monotonic())
        peer = after['peers'][0]
        self.evidence = dict(port=peer['local_port'], replies=sum(results), witness=witness,
                             tx=peer['tx_packets'], rx=peer['rx_packets'], misses=self.guard.misses)
        if self.guard.misses == 1:
            self.first_miss = probe_start
        if state != 'switch':
            return state
        if not self.args.apply:
            return 'would_switch'
        if time.time() < self.journal.until:
            return 'cooldown'
        event('attempt', port=after['listen_port'],
              detection_ms=round(1000 * (time.monotonic() - self.first_miss)))
        self.guard = Guard()
        return self.recover(raw, after)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--socket', type=Path, required=True)
    parser.add_argument('--bin-dir', type=Path, default=Path('/usr/local/bin'))
    parser.add_argument('--target', required=True, nargs=2, metavar=('FIRST', 'SECOND'))
    parser.add_argument('--witness-port', required=True, type=int)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--restart-hook', type=Path)
    mode.add_argument('--hot-switch', action='store_true', help='Use the live two-port UDS command')
    timing = parser.add_mutually_exclusive_group()
    timing.add_argument('--linux-integer-ping', action='store_true', help='Use -W 1 on older Linux ping')
    timing.add_argument('--fast-probes', action='store_true', help='250 ms probes for low-latency paths')
    timing.add_argument('--mac-low-latency', action='store_true',
                        help='macOS only, 100 ms sampling for low-latency paths with live switching')
    parser.add_argument('--apply', action='store_true', help='Enable validated recovery and rollback')
    args = parser.parse_args()
    require(os.geteuid() == 0 and 0 < args.witness_port <= 65535 and len(set(args.target)) == 2)
    os.umask(0o077)
    os.environ['PATH'] = '/usr/bin:/bin:/usr/sbin:/sbin'
    for path in [args.config, args.socket, args.bin_dir/'subnetra', args.bin_dir/'subnetrad']:
        require(path.is_absolute())
    parent = args.config.parent.stat()
    require(parent.st_uid == 0 and stat.S_IMODE(parent.st_mode) == 0o700)
    for exe in (args.bin_dir/'subnetra', args.bin_dir/'subnetrad'):
        binary = exe.lstat()
        require(stat.S_ISREG(binary.st_mode) and binary.st_uid == 0 and not binary.st_mode & 0o022)
    require(not args.mac_low_latency or (sys.platform == 'darwin' and args.hot_switch))
    require(not args.fast_probes or args.hot_switch)
    require(not args.linux_integer_ping or sys.platform == 'linux')
    if args.apply and not args.hot_switch:
        require(args.restart_hook and args.restart_hook.is_absolute())
        hook = args.restart_hook.lstat()
        require(stat.S_ISREG(hook.st_mode) and hook.st_uid == 0 and not hook.st_mode & 0o022)
    # One writer for this config, including recovery after a process interruption.
    lock = os.open(str(args.config) + '.watch.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    watcher = Watch(args)
    if watcher.journal.pending:
        require(args.apply)
        watcher.rollback()
        event('interrupted_rollback')
    last = None
    while True:
        start = time.monotonic()
        try:
            state = watcher.tick()
        except ERRORS:
            if watcher.journal.pending:
                raise
            watcher.guard = Guard()
            watcher.evidence = {}
            state = 'unavailable'
        if state != last:
            event(state, **watcher.evidence)
            last = state
        time.sleep(poll_delay(state, time.monotonic() - start, args.fast_probes, args.mac_low_latency))


if __name__ == '__main__':
    try:
        main()
    except ERRORS as exc:
        event('blocked', reason=type(exc).__name__)
        sys.exit(1)
