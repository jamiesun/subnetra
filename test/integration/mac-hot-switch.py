#!/usr/bin/env python3
"""Temporary native utun and UDP loopback fixture. Never set addresses or routes."""
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess as sp
import sys
import tempfile
import time

assert sys.platform == 'darwin'
binary = Path(sys.argv[1]).resolve()/'bin'
os.umask(0o077)
with tempfile.TemporaryDirectory(dir='/tmp') as tmp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as hub:
    hub.bind(('127.0.0.1', 0))
    hub.settimeout(4)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as a, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as b:
        for s in (a, b):
            s.bind(('0.0.0.0', 0))
        ports = [s.getsockname()[1] for s in (a, b)]
    cfg = Path(tmp)/'spoke.json'
    key = secrets.token_hex(32)  # Fresh per test and discarded with the private fixture.
    cfg.write_text(json.dumps(dict(role='spoke', local_id=2, virtual_subnet='10.90.0.0/24',
                                   local_tun_ip='10.90.0.2/24', listen_ports=ports, pin_spoke_tx=True,
                                   keepalive_secs=1, peers=[dict(id=1, psk=key,
                                   endpoint=f'127.0.0.1:{hub.getsockname()[1]}', allowed_src='10.90.0.0/24')])))
    env = dict(os.environ, SUBNETRA_SOCK=tmp+'/control.sock')
    def cli(*args):
        return sp.check_output([binary/'subnetra', *map(str, args)], env=env, timeout=4)
    proc = sp.Popen([binary/'subnetrad', '--config', cfg], env=env, cwd=tmp)
    try:
        for _ in range(120):
            if Path(env['SUBNETRA_SOCK']).exists() or proc.poll() is not None:
                break
            time.sleep(.025)
        assert proc.poll() is None
        first = json.loads(cli('status', '--json'))
        assert first['tun'].startswith('utun') and first['standby_port'] == ports[1]
        for step, i in enumerate([0, 1, 0]):
            if step:
                assert cli('port', 'switch', first['started_ns'], ports[1-i], ports[i]) == b'switched\n'
            assert hub.recvfrom(2048)[1][1] == ports[i]
            current = json.loads(cli('status', '--json'))
            assert current['started_ns'] == first['started_ns'] and current['tun'] == first['tun']
            assert current['listen_port'] == current['peers'][0]['local_port'] == ports[i]
            assert proc.poll() is None
        print('PASS: same macOS process and utun, loopback keepalives on primary, standby and primary')
    finally:
        if proc.poll() is None:
            proc.terminate()
        proc.wait(timeout=3)
