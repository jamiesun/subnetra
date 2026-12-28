#!/usr/bin/env python3
"""Run only inside a disposable Linux test environment with network namespaces."""
import json
import os
from pathlib import Path
import selectors
import shutil
import subprocess as sp
import sys
import tempfile

binary = Path(sys.argv[1]).resolve()/'tools/subnetra-ebpf'
space = f'snr-tcx-{os.getpid()}'
ns = ['ip', 'netns', 'exec', space]


def run(*args):
    return sp.check_output(ns + list(args), timeout=5, text=True)


def sample(proc):
    with selectors.DefaultSelector() as sel:
        sel.register(proc.stdout, selectors.EVENT_READ)
        assert sel.select(4), 'no observer sample'
    line = proc.stdout.readline()
    assert line, proc.poll()
    return json.loads(line)


def exercise():
    run('ip', 'link', 'set', 'lo', 'up')
    run('ip', 'link', 'add', 'wan', 'type', 'veth', 'peer', 'name', 'other')
    run('ip', 'link', 'set', 'wan', 'up')
    run('ip', 'link', 'set', 'other', 'up')
    args = ['lo', '18020', '18023']
    with tempfile.TemporaryDirectory() as tmp:
        public = Path(tmp)/binary.name
        shutil.copy(binary, public)
        Path(tmp).chmod(0o711)
        denied = sp.run(ns + ['setpriv', '--reuid=65534', '--regid=65534', '--clear-groups',
                              public, *args], timeout=3, capture_output=True)
        assert denied.returncode and json.loads(denied.stdout)['event'] == 'unavailable'
    for invalid in [['lo', '0'], ['lo', '65536'], ['lo', '1', '1'], ['absent', '18020'], ['lo', '1', '--remote', 'not-an-ip:20']]:
        failed = sp.run(ns + [binary, *invalid], timeout=3, capture_output=True)
        assert failed.returncode and json.loads(failed.stdout)['event'] == 'unavailable'
    echo = """import socket
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as a, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as b:
 a.bind(('127.0.0.1',18020))
 b.bind(('127.0.0.1',18023))
 for x,y in [(a,b),(b,a)]:
  x.sendto(b'abc',y.getsockname())
  y.settimeout(1)
  assert y.recv(10)==b'abc'
"""
    run('python3', '-c', echo)
    for _ in range(2):
        with sp.Popen(ns + [binary, *args], stdout=sp.PIPE, bufsize=0) as observer:
            try:
                initial = sample(observer)
                assert initial['event'] == 'sample', initial
                run('python3', '-c', echo)
                run('python3', '-c', "import socket; socket.socket(2,2).sendto(b'x', ('127.0.0.1', 19191))")
                for attempt in range(4):
                    data = sample(observer)
                    if all(p['tx_packets'] for p in data['ports']):
                        break
                assert [p['port'] for p in data['ports']] == [18020, 18023]
                for p in data['ports']:
                    assert p['rx_packets'] == p['tx_packets'] == 1, p
                    assert p['rx_bytes'] == p['tx_bytes'] == 31, p
                    assert p['last_rx_ns'] and p['last_tx_ns']
                print('PASS: matched both UDP directions, excluded other traffic', flush=True)
            finally:
                observer.kill()
                observer.wait(timeout=2)
        run('python3', '-c', echo)
    with sp.Popen(ns + [binary, *args, '--remote', '127.0.0.1:18023'], stdout=sp.PIPE, bufsize=0) as observer:
        try:
            assert sample(observer)['remote_filtered']
            run('python3', '-c', echo)
            # Overflow one tiny UDP receive queue with a different remote port.
            # TCX matches only the selected tuple. Socket drops span all senders.
            with sp.Popen(ns + ['python3', '-u', '-c', """import socket,time
s=socket.socket(2,2)
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2048)
s.bind(('127.0.0.1',18020))
other=socket.socket(2,2)
for _ in range(100): other.sendto(b'x'*256, s.getsockname())
print('ready')
time.sleep(8)
"""], stdout=sp.PIPE) as receiver:
                try:
                    assert receiver.stdout.readline().strip() == b'ready'
                    for _ in range(4):
                        a, b = sample(observer)['ports']
                        if a['socket_drops']:
                            break
                    assert a['socket_drops'] and a['socket_drops'] > 0, a
                    assert a['rx_packets'] == a['tx_packets'] == 1 and b['tx_packets'] == b['rx_packets'] == 0
                    print('PASS: remote tuple and socket drops measured independently')
                finally:
                    receiver.terminate()
        finally:
            observer.terminate()
    with sp.Popen(ns + [binary, 'wan', '18020'], stdout=sp.PIPE, bufsize=0) as observer:
        try:
            assert sample(observer)['event'] == 'sample'
            run('ip', 'link', 'del', 'wan')
            assert observer.wait(timeout=4) != 0
            assert json.loads(observer.stdout.readlines()[-1])['event'] == 'unavailable'
        finally:
            observer.kill()
    print('PASS: unprivileged denial, invalid requests, forced exit and fresh attach')


sp.check_call(['ip', 'netns', 'add', space])
try:
    exercise()
finally:
    sp.check_call(['ip', 'netns', 'del', space])
