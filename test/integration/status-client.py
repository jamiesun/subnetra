#!/usr/bin/env python3
"""Run the native client against a private datagram responder on macOS or Linux."""
import json
import os
from pathlib import Path
import socket
import stat
import subprocess as sp
import sys
import tempfile

prefix = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory(dir='/tmp') as tmp, socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as server:
    path = tmp + '/s'
    server.bind(path)
    os.chmod(path, 0o600)
    server.settimeout(3)
    env = dict(os.environ, SUBNETRA_SOCK=path)
    cmd = [prefix/'bin/subnetra', 'status', '--json']
    for respond in [True, False]:
        with sp.Popen(cmd, env=env, stdout=sp.PIPE, stderr=sp.PIPE) as p:
            request, address = server.recvfrom(1024)
            assert request == b'status --json'
            if sys.platform == 'darwin':
                assert stat.S_IMODE(Path(address).parent.stat().st_mode) == 0o700
            if respond:
                server.sendto(b'{"schema_version":1}', address)
            out, err = p.communicate(timeout=4)
            if respond:
                assert p.returncode == 0 and json.loads(out)['schema_version'] == 1, err
            else:
                assert p.returncode == 1 and b'timed out' in err
            if sys.platform == 'darwin':
                assert not Path(address).parent.exists()
    env['SUBNETRA_SOCK'] = '/' + 's' * 110
    assert b'PathTooLong' in sp.run(cmd, env=env, capture_output=True).stderr
print('PASS: native UDS reply, timeout, cleanup and overlong path')
