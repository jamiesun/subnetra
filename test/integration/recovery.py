#!/usr/bin/env python3
"""Linux netns recovery acceptance. Run in a disposable privileged container."""
import json
import os
from pathlib import Path
import secrets
import selectors
import shutil
import subprocess as sp
import sys
import tempfile
import time

prefix = Path(sys.argv[1]).resolve()
bin_dir = prefix/'bin'
tool = Path(__file__).resolve().parents[2]/'deploy/subnetra-watch.py'
spaces = []
processes = []


def ns(i, *args):
    return ['ip', 'netns', 'exec', spaces[i-1], *args]


def run(*cmd, **kwargs):
    return sp.check_output(cmd, timeout=8, text=True, **kwargs)


def start(*cmd, **kwargs):
    p = sp.Popen(cmd, **kwargs)
    processes.append(p)
    return p


def wait(check, seconds=6):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return
        time.sleep(0.05)
    raise AssertionError('timeout: ' + str(check))


def ping(i, j):
    return sp.call(ns(i, 'ping', '-c1', '-W', '0.3', f'10.0.0.{j}'),
                   stdout=sp.DEVNULL, stderr=sp.DEVNULL) == 0


def status(i):
    return json.loads(run(*ns(i, 'env', f'SUBNETRA_SOCK={work}/{i}.sock', bin_dir/'subnetra', 'status', '--json')))


def nft(rules):
    run(*ns(1, 'nft', '-f', '-'), input=rules + '\n')


def boot():
    keys = {i: secrets.token_hex(32) for i in range(2, 5)}
    for i in range(1, 5):
        name = f'watch-{os.getpid()}-{i}'
        run('ip', 'netns', 'add', name)
        spaces.append(name)
        run(*ns(i, 'ip', 'link', 'set', 'lo', 'up'))
        if i == 1:
            run(*ns(1, 'ip', 'link', 'add', 'br0', 'type', 'bridge'))
            dev = 'br0'
        else:
            run(*ns(1, 'ip', 'link', 'add', f'p{i}', 'type', 'veth', 'peer', 'name', 'wan', 'netns', name))
            run(*ns(1, 'ip', 'link', 'set', f'p{i}', 'master', 'br0', 'up'))
            dev = 'wan'
        run(*ns(i, 'ip', 'addr', 'add', f'10.50.1.{i}/24', 'dev', dev))
        run(*ns(i, 'ip', 'link', 'set', dev, 'up'))
        cfg = dict(role='hub' if i == 1 else 'spoke', local_id=i, virtual_subnet='10.0.0.0/24',
                   listen_ports=[18020, 18023] if i == 2 else [18020])
        if i == 2:
            cfg['pin_spoke_tx'] = True
        if i == 1:
            cfg['peers'] = [dict(id=n, psk=k, allowed_src=f'10.0.0.{n}/32') for n, k in keys.items()]
        else:
            cfg.update(local_tun_ip=f'10.0.0.{i}/24', local_routes=[f'10.0.0.{i}/32'],
                       peers=[dict(id=1, psk=keys[i], allowed_src='10.0.0.0/24', endpoint='10.50.1.1:18020')])
        path = work/f'{i}.json'
        path.write_text(json.dumps(cfg) + '\n')
        path.chmod(0o600)
        hook = work/f'start{i}'
        hook.write_text(f'''#!/bin/sh
set -eu
cd {work}
if test -f {i}.pid; then
  kill "$(cat {i}.pid)"
  while ip link show snr0 >/dev/null 2>&1; do sleep .02; done
fi
export SUBNETRA_SOCK=$PWD/{i}.sock
{bin_dir}/subnetrad --config {path} >>{i}.log 2>&1 </dev/null &
echo $! >{i}.pid
until ip link show snr0 >/dev/null 2>&1 && {bin_dir}/subnetra status --json >/dev/null 2>&1; do sleep .02; done
ip link set snr0 mtu 1400 up
ip addr add 10.0.0.{i}/24 dev snr0
''')
        hook.chmod(0o700)
        run(*ns(i, hook))
    wait(lambda: ping(3, 2) or ping(2, 3))
    wait(lambda: ping(4, 2))
    assert ping(2, 3) and ping(2, 4)


def exercise():
    config = work/'2.json'
    original = config.read_bytes()
    watcher = ns(2, 'python3', '-I', tool, '--bin-dir', bin_dir, '--config', config, '--socket',
                 work/'2.sock', '--target', '10.0.0.3', '10.0.0.4', '--witness-port', '15432',
                 '--restart-hook', work/'start2', '--apply')
    nobody = ['setpriv', '--reuid=65534', '--regid=65534', '--clear-groups']
    # A private checkout can block the interpreter before the watcher runs.
    # Stage only public executables, leaving the config and socket private.
    with tempfile.TemporaryDirectory(dir='/tmp') as directory:
        public = Path(directory)
        script = public/tool.name
        client = public/'subnetra'
        shutil.copyfile(tool, script)
        shutil.copyfile(bin_dir/'subnetra', client)
        script.chmod(0o644)
        client.chmod(0o755)
        public.chmod(0o711)
        denied = sp.run(nobody + ['python3', '-I', script, *watcher[7:]], capture_output=True)
        assert denied.returncode == 1 and json.loads(denied.stdout)['event'] == 'blocked'
        denied = sp.run(nobody + ['env', f'SUBNETRA_SOCK={work}/2.sock', client,
                                  'status', '--json'], capture_output=True)
        assert denied.returncode == 1 and b'subnetra:' in denied.stderr
        denied = sp.run(nobody + ['env', f'SUBNETRA_SOCK={work}/2.sock', client, 'port', 'switch',
                                  str(status(2)['started_ns']), '18020', '18023'], capture_output=True)
        assert denied.returncode == 1 and status(2)['listen_port'] == 18020
    assert config.read_bytes() == original
    log = work/'events'

    def begin(apply=True):
        cmd = watcher if apply else watcher[:-3]
        with log.open('w') as f:
            proc = start(*cmd, stdout=f)
        wait(lambda: 'healthy' in log.read_text())
        return proc

    def witness():
        server = start(*ns(1, 'python3', '-c', '''import socket
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("10.50.1.1", 15432))
s.listen()
while True: s.accept()[0].close()'''))
        time.sleep(.2)
        assert server.poll() is None
        return server

    def hot_trial(trial):
        before = status(2)
        pid = (work/'2.pid').read_text()
        link = ns(2, 'ip', '-o', 'link', 'show', 'snr0')
        route = ns(2, 'ip', 'route', 'show', 'dev', 'snr0')
        snapshot = run(*link), run(*route)
        state = work/'2.json.watch.json'
        def unchanged():
            assert status(2)['started_ns'] == before['started_ns']
            assert (work/'2.pid').read_text() == pid and snapshot == (run(*link), run(*route))
        def switch(i, epoch, old, new, ok=False):
            result = sp.run(ns(i, 'env', f'SUBNETRA_SOCK={work}/{i}.sock', bin_dir/'subnetra',
                               'port', 'switch', str(epoch), str(old), str(new)), capture_output=True, timeout=3)
            assert result.returncode == (0 if ok else 1)
            assert result.stdout.strip() == (b'switched' if ok else b'rejected')
        assert before['standby_port'] == 18023
        switch(1, status(1)['started_ns'], 18020, 18023)
        switch(2, before['started_ns'] - 1, 18020, 18023)
        switch(2, before['started_ns'], 18020, 18024)
        assert status(2)['listen_port'] == 18020
        tcp = witness()
        # Keep the same overlay TCP socket alive across the fault.
        server = start(*ns(3, 'python3', '-u', '-c', """import socket
with socket.socket() as s:
 s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
 s.bind(('10.0.0.3', 15555))
 s.listen()
 print('ready')
 c,_=s.accept()
 while data:=c.recv(32): c.sendall(data)
"""), stdout=sp.PIPE)
        def read_line(child):
            with selectors.DefaultSelector() as sel:
                sel.register(child.stdout, selectors.EVENT_READ)
                assert sel.select(6), 'TCP stream timed out'
            return child.stdout.readline()
        assert read_line(server).strip() == b'ready'
        client = start(*ns(2, 'python3', '-u', '-c', """import socket,sys
with socket.create_connection(('10.0.0.3',15555),4) as s:
 for line in sys.stdin.buffer:
  s.sendall(line)
  sys.stdout.buffer.write(s.recv(len(line),socket.MSG_WAITALL))
"""), stdin=sp.PIPE, stdout=sp.PIPE)
        def echo(line):
            client.stdin.write(line)
            client.stdin.flush()
            assert read_line(client) == line
        echo(b'before\n')
        cmd = watcher[:-3] + ['--hot-switch', '--fast-probes', '--apply']
        def begin_hot():
            with log.open('w') as f:
                child = start(*cmd, stdout=f)
            wait(lambda: 'healthy' in log.read_text())
            return child
        observer = None
        if os.getenv('SUBNETRA_TEST_EBPF') == '1':
            observer = start(*ns(2, prefix/'tools/subnetra-ebpf', 'wan', '18020', '18023',
                                 '--remote', '10.50.1.1:18020'), stdout=sp.PIPE, bufsize=0)
            def sample():
                with selectors.DefaultSelector() as sel:
                    sel.register(observer.stdout, selectors.EVENT_READ)
                    assert sel.select(4), 'no TCX sample'
                return json.loads(observer.stdout.readline())['ports']
            sample()
            assert ping(2, 3)
            old, new = sample()
            assert old['rx_packets'] and old['tx_packets'] and not new['tx_packets']
        proc = begin_hot()
        inbound = start(*ns(3, 'ping', '-i', '0.02', '-w', '8', '10.0.0.2'), stdout=sp.DEVNULL)
        time.sleep(trial * 0.075)
        t0 = time.monotonic()
        nft('table ip hot { chain input { type filter hook input priority 0; ip saddr 10.50.1.2 udp sport 18020 drop; }; }')
        wait(lambda: 'suspect' in log.read_text())
        echo(b'during\n')
        wait(lambda: 'recovered' in log.read_text())
        assert ping(2, 4) and ping(3, 2)
        print(f'PASS: hot recovery with TCP echo and verified round trips in {time.monotonic()-t0:.3f}s')
        unchanged()
        assert status(2)['peers'][0]['tx_packets'] > before['peers'][0]['tx_packets']
        assert status(2)['standby_port'] == 18020 and status(2)['listen_port'] == 18023
        assert json.loads(config.read_bytes())['listen_ports'] == [18023, 18020]
        assert json.loads(state.read_bytes())['pending'] is None
        if observer:
            for _ in range(4):
                old, new = sample()
                if new['rx_packets'] and new['tx_packets']:
                    break
            assert new['rx_packets'] and new['tx_packets'], new
            assert new['last_tx_ns'] > old['last_tx_ns']
            observer.kill()
            observer.wait(timeout=2)
            echo(b'after-detach\n')
            unchanged()
            print('PASS: live TCX port transition, same tunnel and TCP stream after observer exit')
        switch(2, before['started_ns'], 18020, 18023)
        for child in (proc, inbound, client, server):
            child.terminate()
            child.wait(timeout=3)
        nft('flush chain ip hot input')
        # Reset only the lab journal, then fail both paths during verification.
        state.unlink()
        baseline = config.read_bytes()
        proc = begin_hot()
        nft('add rule ip hot input ip saddr 10.50.1.2 udp sport { 18020, 18023 } drop')
        wait(lambda: 'rolled_back' in log.read_text())
        unchanged()
        assert config.read_bytes() == baseline and status(2)['listen_port'] == 18023
        assert json.loads(state.read_bytes())['pending'] is None
        nft('delete table ip hot')
        wait(lambda: ping(2, 3))
        for child in (proc, tcp):
            child.terminate()
            child.wait(timeout=3)
        state.unlink()
        switch(2, before['started_ns'], 18023, 18020, ok=True)
        config.write_bytes(original)
        assert ping(2, 3) and ping(2, 4)
        unchanged()
        print('PASS: hot rollback, same PID, interface, route, stale command and role rejection')

    # Vary the starting phase in repeated lab trials. Always run the legacy
    # restart tests as well, regardless of the number of hot trials.
    for trial in range(3):
        hot_trial(trial)
    epoch = status(2)['started_ns']
    observer = begin(apply=False)
    witness_proc = witness()
    nft('table ip fault { chain out { type filter hook input priority 0; ip saddr 10.50.1.2 udp sport 18020 drop; }; }')
    wait(lambda: 'would_switch' in log.read_text(), 8)
    assert status(2)['started_ns'] == epoch and config.read_bytes() == original
    assert not (work/'2.json.watch.json').exists()
    nft('delete table ip fault')
    for child in [observer, witness_proc]:
        child.terminate()
        child.wait(timeout=3)
    print('PASS: observe-only mode left the configuration and daemon unchanged')
    proc = begin()
    assert sp.call(watcher, stdout=sp.DEVNULL, timeout=2) == 1
    assert status(2)['peers'][0]['local_port'] == 18020
    # The hub remains reachable. Suppress just one target's replies.
    run(*ns(3, 'nft', '-f', '-'), input='table ip mute { chain out { type filter hook output priority 0; ip protocol icmp drop; }; }\n')
    wait(lambda: 'partial' in log.read_text())
    run(*ns(3, 'nft', 'delete', 'table', 'ip', 'mute'))
    nft('table ip fault { chain out { type filter hook input priority 0; ip saddr 10.50.1.2 udp sport 18020 drop; }; }')
    wait(lambda: 'underlay_unknown' in log.read_text())
    assert status(2)['started_ns'] == epoch
    nft('flush chain ip fault out')
    wait(lambda: log.read_text().count('healthy') >= 2)
    tcp = witness()
    # Local send errors are different from loss after successful egress.
    run(*ns(2, 'nft', '-f', '-'), input='table ip block { chain out { type filter hook output priority 0; udp sport 18020 drop; }; }\n')
    wait(lambda: 'no_egress' in log.read_text())
    run(*ns(2, 'nft', 'delete', 'table', 'ip', 'block'))
    wait(lambda: log.read_text().count('healthy') >= 3)
    # Reproduce one-way loss. A peer can still deliver traffic to this spoke.
    rx = status(2)['peers'][0]['rx_packets']
    t0 = time.monotonic()
    nft('add rule ip fault out ip saddr 10.50.1.2 udp sport 18020 drop')
    # Keep valid inbound traffic flowing through the old socket during restart.
    inbound = start(*ns(3, 'ping', '-i', '0.005', '-w', '10', '10.0.0.2'), stdout=sp.DEVNULL)
    assert not ping(3, 2)
    assert status(2)['peers'][0]['rx_packets'] > rx
    wait(lambda: 'recovered' in log.read_text(), 10)
    inbound.terminate()
    inbound.wait(timeout=2)
    print(f'PASS: one-way source-port loss recovered in {time.monotonic()-t0:.3f}s')
    assert ping(2, 3) and ping(4, 2)
    now = status(2)
    assert now['started_ns'] != epoch and now['listen_port'] == 18023
    assert now['peers'][0]['local_port'] == 18023
    hub = {p['id']: p for p in status(1)['peers']}
    assert hub[2]['endpoint'].endswith(':18023') and hub[2]['endpoint_changes'] >= 1
    assert all(p['tx_packets'] and p['rx_packets'] and p['tx_bytes'] and p['rx_bytes']
               and p['last_tx_wall_ns'] and p['last_seen_wall_ns'] for p in hub.values())
    assert stat_mode(config) == 0o600
    expected = json.loads(original)
    expected['listen_ports'].reverse()
    assert json.loads(config.read_bytes()) == expected
    wait(lambda: log.read_text().count('healthy') >= 4)
    nft('add rule ip fault out ip saddr 10.50.1.2 udp sport 18023 drop')
    wait(lambda: 'cooldown' in log.read_text(), 8)
    assert status(2)['started_ns'] == now['started_ns']
    proc.terminate()
    proc.wait(timeout=3)
    # Expire cooldown only in this synthetic fixture, then exercise rollback.
    nft('flush chain ip fault out')
    state = work/'2.json.watch.json'
    assert json.loads(state.read_bytes())['until'] > time.time()
    state.unlink()
    baseline = config.read_bytes()
    proc = begin()
    nft('add rule ip fault out ip saddr 10.50.1.2 udp sport { 18020, 18023 } drop')
    wait(lambda: 'rolled_back' in log.read_text(), 12)
    assert config.read_bytes() == baseline and stat_mode(config) == 0o600
    assert status(2)['listen_port'] == 18023
    assert json.loads(state.read_bytes())['pending'] is None
    assert proc.poll() is None
    nft('flush chain ip fault out')
    wait(lambda: ping(2, 4) and ping(3, 2))
    print('PASS: owner only, partial loss, witness outage, counters, cooldown, exact rollback, traffic restored')
    proc.terminate()
    tcp.terminate()


def stat_mode(file):
    return file.stat().st_mode & 0o777


def mtu():
    cmd = prefix/'tools/mtu-probe'
    listener = start(*ns(1, cmd, '--listen', '15433'), stdout=sp.DEVNULL)
    time.sleep(.15)
    probe = ns(2, cmd, '--probe', '10.50.1.1:15433', '--json', '--timeout-ms', '100', '--tries', '1')
    run(*ns(2, 'ip', 'link', 'set', 'wan', 'mtu', '1420'))
    result = json.loads(run(*probe))
    assert result['path_mtu'] == 1420 and result['local_tun_mtu'] == 1356 and result['usable'], result
    listener.terminate()
    listener.wait(timeout=3)
    failure = sp.run(probe, capture_output=True, timeout=3)
    assert failure.returncode and json.loads(failure.stdout)['error'] == 'no_response'
    print('PASS: DF probe detects 1420-byte path and closed responder')


with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
    work = Path(tmp)
    try:
        boot()
        exercise()
        mtu()
    except Exception:
        for log in [*work.glob('*.log'), work/'events']:
            if log.exists():
                print(log.name, log.read_text()[-800:], file=sys.stderr)
        raise
    finally:
        for p in processes:
            if p.poll() is None:
                p.kill()
            p.wait()
        for space in reversed(spaces):
            for pid in run('ip', 'netns', 'pids', space).split():
                try:
                    os.kill(int(pid), 9)
                except ProcessLookupError:
                    pass
            run('ip', 'netns', 'del', space)
