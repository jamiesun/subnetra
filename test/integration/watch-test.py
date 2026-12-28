#!/usr/bin/env python3
"""Watcher decisions and crash recovery with private sockets and local loopback only."""
import importlib.util
import json
import os
import socket
import stat
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location('watch', Path(__file__).resolve().parents[2]/'deploy/subnetra-watch.py')
watch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(watch)


class ProbeTiming(unittest.TestCase):
    @patch.object(watch.sys, 'platform', 'darwin')
    @patch.object(watch.sp, 'run')
    def test_darwin_single_packet_keeps_reply_window(self, run):
        run.return_value.returncode = 2
        self.assertFalse(watch.ping('utun5', '192.0.2.1'))
        argv = run.call_args.args[0]
        self.assertEqual(watch.sp.PIPE, run.call_args.kwargs['stdout'])
        self.assertEqual('utun5', argv[argv.index('-b') + 1])
        self.assertEqual('1', argv[argv.index('-c') + 1])
        self.assertEqual('700', argv[argv.index('-W') + 1])
        self.assertLessEqual(float(argv[argv.index('-i') + 1]), 0.05)
        run.return_value.returncode = 0
        self.assertTrue(watch.ping('utun5', '192.0.2.1'))
        run.return_value.returncode = 1
        with self.assertRaises(ValueError):
            watch.ping('utun5', '192.0.2.1')
        run.side_effect = watch.sp.TimeoutExpired('ping', 2)
        with self.assertRaises(watch.sp.TimeoutExpired):
            watch.ping('utun5', '192.0.2.1')

    @patch.object(watch.sys, 'platform', 'darwin')
    def test_darwin_no_extra_wait_after_failed_probe_pair(self):
        self.assertAlmostEqual(0.4, watch.poll_delay('healthy', 0.1))
        self.assertEqual(0, watch.poll_delay('suspect', 0.78))
        self.assertGreater(watch.poll_delay('unavailable', 0.01), 0.5)
        self.assertGreater(watch.poll_delay('cooldown', 0.8), 0)

    @patch.object(watch.sys, 'platform', 'linux')
    @patch.object(watch.sp, 'run')
    def test_linux_probe_and_schedule_unchanged(self, run):
        run.return_value.returncode = 1
        self.assertFalse(watch.ping('snr0', '192.0.2.1'))
        self.assertEqual(['ping', '-n', '-c', '1', '-I', 'snr0', '-W', '0.7', '192.0.2.1'],
                         run.call_args.args[0])
        self.assertAlmostEqual(0.9, watch.poll_delay('healthy', 0.1))
        self.assertAlmostEqual(0.2, watch.poll_delay('suspect', 0.8))
        self.assertAlmostEqual(0.1, watch.poll_delay('suspect', 1.1))

    @patch.object(watch.sp, 'run')
    def test_explicit_probe_profiles(self, run):
        run.return_value.returncode = 0
        for system, expected in [('darwin', '250'), ('linux', '0.25')]:
            with patch.object(watch.sys, 'platform', system):
                self.assertTrue(watch.ping('test', '192.0.2.1', fast=True))
                argv = run.call_args.args[0]
                self.assertEqual(expected, argv[argv.index('-W') + 1])
                self.assertAlmostEqual(0.15, watch.poll_delay('healthy', 0.1, fast=True))
                self.assertEqual(0, watch.poll_delay('suspect', 0.3, fast=True))
                self.assertGreater(watch.poll_delay('unavailable', 0.3, fast=True), 0.6)
        with patch.object(watch.sys, 'platform', 'linux'):
            self.assertTrue(watch.ping('test', '192.0.2.1', integer_ping=True))
            argv = run.call_args.args[0]
            self.assertEqual('1', argv[argv.index('-W') + 1])


class MacProbes(unittest.TestCase):
    def test_private_status_and_cleanup(self):
        with tempfile.TemporaryDirectory(dir='/tmp') as folder, \
                socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as daemon, \
                ThreadPoolExecutor(1) as pool:
            address = folder + '/daemon'
            daemon.bind(address)
            daemon.settimeout(2)
            reply = b'{"schema_version":1}'
            pending = pool.submit(watch.mac_status, Path(address))
            request, client = daemon.recvfrom(1024)
            self.assertEqual(request, b'status --json')
            self.assertEqual(stat.S_IMODE(os.stat(client).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(Path(client).parent.stat().st_mode), 0o700)
            daemon.sendto(reply, client)
            self.assertEqual(pending.result(), reply)
            self.assertFalse(Path(client).parent.exists())
            pending = pool.submit(watch.mac_status, Path(address))
            _, client = daemon.recvfrom(1024)
            with self.assertRaises(socket.timeout):
                pending.result()
            self.assertFalse(Path(client).parent.exists())

    @patch.object(watch.socket, 'socket')
    def test_private_status_rejects_wrong_sender_and_oversize(self, factory):
        sock = factory.return_value.__enter__.return_value
        sock.send.return_value = len(b'status --json')
        for message, sender in [(b'{}', '/tmp/wrong'), (b'X'*65537, '/tmp/daemon')]:
            sock.recvfrom.return_value = message, sender
            with patch.object(watch.os, 'chmod'), self.assertRaises(ValueError):
                watch.mac_status(Path('/tmp/daemon'))

    @patch.object(watch.socket, 'if_nametoindex', return_value=7)
    @patch.object(watch.socket, 'socket')
    def test_echo_matches_only_current_request_and_interface(self, factory, index):
        sock = factory.return_value.__enter__.return_value
        sock.send.return_value = 24
        ip = bytes([0x45]) + bytes(8) + bytes([1]) + bytes(2) + watch.socket.inet_aton('192.0.2.1') + bytes(4)

        def replies():
            sent = sock.send.call_args.args[0]
            self.assertEqual(sent[:2], b'\x08\x00')
            self.assertEqual(watch.icmp_checksum(sent), 0)
            reply = b'\x00\x00\x00\x00' + sent[4:]
            reply = reply[:2] + watch.icmp_checksum(reply).to_bytes(2, 'big') + reply[4:]
            yield b''
            yield ip + sent
            yield ip + reply[:-1]
            yield ip + bytes(len(reply))
            yield ip + reply[:2] + bytes([reply[2] ^ 1]) + reply[3:]
            yield ip[:12] + bytes(4) + ip[16:] + reply
            yield ip + reply

        sock.recv.side_effect = replies()
        self.assertTrue(watch.mac_echo('utun7', '192.0.2.1', 0.11))
        index.assert_called_once_with('utun7')
        sock.setsockopt.assert_called_once_with(watch.socket.IPPROTO_IP, 25, 7)
        sock.connect.assert_called_once_with(('192.0.2.1', 0))
        self.assertEqual(sock.recv.call_count, 7)

    @patch.object(watch.socket, 'if_nametoindex', return_value=7)
    @patch.object(watch.socket, 'socket')
    def test_only_receive_timeout_counts_as_loss(self, factory, index):
        sock = factory.return_value.__enter__.return_value
        sock.send.return_value = 24
        sock.recv.side_effect = watch.socket.timeout
        self.assertFalse(watch.mac_echo('utun7', '192.0.2.1', 0.11))
        sock.recv.side_effect = OSError
        with self.assertRaises(OSError):
            watch.mac_echo('utun7', '192.0.2.1', 0.11)
        sock.send.side_effect = watch.socket.timeout
        with self.assertRaises(watch.socket.timeout):
            watch.mac_echo('utun7', '192.0.2.1', 0.11)

    @patch.object(watch.socket, 'if_nametoindex', return_value=7)
    @patch.object(watch.socket, 'socket')
    def test_unrelated_replies_do_not_extend_deadline(self, factory, index):
        sock = factory.return_value.__enter__.return_value
        sock.send.return_value = 24
        sock.recv.return_value = b'other'
        with patch.object(watch.time, 'monotonic', side_effect=[0, 0.01, 0.12]):
            self.assertFalse(watch.mac_echo('utun7', '192.0.2.1', 0.11))
        self.assertEqual(sock.recv.call_count, 1)

    def test_mac_schedule(self):
        for state in ('healthy', 'suspect', 'partial'):
            self.assertAlmostEqual(watch.poll_delay(state, .08, mac=True), .02)
            self.assertEqual(watch.poll_delay(state, .14, mac=True), 0)
        for state in ('unavailable', 'cooldown', 'underlay_unknown'):
            self.assertGreater(watch.poll_delay(state, .08, mac=True), .8)

    @unittest.skipUnless(watch.sys.platform == 'darwin', 'macOS only')
    def test_native_loopback_echo(self):
        self.assertTrue(watch.mac_echo('lo0', '127.0.0.1', .25))


class Decision(unittest.TestCase):
    def setUp(self):
        self.guard = watch.Guard()
        self.sample = dict(started_ns=12, listen_port=1234, tun='snr0',
                           peers=[dict(tx_packets=0, rx_packets=0, local_port=1234)])

    def tick(self, now, results=(False, False), witness=True, tx=1):
        self.sample['peers'][0]['tx_packets'] += tx
        return self.guard.step(self.sample, 'revision', results, witness, now)

    def arm(self):
        self.assertEqual('healthy', self.tick(1, (True, True)))

    def test_requires_healthy_baseline(self):
        for i in range(6):
            self.assertEqual('unarmed', self.tick(i))

    def test_one_target_succeeds(self):
        self.arm()
        for i in range(2, 7):
            self.assertEqual('partial', self.tick(i, (False, True)))

    def test_loss_then_recovery(self):
        self.arm()
        self.assertEqual('suspect', self.tick(2))
        self.assertEqual('healthy', self.tick(3, (True, True)))
        self.assertEqual('suspect', self.tick(4))

    def test_three_misses_even_with_inbound_progress(self):
        self.arm()
        for i in range(2, 5):
            self.sample['peers'][0]['rx_packets'] += 1
            self.assertEqual('switch' if i == 4 else 'suspect', self.tick(i))

    def test_witness_and_egress_required(self):
        self.arm()
        for i in range(2, 6):
            self.assertEqual('underlay_unknown', self.tick(i, witness=False))
        self.assertEqual('no_egress', self.tick(6, tx=0))

    def test_timing_and_restart(self):
        self.arm()
        self.tick(2)
        self.assertEqual('unarmed', self.tick(30))
        self.arm()
        self.sample['started_ns'] += 1
        self.assertEqual('unarmed', self.tick(2))


class Journal(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)/'config.json'
        self.before = b'{ "listen_ports": [10001,  10002], "name": "untouched" }\n'
        self.after = watch.swap_ports(self.before)
        self.path.write_bytes(self.before)
        self.path.chmod(0o600)
        self.j = watch.Journal(self.path)

    def watcher(self):
        obj = watch.Watch(SimpleNamespace(config=self.path))
        self.addCleanup(obj.pool.shutdown)
        obj.validate = Mock()
        obj.restart = Mock()
        obj.witness = Mock(return_value=True)
        obj.probes = Mock(return_value=(False, False))
        self.live = dict(started_ns=123, listen_port=10001, tun='snr0', peers=[dict(tx_packets=10)])
        later = dict(self.live, peers=[dict(tx_packets=12)])
        obj.status = Mock(side_effect=[self.live, later])
        return obj

    def mac_watcher(self):
        cfg = dict(role='spoke', listen_ports=[10001, 10002], peers=[dict(endpoint='192.0.2.1:3000')],
                   virtual_subnet='10.1.0.0/24', local_tun_ip='10.1.0.2/24')
        self.path.write_text(json.dumps(cfg))
        obj = watch.Watch(SimpleNamespace(config=self.path, hot_switch=True, mac_low_latency=True,
                                          apply=True, target=['10.1.0.1', '10.1.0.3']))
        self.addCleanup(obj.pool.shutdown)
        obj.validate = Mock()
        obj.restart = Mock(side_effect=AssertionError('must never restart'))
        obj.witness = Mock(return_value=True)
        port = 10001
        packets = 0

        def status(*args, **kwargs):
            nonlocal packets
            packets += 1
            peer = dict(local_port=port, tx_packets=packets, rx_packets=packets, last_rx_port=port)
            return dict(started_ns=123, tun='utun3', listen_port=port, peers=[peer])

        def switch(before, target):
            nonlocal port
            self.assertEqual(before['listen_port'], port)
            port = target

        obj.status = Mock(side_effect=status)
        obj.switch = Mock(side_effect=switch)
        return obj

    @patch.object(watch, 'event')
    @patch.object(watch, 'mac_echo')
    def test_mac_live_switch(self, echo, log):
        obj = self.mac_watcher()
        echo.return_value = True
        self.assertEqual(obj.tick(), 'healthy')
        obj.witness.assert_not_called()
        echo.side_effect = lambda tun, target, window: window == .25
        self.assertEqual([obj.tick() for _ in range(3)], ['suspect', 'suspect', 'recovered'])
        self.assertEqual([c.args[-1] for c in echo.call_args_list], [.11]*8 + [.16]*2 + [.25]*2)
        self.assertEqual(obj.witness.call_count, 4)
        self.assertEqual(obj.switch.call_count, 1)
        self.assertEqual(obj.evidence['restart_ms'], 0)
        self.assertIsNone(obj.journal.pending)
        self.assertEqual(json.loads(self.path.read_bytes())['listen_ports'], [10002, 10001])
        echo.side_effect = None
        self.assertEqual(obj.tick(), 'healthy')
        echo.return_value = False
        self.assertEqual([obj.tick() for _ in range(3)], ['suspect', 'suspect', 'cooldown'])
        self.assertEqual(obj.switch.call_count, 1)

    @patch.object(watch, 'event')
    def test_mac_late_reply_and_witness_loss_cancel(self, log):
        for final_witness in (False, True):
            obj = self.mac_watcher()
            original = self.path.read_bytes()
            obj.probes = Mock(side_effect=[(True, True)] + [(False, False)]*3 + [(final_witness, False)])
            obj.witness.side_effect = [True, True, True, final_witness]
            self.assertEqual([obj.tick() for _ in range(4)], ['healthy', 'suspect', 'suspect', 'cancelled'])
            self.assertEqual(self.path.read_bytes(), original)
            self.assertFalse(obj.journal.file.exists())
            obj.switch.assert_not_called()

    @patch.object(watch, 'event')
    def test_mac_verify_failure_restores_live_port(self, log):
        obj = self.mac_watcher()
        original = self.path.read_bytes()
        obj.probes = Mock(side_effect=[(True, True)] + [(False, False)]*4 + [(False, True)])
        self.assertEqual([obj.tick() for _ in range(4)], ['healthy', 'suspect', 'suspect', 'rolled_back'])
        self.assertEqual([c.args[1] for c in obj.switch.call_args_list], [10002, 10001])
        self.assertEqual(self.path.read_bytes(), original)
        self.assertIsNone(obj.journal.pending)
        self.assertGreater(obj.journal.until, watch.time.time())

    def test_detection_clock_excludes_an_interrupted_streak(self):
        obj = self.watcher()
        obj.args.apply = True
        obj.args.target = ['10.1.0.1', '10.1.0.3']
        self.path.write_text(json.dumps(dict(role='spoke', listen_ports=[10001, 10002],
                                             peers=[dict(endpoint='192.0.2.1:3000')],
                                             virtual_subnet='10.1.0.0/24', local_tun_ip='10.1.0.2/24')))
        obj.status.side_effect = [dict(self.live, peers=[dict(tx_packets=i, rx_packets=1,
                                                               local_port=10001)]) for i in range(12)]
        miss = (False, False)
        obj.probes.side_effect = [(True, True), miss, (True, False), miss, miss, miss]
        obj.recover = Mock(return_value='recovered')
        times = [0, 0.1, 0.5, 1.3, 1.3, 2.1, 2.5, 3.3, 3.3, 4.1, 4.1, 4.9, 4.9]
        with patch.object(watch.time, 'monotonic', side_effect=times), patch.object(watch, 'event') as log:
            self.assertEqual([obj.tick() for _ in range(6)],
                             ['healthy', 'suspect', 'partial', 'suspect', 'suspect', 'recovered'])
            log.assert_called_once_with('attempt', port=10001, detection_ms=2400)
        obj.recover.assert_called_once()

    def test_verified_switch_reports_disjoint_timings(self):
        obj = self.watcher()
        active = dict(started_ns=125, listen_port=10002, peers=[dict(tx_packets=0, rx_packets=0)])
        verified = dict(started_ns=125, listen_port=10002,
                        peers=[dict(tx_packets=2, rx_packets=2, last_rx_port=10002)])
        obj.restart.return_value = active
        obj.status.side_effect = [self.live, dict(self.live, peers=[dict(tx_packets=12)]), verified]
        obj.probes.side_effect = [(False, False), (True, True)]
        with patch.object(watch.time, 'monotonic', side_effect=[1, 1.8, 2.0, 2.15]):
            self.assertEqual('recovered', obj.recover(self.before, self.live))
        self.assertEqual([800, 200, 150],
                         [obj.evidence[k] for k in ('recheck_ms', 'restart_ms', 'verify_ms')])
        self.assertIsNone(obj.journal.pending)
        self.assertEqual(self.after, self.path.read_bytes())

    def test_invalid_candidate(self):
        obj = self.watcher()
        obj.validate.side_effect = ValueError
        self.assertEqual('cancelled', obj.recover(self.before, self.live))
        self.assertEqual(self.before, self.path.read_bytes())
        obj.restart.assert_not_called()
        self.assertFalse(obj.journal.file.exists())

    def test_final_probe_recovers(self):
        obj = self.watcher()
        obj.probes.return_value = (False, True)
        self.assertEqual('cancelled', obj.recover(self.before, self.live))
        self.assertEqual(self.before, self.path.read_bytes())
        obj.restart.assert_not_called()

    def test_process_changed_before_activation(self):
        obj = self.watcher()
        obj.status.side_effect = [self.live, dict(self.live, started_ns=124)]
        self.assertEqual('cancelled', obj.recover(self.before, self.live))
        obj.restart.assert_not_called()

    @patch.object(watch, 'command')
    def test_hot_mode_checks_daemon_capability_and_port_pair(self, command):
        sock = Mock()
        sock.lstat.return_value = SimpleNamespace(st_mode=watch.stat.S_IFSOCK | 0o600, st_uid=0)
        obj = watch.Watch(SimpleNamespace(config=self.path, hot_switch=True, apply=True, socket=sock,
                                          bin_dir=self.path.parent))
        self.addCleanup(obj.pool.shutdown)
        peer = dict(id=1, endpoint='192.0.2.1:18020')
        cfg = dict(local_id=2, listen_ports=[10001, 10002], pin_spoke_tx=True, peers=[peer])
        status = dict(schema_version=1, local_id=2, pin_spoke_tx=True, listen_port=10001,
                      started_ns=125, tun='snr0', peers=[dict(peer, local_port=10001)])
        for override in ({}, dict(standby_port=10003), dict(standby_port=10002, pin_spoke_tx=False)):
            command.return_value = json.dumps(dict(status, **override))
            with self.assertRaises(ValueError):
                obj.status(cfg)
        command.return_value = json.dumps(dict(status, standby_port=10002))
        self.assertEqual(obj.status(cfg)['standby_port'], 10002)
        self.assertIsNone(obj.journal.pending)

    def test_hot_rollback_reconciles_lost_reply(self):
        obj = self.watcher()
        obj.args.hot_switch = True
        obj.status = Mock(side_effect=[self.live, dict(self.live, peers=[dict(tx_packets=11)]),
                                       dict(self.live, listen_port=10002), self.live])
        obj.switch = Mock(side_effect=[OSError, None])
        self.assertEqual('rolled_back', obj.recover(self.before, self.live))
        self.assertEqual(self.path.read_bytes(), self.before)
        obj.restart.assert_not_called()
        self.assertEqual(obj.switch.call_count, 2)
        self.assertIsNone(obj.journal.pending)

    def test_interrupted_hot_switch_refuses_restart_mode(self):
        obj = self.watcher()
        obj.journal.prepare(self.before, self.after, hot=True)
        watch.replace(self.path, self.after)
        with self.assertRaises(ValueError):
            obj.rollback()
        obj.restart.assert_not_called()
        self.assertEqual(self.path.read_bytes(), self.after)
        obj.args.hot_switch = True
        obj.status = Mock(return_value=self.live)
        obj.switch = Mock()
        obj.rollback()
        obj.switch.assert_not_called()
        self.assertEqual(self.path.read_bytes(), self.before)

    def test_restart_failure_restores_config(self):
        obj = self.watcher()
        obj.restart.side_effect = [OSError, self.live]
        self.assertEqual('rolled_back', obj.recover(self.before, self.live))
        self.assertEqual(obj.restart.call_count, 2)
        self.assertEqual(self.before, self.path.read_bytes())
        self.assertFalse(obj.journal.pending)
        self.assertNotIn('untouched', obj.journal.file.read_text())
        with self.assertRaises(ValueError):
            watch.Journal(self.path).prepare(self.before, self.after)

    def test_reversible_and_exact(self):
        self.assertEqual([10002, 10001], json.loads(self.after)['listen_ports'])
        self.assertEqual(self.before, watch.swap_ports(self.after))
        for raw in [b'{}', b'{"listen_ports":[1,1]}', b'{"listen_ports":[1,2,3]}',
                    b'{"listen_ports":[1,2],"listen_ports":[3,4]}']:
            with self.assertRaises(ValueError):
                watch.swap_ports(raw)

    def test_interrupted(self):
        self.j.prepare(self.before, self.after)
        watch.replace(self.path, self.after, self.before)
        reopened = watch.Journal(self.path)
        restart = Mock()
        reopened.rollback(restart)
        restart.assert_called_once()
        self.assertEqual(self.before, self.path.read_bytes())
        self.assertFalse(watch.Journal(self.path).pending)

    def test_operator_change(self):
        self.j.prepare(self.before, self.after)
        self.path.write_bytes(b'operator edit')
        restart = Mock()
        with self.assertRaises(ValueError):
            self.j.rollback(restart)
        restart.assert_not_called()
        self.assertEqual(b'operator edit', self.path.read_bytes())

    def test_failed_restart_latches(self):
        self.j.prepare(self.before, self.after)
        watch.replace(self.path, self.after, self.before)
        restart = Mock(side_effect=OSError)
        with self.assertRaises(OSError):
            self.j.rollback(restart)
        with self.assertRaises(ValueError):
            watch.Journal(self.path).rollback(restart)
        restart.assert_called_once()
        self.assertEqual(self.before, self.path.read_bytes())

    def test_stale_and_insecure(self):
        with self.assertRaises(ValueError):
            watch.replace(self.path, self.after, b'wrong')
        self.path.chmod(0o644)
        with self.assertRaises(ValueError):
            watch.read_private(self.path)


if __name__ == '__main__':
    unittest.main()
