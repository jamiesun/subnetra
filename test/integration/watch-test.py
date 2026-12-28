#!/usr/bin/env python3
"""Deterministic decision and crash-recovery tests without live networking."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock

spec = importlib.util.spec_from_file_location('watch', Path(__file__).resolve().parents[2]/'deploy/subnetra-watch.py')
watch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(watch)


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
        self.live = dict(started_ns=123, tun='snr0', peers=[dict(tx_packets=10)])
        later = dict(self.live, peers=[dict(tx_packets=12)])
        obj.status = Mock(side_effect=[self.live, later])
        return obj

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
