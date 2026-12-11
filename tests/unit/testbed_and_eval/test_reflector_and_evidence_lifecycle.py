#!/usr/bin/env python3
"""Offline audit regressions. No SSH, network traffic or host network mutation."""
from pathlib import Path as _Path
import sys as _sys

_sys.path.insert(0, str(_Path(__file__).resolve().parents[3] / "experiments" / "testbed" / "common"))
import env as _env  # noqa: E402
import copy
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import env as _env_ok  # noqa: F401
import capture_wire
import lapis_campaign
import pcap_check
import reflector_lifecycle as life
from test_evidence_regressions import good_log, write_log


class Kernel:
    """Small command fake, NOT a Linux netns or systemd emulation."""
    def __init__(self):
        self.ns = {}; self.links = []; self.rules = []; self.routes = []; self.units = {}
        self.commands = []; self.mutations = 0; self.fail_at = None; self.after = False; self.stop_fail = False
    def identity(self, name):
        return self.ns[name]
    def run(self, cmd):
        self.commands.append(cmd)
        mut = ('add' in cmd or 'del' in cmd or 'set' in cmd or cmd[0]=='systemd-run' or cmd[:2]==['systemctl','stop'])
        if mut:
            self.mutations += 1
            if self.mutations == self.fail_at and not self.after:
                raise RuntimeError('injected command failure')
        out = ''
        if cmd==['ip','netns','list']:
            out='\n'.join(self.ns)
        elif cmd[:3]==['ip','netns','add']:
            self.ns[cmd[3]]=[1,100+len(self.ns)]
        elif cmd[:3]==['ip','netns','del']:
            del self.ns[cmd[3]]
        elif cmd[:3]==['ip','netns','pids']:
            out=''
        elif cmd==['ip','-j','link','show']:
            out=json.dumps(self.links)
        elif cmd[:3]==['ip','link','add']:
            self.links.append(dict(ifname=cmd[3], ifalias=cmd[5]))
        elif cmd[:3]==['ip','link','del']:
            self.links=[r for r in self.links if r['ifname']!=cmd[3]]
        elif cmd[:5]==['ip','-j','-4','addr','show']:
            out=json.dumps([{'addr_info':[{'local':'192.168.10.100'}]}])
        elif cmd==['ip','-j','-4','rule','show']:
            out=json.dumps(self.rules)
        elif cmd==['ip','-j','-4','route','show','table','all']:
            out=json.dumps(self.routes)
        elif cmd[:4]==['ip','-4','rule','add']:
            self.rules.append(dict(priority=1122, src='198.18.0.0/24', table=122))
        elif cmd[:4]==['ip','-4','rule','del']:
            self.rules=[r for r in self.rules if r.get('priority')!=1122]
        elif cmd[:4]==['ip','-4','route','add']:
            r=dict(table=122, dst=cmd[6], dev='ens21')
            if 'via' in cmd:r['gateway']=cmd[cmd.index('via')+1]
            if 'src' in cmd:r['prefsrc']=cmd[cmd.index('src')+1]
            self.routes.append(r)
        elif cmd[:4]==['ip','-4','route','del']:
            self.routes=[r for r in self.routes if r.get('dst')!=cmd[6]]
        elif cmd[0]=='systemd-run':
            self.units[cmd[cmd.index('--unit')+1]]='loaded'
        elif cmd[:2]==['systemctl','show']:
            out=self.units.get(cmd[-1],'not-found')
        elif cmd[:2]==['systemctl','stop']:
            if self.stop_fail:raise RuntimeError('stop failed')
            self.units.pop(cmd[-1],None)
        if mut and self.mutations==self.fail_at and self.after:
            raise RuntimeError('injected failure after command took effect')
        return SimpleNamespace(stdout=out, returncode=0)


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name); self.forward=self.root/'forward'; self.forward.write_text('1\n')
        self.kernel=Kernel()
        self.patches=[patch.object(life,'FORWARD',self.forward),patch.object(life,'_identity',self.kernel.identity),patch.object(life.os,'geteuid',return_value=0)]
        for p in self.patches:p.start();self.addCleanup(p.stop)
    def setup(self):
        return life.setup(self.root,'boot',self.kernel.run,self.root/'reflector.py')
    def remove(self):
        return life.remove(self.root,'boot',self.kernel.run)
    def journal(self):
        return self.root/'reflector-state/setup.json'
    def test_success_and_repeated_cleanup(self):
        state=self.setup();self.assertTrue(state['complete']);self.assertEqual(len(self.kernel.ns),4)
        self.remove();self.assertFalse(self.kernel.ns or self.kernel.links or self.kernel.rules or self.kernel.routes or self.kernel.units)
        self.assertTrue(self.remove()['already_absent']);self.assertEqual(self.forward.read_text(),'1\n')
    def test_every_setup_command_failure_rolls_back(self):
        self.setup();count=self.kernel.mutations;self.remove()
        for index in range(1,count+1):
            with self.subTest(index=index):
                self.kernel.commands=[];self.kernel.mutations=0;self.kernel.fail_at=index
                with self.assertRaises(RuntimeError):self.setup()
                self.assertFalse(self.kernel.ns or self.kernel.links or self.kernel.rules or self.kernel.routes or self.kernel.units)
                self.assertFalse(self.journal().exists())
                self.assertEqual(self.forward.read_text(),'1\n')
        self.kernel.fail_at=None
    def test_rule_applied_then_error_is_removed(self):
        self.setup();rule_index=next(i for i,c in enumerate([c for c in self.kernel.commands if 'add' in c or 'del' in c or 'set' in c or c[0]=='systemd-run']) if c[:4]==['ip','-4','rule','add'])+1
        self.remove();self.kernel.mutations=0;self.kernel.fail_at=rule_index;self.kernel.after=True
        with self.assertRaises(RuntimeError):self.setup()
        self.assertFalse(self.kernel.rules);self.assertFalse(self.journal().exists())
    def test_stale_boot_never_mutates(self):
        self.setup();record=json.loads(self.journal().read_text());record['boot_id']='other';life.save(self.journal(),record)
        self.kernel.commands=[]
        with self.assertRaises(ValueError):self.remove()
        self.assertEqual(self.kernel.commands,[])
    def test_legacy_state_never_mutates(self):
        self.journal().parent.mkdir();self.journal().write_text('{"created": []}')
        with self.assertRaises(ValueError):self.remove()
        self.assertEqual(self.kernel.commands,[])
    def test_stop_failure_retains_journal_and_namespaces(self):
        self.setup();self.kernel.stop_fail=True
        with self.assertRaises(RuntimeError):self.remove()
        self.assertTrue(self.journal().exists());self.assertEqual(len(self.kernel.ns),4)
        self.kernel.stop_fail=False;self.remove()
    def test_foreign_rule_and_route_are_preserved(self):
        self.setup();foreign_rule=dict(priority=1123,src='all',table=122);foreign_route=dict(table=122,dst='203.0.113.0/24',dev='ens19')
        self.kernel.rules.append(foreign_rule);self.kernel.routes.append(foreign_route)
        self.remove();self.assertEqual(self.kernel.rules,[foreign_rule]);self.assertEqual(self.kernel.routes,[foreign_route])
        self.assertFalse(any('flush' in c for c in self.kernel.commands))
    def test_namespace_replacement_is_not_deleted(self):
        self.setup();self.kernel.ns['lapis-ref-0']=[99,99]
        with self.assertRaisesRegex(RuntimeError,'identity changed'):self.remove()
        self.assertIn('lapis-ref-0',self.kernel.ns);self.assertTrue(self.journal().exists())
    def test_crash_gap_refuses_unowned_namespace(self):
        self.kernel.fail_at=1;self.kernel.after=True
        with self.assertRaisesRegex(RuntimeError,'ownership was recorded'):self.setup()
        self.assertIn('lapis-ref-0',self.kernel.ns);self.assertTrue(self.journal().exists())
    def test_forwarding_disabled_has_no_side_effects(self):
        self.forward.write_text('0\n')
        with self.assertRaises(ValueError):self.setup()
        self.assertEqual(self.forward.read_text(),'0\n');self.assertEqual(self.kernel.commands,[])
    def test_lock_serializes_setup_and_remove(self):
        with life.locked(self.root):
            with self.assertRaises(BlockingIOError):self.remove()


class EvidenceTests(unittest.TestCase):
    def test_counter_delta_does_not_claim_workload_identity(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'log';rows=good_log();first=copy.deepcopy(rows[-3]);first.update(epoch=1,rx=3,**{'pass':3});rows.insert(1,first);write_log(p,rows)
            delta=lapis_campaign.verdict_delta(p,0,1)
            self.assertEqual(delta['counters']['rx'],7);self.assertFalse(delta['workload_attribution_proven'])
            with self.assertRaises(ValueError):lapis_campaign.verdict_delta(p,1,0)
    def test_abi8_numeric_health_and_scope(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'log.jsonl';rows=good_log()
            for r in rows:
                if 'abi' in r:r['abi']=8
                if r['ev']=='start':r['counter_scope']='attachment_all_ingress'
                if r['ev']=='health':r.update(event_drops=0,state_update_failures=0)
            write_log(path,rows);s=lapis_campaign.parse_lapis_jsonl(path)
            self.assertTrue(s['evidence_valid']);self.assertFalse(s['workload_attribution_proven'])
            next(r for r in rows if r['ev']=='health')['event_drops']=1
            write_log(path,rows);self.assertFalse(lapis_campaign.parse_lapis_jsonl(path)['evidence_valid'])
    def test_concatenated_runs_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'log';write_log(p,good_log()+good_log())
            self.assertFalse(lapis_campaign.parse_lapis_jsonl(p)['evidence_valid'])
    def test_bad_counter_type_returns_invalid_not_keyerror(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'log';rows=good_log();v=copy.deepcopy(rows[-3]);del v['drop'];rows.insert(1,v);write_log(p,rows)
            self.assertFalse(lapis_campaign.parse_lapis_jsonl(p)['evidence_valid'])
    def test_source_overlap_rejected(self):
        with self.assertRaises(ValueError):
            pcap_check.evaluate_counts({'a':1},{'a':1},benign_expected={'a':1},capture_drops=0,xdp_dropped=0)
    def test_truncated_tcp_icmp_rejected(self):
        for proto,payload,kind in [(6,b'\0'*4,'tcp'),(1,b'\0'*2,'icmp'),(6,b'\0'*20,'tcp')]:
            eth=b'\0'*12+b'\x08\x00'
            ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(payload),0,0,64,proto,0,b'\xc0\xa8\x0a\x64',b'\xc0\xa8\x14\x03')
            with self.assertRaises(ValueError):pcap_check.frame_fields(eth+ip+payload,kind)
    def test_snaplen_truncation_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'short.pcap';p.write_bytes(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1)+struct.pack('<IIII',0,0,14,60)+b'\0'*14)
            with self.assertRaisesRegex(ValueError,'snaplen'):list(pcap_check.read_pcap(p))
    def test_capture_waits_for_ready_and_reaps_timeout(self):
        original=subprocess.Popen;children=[]
        def spawn_ready(*args,**kwargs):
            child=original([sys.executable,'-c','import sys,time; print("listening on fake",file=sys.stderr,flush=True); time.sleep(5)'],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True)
            children.append(child);return child
        with tempfile.TemporaryDirectory() as d,patch.object(capture_wire.subprocess,'Popen',spawn_ready):
            p,_=capture_wire.start('fake',str(Path(d)/'x.pcap'),ready_timeout=2)
            self.assertIn('listening on',p._lapis_start_stderr);p.kill();p.communicate()
        def spawn_silent(*args,**kwargs):
            child=original([sys.executable,'-c','import time; time.sleep(5)'],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True)
            children.append(child);return child
        with tempfile.TemporaryDirectory() as d,patch.object(capture_wire.subprocess,'Popen',spawn_silent):
            with self.assertRaisesRegex(RuntimeError,'readiness timeout'):
                capture_wire.start('fake',str(Path(d)/'x.pcap'),ready_timeout=.05)
        self.assertIsNotNone(children[-1].poll())


if __name__=='__main__':unittest.main(verbosity=2)
