import json
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import Mock, patch
from contextlib import ExitStack

import daemon as d
import relay_failover as rf


class RelaySafety(unittest.TestCase):
    def test_trial_pins_only_approved_first_hop_and_preserves_sni(self):
        relay = dict(name='美国01',type='vless',server='relay.example',port=443,
                     tls=True,servername='tls.example',**{'ws-opts':{'headers':{'Host':'ws.example'}}})
        dns = Mock(return_value={'Status':0,'Answer':[
            {'type':5,'data':'alias.example'}, {'type':1,'data':'198.18.0.7'},
            {'type':1,'data':'1.1.1.1'}]})
        trial = rf.trial_relay(relay,'en0',dns)
        dns.assert_called_once_with('relay.example')
        self.assertEqual(relay['server'],'relay.example')
        self.assertEqual(trial, {**relay,'server':'1.1.1.1','interface-name':'en0'})
        cfg=rf.isolated_config({'type':'ss','server':'house.example'},[trial],[19000])
        self.assertEqual(cfg['proxies'][0]['servername'],'tls.example')
        self.assertNotIn('interface-name',cfg['proxies'][1])
        self.assertEqual(cfg['proxies'][1]['server'],'house.example')
        self.assertEqual(cfg['rules'][-1],'MATCH,REJECT')

    def test_no_tun_reentry_or_dns_fallback(self):
        relay = dict(name='美国01',type='vless',server='relay.example',port=443,
                     tls=True,servername='tls.example')
        dns=Mock()
        for iface in (None,'lo0','utun1024','en0,utun1'):
            self.assertIsNone(rf.trial_relay(relay,iface,dns))
        self.assertIsNone(rf.trial_relay({**relay,'skip-cert-verify':True},'en0',dns))
        self.assertIsNone(rf.trial_relay({**relay,'servername':''},'en0',dns))
        dns.assert_not_called()
        for addr in ('127.0.0.1','198.19.0.1','192.168.1.1','::1','224.0.0.1','10.0.0.1','bad'):
            dns.return_value={'Status':0,'Answer':[{'type':1,'data':addr}]}
            self.assertIsNone(rf.trial_relay(relay,'en0',dns))
        dns.return_value={'Status':2,'Answer':[{'type':1,'data':'1.1.1.1'}]}
        self.assertIsNone(rf.trial_relay(relay,'en0',dns))

    def test_rank_and_isolated_routes(self):
        names = ['美国01','美国02','美国03','新加坡01','美国04','美国05','美国06','美国07','美国08','DIRECT']
        nodes = {n:dict(name=n,type='vless',server='test.invalid',port=443) for n in names}
        live = {n:dict(type='Vless',alive=True,history=[{'delay':300}]) for n in names}
        group = dict(now=names[0],all=names)
        live['美国03']['alive'] = False
        live['美国04']['type'] = 'Selector'
        nodes['美国05']['skip-cert-verify'] = True
        live['美国06']['dialer-proxy'] = 'bad'
        live['美国07']['history'] = [{'delay':0}]
        self.assertEqual(rf.rank(nodes,group,live,['美国08']),['美国02'])
        cfg=rf.isolated_config(dict(type='ss'),[nodes['美国02']],[19000])
        self.assertFalse(cfg['allow-lan'] or cfg['tun']['enable'] or cfg['dns']['enable'])
        self.assertEqual(cfg['listeners'][0]['listen'],'127.0.0.1')
        self.assertEqual(cfg['rules'][-1],'MATCH,REJECT')
        self.assertEqual(cfg['proxies'][-1]['dialer-proxy'],cfg['proxies'][0]['name'])
        self.assertIn(cfg['proxies'][-1]['name'],cfg['rules'][0])

    def test_same_registered_exit_required(self):
        for ip,loc,ok in [('1.1.1.1','US',True),('8.8.8.8','US',False),('1.1.1.1','CA',False)]:
            self.assertEqual(rf.match_trace('ip='+ip+'\nloc='+loc+'\n','1.1.1.1'),ok)

    def test_switch_requires_same_catalog_selection_control_and_readback(self):
        for fail in ('none','changed','cancelled','manual','nested','bad_status','stale','readback','not_member','local','interface','down','generation'):
            with self.subTest(reason=fail), ExitStack() as stack:
                cfg=SimpleNamespace(socket='test',catalog_digest='new' if fail=='changed' else 'known',selected_relay='美国01')
                cfg.uplink=SimpleNamespace(path=('en2' if fail=='interface' else 'en0',),
                                           generation=int(fail=='generation'),last_down=2 if fail=='down' else None)
                plan=rf.Plan('known','美国01','美国02',time.monotonic()-(10 if fail=='stale' else 0),'en0',0)
                stack.enter_context(patch('daemon.fast_check',return_value='wifi_down' if fail=='local' else None))
                stack.enter_context(patch('daemon.controller_json',side_effect=[
                    {'type':'Selector' if fail=='nested' else 'Vless'},
                    {'type':'Selector','now':'美国03' if fail=='manual' else '美国01','all':[] if fail=='not_member' else ['美国01','美国02']},
                    {'now':'美国01' if fail=='readback' else '美国02'}]))
                conn=stack.enter_context(patch('daemon.UnixHTTPConnection')).return_value
                conn.getresponse.return_value.status=500 if fail=='bad_status' else 204
                self.assertEqual(d.switch_relay(cfg,plan,[1],lambda:fail!='cancelled'),fail=='none')
                if fail in ('none','bad_status','readback'):
                    self.assertEqual(conn.request.call_count,1)
                    self.assertEqual(json.loads(conn.request.call_args.kwargs['body']),{'name':'美国02'})
                else:
                    conn.request.assert_not_called()

    def test_standby_is_only_offered_on_same_epoch_confirmed_failure(self):
        for case in ('healthy','confirmed','transient','cancel','stale','slow','error'):
            with self.subTest(case=case),ThreadPoolExecutor(max_workers=2) as pool:
                w=d.ProbeWork()
                ready=threading.Event()
                def prepare(cancel):
                    ready.set()
                    if case=='slow':cancel.wait(2)
                    if case=='error':raise ValueError
                    return 'candidate'
                w.prepare=Mock(side_effect=prepare)
                def probe(*args, confirming, **kwargs):
                    if case=='healthy':return True
                    confirming()
                    ready.wait(1)
                    time.sleep(.03)
                    return case=='transient'
                with patch('daemon.probe_round',side_effect=probe):
                    w.start(pool,'fixture',3)
                    w.future.result(timeout=2)
                    if case=='cancel':w.cancel()
                    result=w.take(4 if case=='stale' else 3)
                self.assertEqual(w.standby,'candidate' if case=='confirmed' else None)
                self.assertEqual(w.prepare.call_count,0 if case=='healthy' else 1)
                if case in ('slow','error'):self.assertFalse(result)

if __name__=='__main__':
    unittest.main()
