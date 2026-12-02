import os
from pathlib import Path
import shutil
import subprocess
import unittest

class ServiceCardsUITests(unittest.TestCase):
    def test_servers_merge_ports_preserve_failures_and_never_invent_health(self):
        node=os.environ.get('NODE_BINARY') or shutil.which('node')
        if not node:self.skipTest('Node optional')
        source=Path(__file__).resolve().parents[1]/'haproxy_studio/static/service-cards.js'
        script=r'''
const fs=require('fs'),vm=require('vm'),assert=require('assert'),ctx={window:{}};vm.runInNewContext(fs.readFileSync(process.argv[1],'utf8'),ctx);const C=ctx.window.StudioCards;
const web={id:'w',protocol:'exchange',enabled:true,backends:[{host:'192.0.2.7',port:443},{host:'192.0.2.8',port:443}]},mail={id:'i',protocol:'imaps',enabled:true,backends:[{host:'192.0.2.7',port:993},{host:'192.0.2.8',port:993}]};
const data={runtime:{w:[{pxname:'web',svname:'a',server_address:'192.0.2.7:443',status:'UP'},{pxname:'web',svname:'b',server_address:'192.0.2.8:443',status:'DOWN'}],i:[{pxname:'imap',svname:'a',server_address:'192.0.2.7:993',status:'UP'},{pxname:'imap',svname:'b',server_address:'192.0.2.8:993',status:'UP'}]}};
const rows=C.servers([web,mail],data);assert.equal(rows.length,2);assert.equal(rows[0].kind,'good');assert.equal(rows[1].kind,'caution');assert.equal(rows[0].ports.length,2);assert.equal(rows[1].checks.length,2);assert(C.servers([web],{}).every(r=>r.kind==='neutral'));assert.equal(C.state([{status:'no check'}]).kind,'neutral');assert.equal(C.state([{status:'UP'}],false).label,'Выключен');
const disabled={...mail,enabled:false};assert.equal(C.servers([web,disabled],data)[1].checks.length,1);
const routed={...web,routes:[{path:'/owa',action:'backend',inherit_pool:false,backends:[{host:'192.0.2.9',port:443}]}],fallback_status:503};const r=C.servers([routed],{route_runtime:{w:[{path:'/owa',rows:[{pxname:'owa',svname:'n',server_address:'192.0.2.9:443',status:'UP'}]}]}});assert.equal(r.length,1);assert.equal(r[0].address,'192.0.2.9:443');
const service={...web,port:443,routes:[{path:'/owa',action:'backend',inherit_pool:true},{path:'/ecp',action:'deny',inherit_pool:true}]},checks=C.serviceChecks([service],{route_runtime:{w:[{path:'/owa',rows:[{svname:'a',server_address:'192.0.2.7:443',status:'UP'},{svname:'b',server_address:'192.0.2.8:443',status:'DOWN'}]}]}});assert.equal(checks.length,2);assert.equal(checks[0].label,'OWA');assert.equal(checks[0].labelState,'Частично недоступен');assert.equal(checks[0].kind,'caution');assert.equal(checks[1].labelState,'Закрыто · 403');const markup=C.renderChecks(checks);assert(markup.includes('внешний порт 443'));assert(!markup.includes('L7OK'));assert(!markup.includes('Microsoft Exchange'));assert.equal(C.state([{status:'UP'}]).label,'ОК');assert.equal(C.role('autodiscover'),'Autodiscover');assert.equal(C.role('activesync'),'ActiveSync');const physical=C.byServer(checks);assert.equal(physical.length,2);assert.equal(physical[0].host,'192.0.2.7');assert(physical[0].checks.some(c=>c.label==='OWA'));assert(!C.ownedReports([{id:'s'}],{service_tls:{s:{rows:[{domain:'app.example.test',mode:'terminate',certificates:[{name:'a.pem'},{name:'foreign.pem'}]}]}},service_bindings:{s:[{domain:'app.example.test',certificates:['a.pem'],status:'declared'}]}})[0].rows[0].certificates.some(c=>c.name==='foreign.pem'));


const ev={id:'ev',port:443,domains:['mail.ev.example.test'],import_pool:'be_petromir_legacy',certificates:['petromir.pem'],certificate:'petromir.pem'};
const indexed=C.searchFields('Exchange — EV',[ev],[],{service_bindings:{ev:[{domain:'mail.ev.example.test',certificates:['petromir.pem']}]}},[{host:'192.0.2.7',address:'192.0.2.7:443'}]);assert(!JSON.stringify(indexed).includes('petromir'));assert(indexed.some(f=>f.value==='mail.ev.example.test'));assert(indexed.some(f=>f.value==='192.0.2.7'));const pmir=C.searchFields('Exchange — PMIR',[{id:'p',port:443,domains:['mail.petromir.example.test']}],[],{},[]);assert(pmir.some(f=>f.value.includes('petromir')));

'''
        subprocess.run([node,'-e',script,str(source)],check=True,capture_output=True)
