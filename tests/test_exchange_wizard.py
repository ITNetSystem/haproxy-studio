"""Execute the same frontend selector the wizard uses, without a browser dependency."""
import os
from pathlib import Path
import shutil
import subprocess
import unittest

class ExchangeWizardTests(unittest.TestCase):
    def test_smtps_exchange_port_is_independent_from_external_submission_port(self):
        node=os.environ.get('NODE_BINARY') or shutil.which('node')
        if not node:self.skipTest('Node is optional')
        source=Path(__file__).resolve().parents[1]/'haproxy_studio/static/services.js'
        script=r'''
const vm=require('vm'),fs=require('fs'),assert=require('assert'),context={window:{}};
const source=fs.readFileSync(process.argv[1],'utf8').replace('window.StudioServices=',`
window.testMail=(publication,form)=>{
  model=publication;
  const html=mailFields();
  captureMail(form);
  return html;
};
window.StudioServices=`);
vm.runInNewContext(source,context);
const makeService=(protocol,port,tls_mode)=>({protocol,port,tls_mode,upstream_tls:tls_mode==='terminate',
  exchange_inherit_pool:true,backends:[{host:'192.0.2.10',port}]});
const publication={protocol:'exchange',name:'Exchange',bind_address:'*',balance:'roundrobin',
  backends:[{host:'192.0.2.10',port:443},{host:'192.0.2.11',port:443}],
  domain_bindings:[{domains:['mail.example.test'],services:['smtps','submission'],certificate:'leaf.pem'}],
  exchange_mail:[makeService('smtps',465,'terminate'),makeService('submission',587,'plain')]};
const row=(mail,external,tls)=>({dataset:{mail},querySelector:selector=>{
  const values={'[data-mail-port]':external,'[data-mail-backend-port]':'587','[data-mail-tls]':tls};
  return selector in values?{value:values[selector]}:null;
}});
const html=context.window.testMail(publication,{querySelector:()=>true,
  querySelectorAll:()=>[row('smtps','465','terminate-plain'),row('submission','587','plain')]});
assert.match(html,/Внешний порт HAProxy<input data-mail-port/);
assert.match(html,/Порт Exchange<input data-mail-backend-port/);
assert.match(html,/value="terminate-plain"/);
const [smtps,submission]=publication.exchange_mail;
assert.equal(smtps.port,'465');
assert.equal(submission.port,'587');
assert.equal(smtps.tls_mode,'terminate');
assert.equal(smtps.upstream_tls,false);
assert([...smtps.backends,...submission.backends].every(server=>server.port==='587'));
'''
        result=subprocess.run([node,'-e',script,str(source)],capture_output=True,text=True)
        self.assertEqual(0,result.returncode,result.stderr)

    def test_new_publication_cannot_inherit_imported_group_mail(self):
        node=os.environ.get('NODE_BINARY') or shutil.which('node')
        if not node:self.skipTest('Node is optional; browser checks exercise the frontend selector')
        source=Path(__file__).resolve().parents[1]/'haproxy_studio/static/exchange.js'
        script=r'''
const vm=require('vm'),fs=require('fs'),assert=require('assert');const context={window:{}};
vm.runInNewContext(fs.readFileSync(process.argv[1],'utf8'),context);
const select=context.window.StudioExchange.mailServices;
const catalog={exchange_groups:[{id:'imported',members:['foreign']},{id:'own',native:'root',members:['root','own','own2']}],services:[{id:'foreign',protocol:'imaps',enabled:true,import_pool:'petromir'},{id:'root',protocol:'exchange'},{id:'own',protocol:'submission',enabled:false},{id:'own2',protocol:'tls',classification:{id:'imaps'},enabled:true}]};
assert.equal(select({protocol:'exchange'},catalog).length,0);
assert.equal(select({id:'unknown',protocol:'exchange'},catalog).length,0);
assert.equal(select({id:'imported',protocol:'exchange'},catalog).length,0);
const chosen=select({id:'root'},catalog);
assert.equal(chosen.length,2);assert.equal(chosen[0].id,'own');assert.equal(chosen[0].enabled,false);
chosen[1].enabled=false;assert.equal(catalog.services[3].enabled,true);
'''
        subprocess.run([node,'-e',script,str(source)],check=True,capture_output=True)
