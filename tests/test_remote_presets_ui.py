import os
from pathlib import Path
import shutil
import subprocess
import unittest

class RemotePresetUITests(unittest.TestCase):
    def test_direct_studio_card_opens_domain_publication_wizard(self):
        node=os.environ.get('NODE_BINARY') or shutil.which('node')
        if not node:self.skipTest('Node optional')
        source=Path(__file__).resolve().parents[1]/'haproxy_studio/static/services.js'
        script=r'''
const fs=require('fs'),vm=require('vm'),assert=require('assert');
const context={window:{},URL,StudioTLS:{card:()=>'',capture(){}},StudioUpload:{fields:()=>''},
               StudioImportSettings:{capture(){}},FormData:class {has(){return false}}};
vm.runInNewContext(fs.readFileSync(process.argv[2],'utf8'),context);
context.StudioDomains=context.window.StudioDomains;
vm.runInNewContext(fs.readFileSync(process.argv[1],'utf8'),context);
const form={id:'service-form',elements:{namedItem:()=>null},querySelector:()=>null,querySelectorAll:()=>[]};
const view={querySelector:selector=>selector==='#service-form'?form:{setAttribute(){},focus(){}}};
const studio={bind:'192.0.2.10',proxy_host:'127.0.0.1',port:9130,base_path:'/haproxy-admin',
              public_url:'https://192.0.2.10:9130',direct_https:true,name:'Панель',certificate:'cert.pem'};
const preset={id:'studio',kind:'http',port:443,backend_port:9130,tls:'terminate',label:'HAProxy Studio'};
const data={studio,services:[],presets:[preset],certificates:[{name:'example.pem'}]};
const mount=catalog=>context.window.StudioServices.mount(view,catalog,{dirty(){}});
const click=serviceAction=>view.onclick({target:{closest:()=>({dataset:{serviceAction}})}});
mount(data);
assert.match(view.innerHTML,/<div class="service-list"><article[^>]+studio-direct/);
assert.match(view.innerHTML,/data-service-action="edit-studio">Изменить/);
assert.match(view.innerHTML,/Серверы и проверки · 1/);
assert.match(view.innerHTML,/TLS, сертификаты и слушатели/);
(async()=>{
  await click('edit-studio');
  assert.match(view.innerHTML,/name="name" value="Панель"/);
  assert.match(view.innerHTML,/<option value="studio" selected>/);
  assert.match(view.innerHTML,/id="service-form"/);
  view.onsubmit({target:form,preventDefault(){}});
  assert.match(view.innerHTML,/data-domain-names/);
  assert.match(view.innerHTML,/data-domain-cert/);
  assert.match(view.innerHTML,/value="example.pem"/);
  assert.match(view.innerHTML,/data-host value="127\.0\.0\.1"/);
  await click('edit-studio');
  await click('edit-studio-ip');
  assert.match(view.innerHTML,/id="direct-studio-form"/);
  assert.match(view.innerHTML,/Оставить текущий · cert.pem/);
  mount({...data,read_only:true});
  assert.match(view.innerHTML,/data-service-action="edit-studio" disabled/);
  mount({...data,services:[{id:'one',protocol:'studio',name:'HAProxy Studio',enabled:true,backends:[]}]});
  assert.doesNotMatch(view.innerHTML,/edit-studio/);
  assert.match(view.innerHTML,/data-service-action="edit" data-id="one"/);
})().catch(error=>{console.error(error);process.exitCode=1;});
'''
        result=subprocess.run([node,'-e',script,str(source),str(source.with_name('publication-domains.js'))],capture_output=True,text=True)
        self.assertEqual(0,result.returncode,result.stderr)

    def test_existing_only_presets_are_hidden_for_new_services_and_remain_editable(self):
        node=os.environ.get('NODE_BINARY') or shutil.which('node')
        if not node:self.skipTest('Node optional')
        source=Path(__file__).resolve().parents[1]/'haproxy_studio/static/services.js'
        script=r'''
const fs=require('fs'),vm=require('vm'),assert=require('assert'),context={window:{}};vm.runInNewContext(fs.readFileSync(process.argv[1],'utf8'),context);const filter=context.window.StudioServices.visiblePresets;const hidden=['rds','rdweb','sieve','websocket'];const all=[...hidden,'rdp','rdgateway','rdwebproxy','https'].map(id=>({id,new_publication:!hidden.includes(id)}));assert.deepEqual(Array.from(filter(all),p=>p.id),['rdp','rdgateway','rdwebproxy','https']);for(const id of hidden)assert(filter(all,{protocol:id}).some(p=>p.id===id));assert(filter(all,{protocol:'tcp',classification:{id:'rds'}}).some(p=>p.id==='rds'));assert(filter(all,{protocol:'tcp',service_type_override:'rds'}).some(p=>p.id==='rds'));
'''
        subprocess.run([node,'-e',script,str(source)],check=True,capture_output=True)
