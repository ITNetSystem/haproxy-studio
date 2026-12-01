import os
from pathlib import Path
import shutil
import subprocess
import unittest

class PublicationDomainsUITests(unittest.TestCase):
    def test_membership_is_not_inferred_from_shared_certificates_and_routes_keep_settings(self):
        node=os.environ.get('NODE_BINARY') or shutil.which('node')
        if not node:self.skipTest('Node optional')
        source=Path(__file__).resolve().parents[1]/'haproxy_studio/static/publication-domains.js'
        script=r'''
const fs=require('fs'),vm=require('vm'),assert=require('assert'),ctx={window:{}};vm.runInNewContext(fs.readFileSync(process.argv[1],'utf8'),ctx);const D=ctx.window.StudioDomains;
const m={protocol:'exchange',id:'root',domain:'app.example.test',domains:['app.example.test'],certificate:'app.pem',exchange_mail:[{protocol:'submission',enabled:true,domains:[]},{protocol:'imaps',enabled:true,domains:['mail.example.test']}],routes:[{path:'/owa',action:'backend',timeout:600,balance:'source',backend_name:'keep_owa',backends:[{host:'192.0.2.5',port:443}]},{path:'/custom',action:'backend'}]};
D.init(m,{service_tls:{root:{rows:[{domain:'app.example.test',certificates:[{name:'app.pem'},{name:'foreign.pem'}]}]}}});assert.equal(m.domain_bindings.length,2);assert(m.domain_bindings[0].services.includes('submission'));assert(!JSON.stringify(m.domain_bindings).includes('foreign'));assert(m.domain_bindings[1].services.includes('imaps'));const html=D.render(m,{certificates:[]});assert(html.includes('type="radio"'));assert(html.includes('data-domain-protocol'));assert(!html.includes('href='));
D.captureRoutes({querySelectorAll:()=>[{dataset:{standardRoute:'/owa'},checked:false},{dataset:{standardRoute:'/ecp'},checked:false}]},m);assert.equal(m.routes[0].action,'deny');assert.equal(m.routes[0].balance,'source');assert.equal(m.routes[0].backend_name,'keep_owa');assert.equal(m.routes[0].timeout,600);assert(m.routes.some(r=>r.path==='/custom'));assert.equal(m.routes[1].action,'deny');
'''
        subprocess.run([node,'-e',script,str(source)],check=True,capture_output=True)
