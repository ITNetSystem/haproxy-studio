import os
from pathlib import Path
import shutil
import subprocess
import unittest

class ServiceTLSUITests(unittest.TestCase):
    def test_group_deduplicates_paths_but_keeps_domains_and_transport_modes(self):
        node=os.environ.get('NODE_BINARY') or shutil.which('node')
        if not node:self.skipTest('Node optional; browser regression covers TLS cards')
        file=Path(__file__).resolve().parents[1]/'haproxy_studio/static/service-tls.js'
        script=r'''
const fs=require('fs'),vm=require('vm'),assert=require('assert'),context={window:{},URL};
vm.runInNewContext(fs.readFileSync(process.argv[1],'utf8'),context);
const cert={label:'Company SSL',name:'company.pem',path:'/certs/company.pem',not_after:'Jan 1 00:00:00 2030 GMT',domains:['app.example.test'],key_algorithm:'rsaEncryption'};
const row={domain:'app.example.test',port:443,frontend:'https',mode:'terminate',status:'ok',message:'Matches domain',certificates:[cert],warnings:[]};
const report={enabled:true,rows:[row]};
const remote={enabled:true,rows:[{domain:'app.example.test',port:993,mode:'passthrough',status:'external',message:'Certificate is on the server',certificates:[],warnings:[]}]};
const html=context.window.StudioTLS.card([report,report,report,remote]);
assert.equal((html.match(/<tr>/g)||[]).length,3); // Header + one HTTPS domain + one passthrough endpoint.
assert.equal((html.match(/Company SSL/g)||[]).length,1);assert(html.includes('Сквозной TLS'));assert(html.includes('RSA'));
assert(html.includes('data-go="certificates"'));
assert(!context.window.StudioTLS.card([remote]).includes('data-go="certificates"'));
const bad=context.window.StudioTLS.card([{enabled:true,rows:[{...row,status:'expired',message:'Expired',certificates:[{...cert,expired:true}]}]}]);
const editor=context.window.StudioTLS.editor([{id:'one',protocol:'https',tls_mode:'terminate',domain:'app.example.test',aliases:[]}],{service_bindings:{one:[{domain:'app.example.test',port:443,mode:'terminate',certificates:['company.pem'],status:'inferred'}]},service_tls:{one:report},certificates:[{...cert,readable:true},{name:'foreign.pem',label:'Foreign',readable:true}]});assert(editor.includes('data-publication-certificate'));assert(editor.includes('value="company.pem" checked'));assert(!editor.includes('value="foreign.pem" checked'));assert(!editor.includes('value="foreign.pem"'));assert(!editor.includes('data-cert-choice'));const changed=context.window.StudioTLS.editor([{id:'one',protocol:'https',tls_mode:'terminate',domain:'new.child.example.test',aliases:[]}],{service_bindings:{one:[{domain:'app.example.test',port:443,mode:'terminate',certificates:['company.pem'],status:'inferred'}]},service_tls:{one:report},certificates:[{name:'wild.pem',label:'Wildcard',readable:true,domains:['*.child.example.test']}]});assert(changed.includes('new.child.example.test'));assert(changed.includes('value="wild.pem"'));assert(changed.includes('data-new-domain="true"'));assert(!changed.includes('value="wild.pem" checked'));assert(!context.window.StudioTLS.covers({domains:['*.example.test']},'deep.child.example.test'));
const draft={id:'one',tls_mode:'terminate',set_certificates:[{domain:'app.example.test',certificates:['new.pem']}]};context.window.StudioTLS.capture({querySelectorAll:()=>[]},[draft],true);assert.equal(draft.set_certificates[0].certificates[0],'new.pem');draft.tls_mode='passthrough';context.window.StudioTLS.capture({querySelectorAll:()=>[]},[draft],true);assert(!draft.set_certificates);
assert(context.window.StudioTLS.covers({domains:['*.vlgrp.ru']},'mail.vlgrp.ru'));assert(context.window.StudioTLS.covers({domains:['*.pm-consult.ru']},'autodiscover.pm-consult.ru'));assert(context.window.StudioTLS.covers({domains:[],coverage:{'mail.vlgrp.ru':true}},'mail.vlgrp.ru'));assert(!context.window.StudioTLS.covers({domains:['*.vlgrp.ru'],coverage:{'mail.vlgrp.ru':false}},'mail.vlgrp.ru'));
assert(bad.includes('предупреждения'));assert(bad.includes('Истёк'));assert(!bad.includes('PRIVATE KEY'));
'''
        subprocess.run([node,'-e',script,str(file)],check=True,capture_output=True)
