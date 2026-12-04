import os
from pathlib import Path
import shutil
import subprocess
import unittest

class ExchangeEditorUITests(unittest.TestCase):
    def test_domain_matrix_preserves_per_path_and_per_protocol_ownership(self):
        node=os.environ.get('NODE_BINARY') or shutil.which('node')
        if not node:self.skipTest('Node optional')
        source=Path(__file__).resolve().parents[1]/'haproxy_studio/static/exchange.js'
        script=r'''
const fs=require('fs'),vm=require('vm'),assert=require('assert'),context={window:{}};vm.runInNewContext(fs.readFileSync(process.argv[1],'utf8'),context);
const models=[{id:'owa',domains:['mail.example.test','autodiscover.example.test'],tls_mode:'terminate'},{id:'ews',domains:['mail.example.test'],tls_mode:'terminate'},{id:'imap',domains:['mail.example.test'],tls_mode:'terminate'}];const before=JSON.stringify(models),data={service_bindings:{owa:[{domain:'mail.example.test',certificates:['web.pem']},{domain:'autodiscover.example.test',certificates:['auto.pem']}],ews:[{domain:'mail.example.test',certificates:['web.pem']}],imap:[{domain:'mail.example.test',certificates:['imap.pem']}]}};
const matrix=context.window.StudioExchange.matrix(models,data);assert.equal(matrix.length,2);const mail=matrix.find(r=>r.domains[0]==='mail.example.test'),auto=matrix.find(r=>r.domains[0]==='autodiscover.example.test');assert.equal(mail.owners.length,3);assert.equal(auto.owners.join(','),'owa');assert.equal(mail.original.imap.join(','),'imap.pem');assert.equal(mail.original.owa.join(','),'web.pem');assert.equal(mail.certificates.length,2);assert.equal(auto.certificates.join(','),'auto.pem');assert.equal(JSON.stringify(models),before);
'''
        subprocess.run([node,'-e',script,str(source)],check=True,capture_output=True)
