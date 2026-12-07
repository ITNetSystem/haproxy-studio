import os
from pathlib import Path
import shutil
import subprocess
import unittest

class RemotePresetUITests(unittest.TestCase):
    def test_legacy_rds_is_hidden_for_new_services_but_editable_after_import(self):
        node=os.environ.get('NODE_BINARY') or shutil.which('node')
        if not node:self.skipTest('Node optional')
        source=Path(__file__).resolve().parents[1]/'haproxy_studio/static/services.js'
        script=r'''
const fs=require('fs'),vm=require('vm'),assert=require('assert'),context={window:{}};vm.runInNewContext(fs.readFileSync(process.argv[1],'utf8'),context);const filter=context.window.StudioServices.visiblePresets;const all=['rds','rdweb','rdp','rdgateway','rdwebproxy','https'].map(id=>({id,new_publication:!['rds','rdweb'].includes(id)}));assert.deepEqual(Array.from(filter(all),p=>p.id),['rdp','rdgateway','rdwebproxy','https']);assert(filter(all,{protocol:'rds'}).some(p=>p.id==='rds'));assert(filter(all,{protocol:'rdweb'}).some(p=>p.id==='rdweb'));assert(filter(all,{protocol:'tcp',classification:{id:'rds'}}).some(p=>p.id==='rds'));assert(filter(all,{protocol:'tcp',service_type_override:'rds'}).some(p=>p.id==='rds'));
'''
        subprocess.run([node,'-e',script,str(source)],check=True,capture_output=True)
