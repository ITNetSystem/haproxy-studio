import os
from pathlib import Path
import shutil
import subprocess
import unittest

class RemotePresetUITests(unittest.TestCase):
    def test_existing_only_presets_are_hidden_for_new_services_and_remain_editable(self):
        node=os.environ.get('NODE_BINARY') or shutil.which('node')
        if not node:self.skipTest('Node optional')
        source=Path(__file__).resolve().parents[1]/'haproxy_studio/static/services.js'
        script=r'''
const fs=require('fs'),vm=require('vm'),assert=require('assert'),context={window:{}};vm.runInNewContext(fs.readFileSync(process.argv[1],'utf8'),context);const filter=context.window.StudioServices.visiblePresets;const hidden=['rds','rdweb','sieve','websocket'];const all=[...hidden,'rdp','rdgateway','rdwebproxy','https'].map(id=>({id,new_publication:!hidden.includes(id)}));assert.deepEqual(Array.from(filter(all),p=>p.id),['rdp','rdgateway','rdwebproxy','https']);for(const id of hidden)assert(filter(all,{protocol:id}).some(p=>p.id===id));assert(filter(all,{protocol:'tcp',classification:{id:'rds'}}).some(p=>p.id==='rds'));assert(filter(all,{protocol:'tcp',service_type_override:'rds'}).some(p=>p.id==='rds'));
'''
        subprocess.run([node,'-e',script,str(source)],check=True,capture_output=True)
