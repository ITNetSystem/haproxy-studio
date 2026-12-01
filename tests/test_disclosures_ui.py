import os
from pathlib import Path
import shutil
import subprocess
import unittest

class DisclosuresUITests(unittest.TestCase):
    def test_expanded_nested_sections_follow_identity_not_row_position(self):
        node=os.environ.get('NODE_BINARY') or shutil.which('node')
        if not node:self.skipTest('Node optional')
        source=Path(__file__).resolve().parents[1]/'haproxy_studio/static/disclosures.js'
        script=r'''
const fs=require('fs'),vm=require('vm'),assert=require('assert');let focused='';function detail(key,open){const summary={focus(){focused=key}};return {id:'',dataset:{disclosureKey:key},open,querySelector(){return summary},summary}}
const one=detail('service-a',true),nested=detail('service-a-node-1',true),two=detail('service-b',false);const ctx={window:{},document:{activeElement:nested.summary}};vm.runInNewContext(fs.readFileSync(process.argv[1],'utf8'),ctx);const saved=ctx.window.StudioDisclosures.capture({querySelectorAll(){return [one,nested,two]}});const a=detail('service-a',false),n=detail('service-a-node-1',false),b=detail('service-b',true),newcomer=detail('new-service',false);ctx.window.StudioDisclosures.restore({querySelectorAll(){return [b,newcomer,a,n]}},saved);assert(a.open);assert(n.open);assert(!b.open);assert(!newcomer.open);assert.equal(focused,'service-a-node-1');
'''
        subprocess.run([node,'-e',script,str(source)],check=True,capture_output=True)
