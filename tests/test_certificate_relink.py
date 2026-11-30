from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from test_services import ServicesFixture
from haproxy_studio.certificate_names import preview
from haproxy_studio.services import clean
from haproxy_studio.resources import Resources
from haproxy_studio.core import Conflict

class CertificateRelinkTests(ServicesFixture):
    def prepare(self):
        self.target=self.certs/'keep.pem';self.target.write_bytes((self.certs/'leaf.pem').read_bytes())
        checked,draft=self.preview(self.data(certificate='leaf.pem',certificates=['leaf.pem','keep.pem']));self.assertTrue(checked['ok'],checked['output']);self.config.write_bytes(draft['raw']);return self.config.read_bytes()
    def request(self):return dict(name='leaf.pem',replacement='keep.pem',revision=self.engine.snapshot()[1])
    def test_relink_deduplicates_models_and_binds_and_allows_delete_after_apply(self):
        before=self.prepare();checked,draft=preview(self.engine,self.request(),relink=True);self.assertTrue(checked['ok'],checked['output']);self.assertEqual(before,self.config.read_bytes());self.assertTrue((self.certs/'leaf.pem').exists());models=clean(draft['raw'])[1];self.assertEqual('keep.pem',models[0]['certificate']);self.assertEqual(['keep.pem'],models[0]['certificates']);self.assertNotIn(b'leaf.pem',draft['raw']);self.assertEqual(1,draft['raw'].count(('crt '+str(self.target)).encode()))
        with patch.object(self.engine,'command',return_value=SimpleNamespace(returncode=0,stdout=b'',stderr=b'')),patch.object(self.engine,'runtime',return_value=''):self.engine.apply(draft)
        resources=Resources(self.engine);self.assertEqual([],resources.certificate_references('leaf.pem'));resources.manage_certificate(dict(name='leaf.pem',action='delete',confirm=True));self.assertFalse((self.certs/'leaf.pem').exists());self.assertTrue(self.target.exists())
    def test_tls_baseline_and_disabled_model_are_updated(self):
        self.prepare();base,models=clean(self.config.read_bytes());model=models[0];model['enabled']=False;raw,_=self.manager.render(base,[model],probe=False);self.config.write_bytes(raw);checked,draft=preview(self.engine,self.request(),relink=True);self.assertTrue(checked['ok'],checked['output']);self.assertEqual('keep.pem',clean(draft['raw'])[1][0]['certificate']);self.assertNotIn(b'leaf.pem',draft['raw'])
    def test_reload_failure_keeps_old_files_and_references(self):
        before=self.prepare();checked,draft=preview(self.engine,self.request(),relink=True);original=self.engine.command
        def command(args,**kw):
            if args==self.settings['reload_command']:return SimpleNamespace(returncode=1,stdout=b'',stderr=b'failed')
            return original(args,**kw)
        with patch.object(self.engine,'command',side_effect=command),patch.object(self.engine,'runtime',return_value=''):
            with self.assertRaises(ValueError):self.engine.apply(draft)
        self.assertEqual(before,self.config.read_bytes());self.assertTrue((self.certs/'leaf.pem').exists());self.assertTrue(self.target.exists())
    def test_stale_missing_incompatible_and_directory_sources_reject(self):
        self.prepare();value=self.request();value['revision']='stale'
        with self.assertRaises(Conflict):preview(self.engine,value,relink=True)
        for name in ['missing.pem','../keep.pem','leaf.pem']:
            value=self.request();value['replacement']=name
            with self.assertRaises(ValueError):preview(self.engine,value,relink=True)
        self.target.write_text('invalid')
        with self.assertRaises(ValueError):preview(self.engine,self.request(),relink=True)
    def test_shared_tls_baseline_remains_valid_and_no_old_references_survive(self):
        self.target=self.certs/'keep.pem';self.target.write_bytes((self.certs/'leaf.pem').read_bytes())
        raw=self.config.read_bytes().replace(b'bind 127.0.0.1:18080',('bind *:443 ssl crt '+str(self.certs/'leaf.pem')).encode());self.config.write_bytes(raw)
        checked,draft=self.preview(self.data(certificates=['keep.pem']));self.assertTrue(checked['ok'],checked['output']);self.assertIn(b'# studio-tls-base ',draft['raw']);self.config.write_bytes(draft['raw'])
        checked,draft=preview(self.engine,self.request(),relink=True);self.assertTrue(checked['ok'],checked['output']);base,models=clean(draft['raw']);self.assertNotIn('leaf.pem',base);self.assertEqual('keep.pem',models[0]['certificate']);self.config.write_bytes(draft['raw']);self.assertEqual([],Resources(self.engine).certificate_references('leaf.pem'))
    def test_target_must_preserve_old_domain_coverage(self):
        import subprocess
        self.prepare();key=self.root/'key';key.write_text(self.key);crt=self.root/'narrow.crt';subprocess.run(['openssl','req','-new','-x509','-key',str(key),'-out',str(crt),'-days','2','-subj','/CN=app.example.test','-addext','subjectAltName=DNS:app.example.test'],capture_output=True,check=True);self.target.write_text(crt.read_text()+self.key)
        with self.assertRaisesRegex(ValueError,'other.example.test'):preview(self.engine,self.request(),relink=True)
    def test_directory_and_crt_list_are_not_silently_relinked(self):
        self.prepare();before=self.config.read_bytes()
        for option in ['crt '+str(self.certs),'crt-list '+str(self.root/'list')]:
            (self.root/'list').write_text(str(self.certs/'leaf.pem')+'\n');self.config.write_bytes(before.replace(b'bind 127.0.0.1:18080',('bind 127.0.0.1:18443 ssl '+option).encode()))
            with self.assertRaises(ValueError):preview(self.engine,self.request(),relink=True)
