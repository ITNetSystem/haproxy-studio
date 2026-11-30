import copy
import subprocess
from test_services import ServicesFixture
import test_exchange_groups
from haproxy_studio.importer import Importer
from haproxy_studio.services import clean
from haproxy_studio.exchange_groups import preview
from haproxy_studio.resources import Resources

class TLSSelectionTests(ServicesFixture):
    source=test_exchange_groups.ExchangeGroupTests.source
    request=test_exchange_groups.ExchangeGroupTests.request
    def prepare(self,distinct=False):
        keep=self.certs/'keep.pem'
        if distinct:
            key=self.root/'keep.key';crt=self.root/'keep.crt';subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(key),'-out',str(crt),'-days','2','-subj','/CN=spare.example.test','-addext','subjectAltName=DNS:spare.example.test'],capture_output=True,check=True);keep.write_bytes(crt.read_bytes()+key.read_bytes())
        else:keep.write_bytes((self.certs/'leaf.pem').read_bytes())
        self.config.write_bytes(self.source().replace(b'bind 127.0.0.1:18080',('bind 127.0.0.1:18443 ssl crt '+str(self.certs/'leaf.pem')+' crt '+str(keep)).encode()));value=dict(revision=self.engine.snapshot()[1]);report=Importer(self.manager).scan(value);checked,draft=Importer(self.manager).preview(dict(value,fingerprint=report['fingerprint'],selected=[c['id'] for c in report['candidates']]));self.assertTrue(checked['ok'],checked['output']);self.config.write_bytes(draft['raw']);return self.manager.catalog()
    def test_unselect_updates_shared_bind_and_all_saved_models(self):
        c=self.prepare();before=self.config.read_bytes();c['services'][0]['keep_certificates']=['keep.pem'];checked,draft=preview(self.manager,self.request(c));self.assertTrue(checked['ok'],checked['output']);self.assertEqual(before,self.config.read_bytes());self.assertNotIn(b'leaf.pem',draft['raw']);self.assertTrue(all(m['certificate']=='keep.pem' and m['certificates']==['keep.pem'] for m in clean(draft['raw'])[1]));self.config.write_bytes(draft['raw']);self.assertEqual([],Resources(self.engine).certificate_references('leaf.pem'))
    def test_unselect_cannot_remove_certificate_needed_by_other_domains(self):
        c=self.prepare(True);c['services'][0]['keep_certificates']=['keep.pem'];before=self.config.read_bytes()
        with self.assertRaisesRegex(ValueError,'ещё нужен'):preview(self.manager,self.request(c))
        self.assertEqual(before,self.config.read_bytes())
    def test_retired_domains_release_certificate_automatically(self):
        c=self.prepare(True)
        for m in c['services']:m.update(domain='spare.example.test',aliases=[])
        checked,draft=preview(self.manager,self.request(c));self.assertTrue(checked['ok'],checked['output']);self.assertNotIn(b'leaf.pem',draft['raw']);self.config.write_bytes(draft['raw']);self.assertEqual([],Resources(self.engine).certificate_references('leaf.pem'))
    def test_deleting_one_path_keeps_certificate_needed_by_remaining_paths(self):
        c=self.prepare(True);checked,draft=self.manager.preview(c['services'][0],c['revision'],'delete');self.assertTrue(checked['ok'],checked['output']);self.assertIn(('crt '+str(self.certs/'leaf.pem')).encode(),draft['raw']);self.assertTrue(any('сохранён на общем входе' in w for w in checked['warnings']))
    def test_last_certificate_cannot_be_unselected(self):
        c=self.prepare();c['services'][0]['keep_certificates']=[]
        with self.assertRaisesRegex(ValueError,'хотя бы один'):preview(self.manager,self.request(c))
    def test_native_service_unselects_primary_and_updates_actual_bind(self):
        (self.certs/'keep.pem').write_bytes((self.certs/'leaf.pem').read_bytes());checked,draft=self.preview(self.data(certificates=['keep.pem']));self.assertTrue(checked['ok']);self.config.write_bytes(draft['raw']);model=clean(draft['raw'])[1][0];model['keep_certificates']=['keep.pem'];checked,draft=self.manager.preview(model,self.engine.snapshot()[1]);self.assertTrue(checked['ok'],checked['output']);self.assertNotIn(b'leaf.pem',draft['raw']);self.assertEqual('keep.pem',clean(draft['raw'])[1][0]['certificate'])
    def test_disabled_native_service_can_change_saved_certificate_selection(self):
        (self.certs/'keep.pem').write_bytes((self.certs/'leaf.pem').read_bytes());checked,draft=self.preview(self.data(enabled=False));self.assertTrue(checked['ok']);self.config.write_bytes(draft['raw']);model=clean(draft['raw'])[1][0];model['keep_certificates']=['keep.pem'];checked,draft=self.manager.preview(model,self.engine.snapshot()[1]);self.assertTrue(checked['ok'],checked['output']);self.assertEqual('keep.pem',clean(draft['raw'])[1][0]['certificate'])
    def test_unselect_updates_saved_tls_baseline_of_shared_native_publication(self):
        self.prepare();(self.certs/'panel.pem').write_bytes((self.certs/'leaf.pem').read_bytes());checked,draft=self.preview(self.data(domain='other.example.test',port=18443,bind_address='127.0.0.1',certificate='panel.pem'));self.assertTrue(checked['ok'],checked['output']);self.assertIn(b'# studio-tls-base ',draft['raw']);self.config.write_bytes(draft['raw']);c=self.manager.catalog();m=next(m for m in c['services'] if m.get('import_pool'));m['keep_certificates']=['keep.pem','panel.pem'];checked,draft=self.manager.preview(m,c['revision']);self.assertTrue(checked['ok'],checked['output']);base,models=clean(draft['raw']);self.assertNotIn('leaf.pem',base);self.assertNotIn(b'leaf.pem',draft['raw']);self.config.write_bytes(draft['raw']);self.assertEqual([],Resources(self.engine).certificate_references('leaf.pem'))
