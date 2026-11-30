import copy
from pathlib import Path
import test_exchange_groups
from test_services import ServicesFixture
from haproxy_studio.importer import Importer
from haproxy_studio.exchange_groups import preview
from haproxy_studio.services import clean

class BindCertificateTests(ServicesFixture):
    source=test_exchange_groups.ExchangeGroupTests.source
    adopt=test_exchange_groups.ExchangeGroupTests.adopt
    request=test_exchange_groups.ExchangeGroupTests.request
    def adopt_tls(self):
        raw=self.source().replace(b'bind 127.0.0.1:18080',('bind 127.0.0.1:18443 ssl crt '+str(self.certs/'leaf.pem')).encode())
        self.config.write_bytes(raw);value=dict(revision=self.engine.snapshot()[1]);report=Importer(self.manager).scan(value);self.assertEqual(8,len(report['candidates']))
        checked,draft=Importer(self.manager).preview(dict(value,fingerprint=report['fingerprint'],selected=[c['id'] for c in report['candidates']]));self.assertTrue(checked['ok'],checked['output']);self.config.write_bytes(draft['raw']);return self.manager.catalog()
    def test_group_addition_keeps_existing_files_pools_and_noop_after_apply(self):
        c=self.adopt_tls();before=self.config.read_bytes();path=self.certs/'added.pem';path.write_bytes((self.certs/'leaf.pem').read_bytes());m=c['services'][0];m['add_certificates']=['added.pem'];checked,draft=preview(self.manager,self.request(c))
        self.assertTrue(checked['ok'],checked['output']);self.assertEqual(before,self.config.read_bytes());self.assertIn(('crt '+str(self.certs/'leaf.pem')+' crt '+str(path)).encode(),draft['raw']);self.assertEqual(1,draft['raw'].count(('crt '+str(path)).encode()));self.assertEqual(8,draft['raw'].count(b'slowstart 30s'));self.assertNotIn('add_certificates',str(clean(draft['raw'])[1]));self.assertTrue(any('общему TLS-входу' in x for x in checked['summary']))
        self.config.write_bytes(draft['raw']);c=self.manager.catalog();c['services'][0]['add_certificates']=['added.pem'];checked,again=preview(self.manager,self.request(c));self.assertTrue(checked['ok']);self.assertEqual(draft['raw'],again['raw'])
    def test_single_imported_service_can_attach_certificate(self):
        c=self.adopt_tls();path=self.certs/'added.pem';path.write_bytes((self.certs/'leaf.pem').read_bytes());m=copy.deepcopy(c['services'][0]);m['add_certificates']=['added.pem'];checked,draft=self.manager.preview(m,c['revision']);self.assertTrue(checked['ok'],checked['output']);self.assertIn(('crt '+str(path)).encode(),draft['raw'])
    def test_missing_traversal_plain_and_invalid_certificates_are_rejected(self):
        c=self.adopt_tls();before=self.config.read_bytes()
        for name in ['../leaf.pem','missing.pem','bad.pem']:
            (self.certs/'bad.pem').write_text('not a certificate');request=copy.deepcopy(c);request['services'][0]['add_certificates']=[name]
            with self.assertRaises(ValueError):preview(self.manager,self.request(request))
        self.assertEqual(before,self.config.read_bytes());c=self.adopt();c['services'][0]['add_certificates']=['leaf.pem']
        with self.assertRaises(ValueError):preview(self.manager,self.request(c))
    def test_inline_bind_comment_preserved_after_added_crt(self):
        c=self.adopt_tls();self.config.write_bytes(self.config.read_bytes().replace(('crt '+str(self.certs/'leaf.pem')).encode(),('crt '+str(self.certs/'leaf.pem')+' # keep this').encode()));c=self.manager.catalog();(self.certs/'added.pem').write_bytes((self.certs/'leaf.pem').read_bytes());c['services'][0]['add_certificates']=['added.pem'];checked,draft=preview(self.manager,self.request(c));self.assertTrue(checked['ok'],checked['output']);self.assertIn(('crt '+str(self.certs/'added.pem')+' # keep this').encode(),draft['raw'])
    def test_addition_targets_https_smtps_and_imaps_independently(self):
        c=self.adopt_tls();path=self.certs/'added.pem';path.write_bytes((self.certs/'leaf.pem').read_bytes())
        extra=''
        for name,port,internal in [('smtps',19465,587),('imaps',19993,993)]:
            extra+='frontend '+name+'\n bind 127.0.0.1:'+str(port)+' ssl crt '+str(self.certs/'leaf.pem')+'\n mode tcp\n use_backend '+name+'_pool if { ssl_fc_sni -i app.example.test }\nbackend '+name+'_pool\n mode tcp\n server mail 192.0.2.5:'+str(internal)+' check\n'
        self.config.write_bytes(self.config.read_bytes()+extra.encode());value=dict(revision=self.engine.snapshot()[1]);report=Importer(self.manager).scan(value);self.assertEqual(2,len(report['candidates']));checked,draft=Importer(self.manager).preview(dict(value,fingerprint=report['fingerprint'],selected=[x['id'] for x in report['candidates']]));self.assertTrue(checked['ok'],checked['output']);self.config.write_bytes(draft['raw'])
        for port in (18443,19465,19993):
            c=self.manager.catalog();m=next(m for m in c['services'] if m['port']==port);m['add_certificates']=['added.pem'];m['sni_domains']=m['domains'];checked,draft=self.manager.preview(m,c['revision']);self.assertTrue(checked['ok'],checked['output']);self.config.write_bytes(draft['raw'])
        self.assertEqual(3,self.config.read_bytes().count(('crt '+str(path)).encode()))
