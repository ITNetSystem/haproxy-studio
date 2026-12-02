import json
from pathlib import Path
import sqlite3
from unittest.mock import patch
from test_services import ServicesFixture
from haproxy_studio.registry import Registry
from haproxy_studio.core import Conflict
from haproxy_studio.services import clean
from haproxy_studio.publication_tls import select

class RegistryTests(ServicesFixture):
    def install(self,value=None):
        checked,draft=self.preview(value or self.data());self.assertTrue(checked['ok'],checked['output']);self.config.write_bytes(draft['raw']);registry=Registry(self.engine);self.engine.registry=registry;catalog=self.manager.catalog();return registry,catalog
    def test_initial_migration_keeps_config_and_scopes_certificate_to_domain(self):
        # A foreign certificate on the same socket is inventory, not ownership.
        import subprocess
        key=self.root/'foreign.key';crt=self.certs/'foreign.pem';subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(key),'-out',str(crt),'-days','2','-subj','/CN=foreign.example.test','-addext','subjectAltName=DNS:foreign.example.test'],capture_output=True,check=True);crt.write_bytes(crt.read_bytes()+key.read_bytes())
        registry,c=self.install(self.data(certificates=['foreign.pem']));before=self.config.read_bytes();self.assertEqual(['leaf.pem'],c['service_bindings'][c['services'][0]['id']][0]['certificates']);self.assertEqual(before,self.config.read_bytes());self.assertEqual('SQLite',c['registry']['storage']);self.assertEqual(0o600,registry.path.stat().st_mode&0o777);self.assertEqual(c['revision'],registry.revision());self.assertEqual(1,len(registry.models(c['revision'])))
    def test_drift_blocks_writes_until_explicit_adoption_without_touching_haproxy(self):
        registry,c=self.install();self.config.write_bytes(self.config.read_bytes()+b'# external change\n');c2=self.manager.catalog();self.assertTrue(c2['registry']['stale'])
        with self.assertRaises(Conflict):self.preview(c['services'][0])
        before=self.config.read_bytes();registry.adopt(c2['revision']);self.assertEqual(before,self.config.read_bytes());self.assertFalse(self.manager.catalog()['registry']['stale'])
    def test_apply_commits_registry_and_backup_and_sql_failure_restores_config(self):
        registry,c=self.install();self.settings.update(reload_command=['/bin/true'],health_command=['/bin/true']);m=c['services'][0];m['name']='Changed';checked,draft=self.preview(m);self.assertTrue(checked['ok']);result=self.engine.apply(draft);self.assertEqual(self.engine.snapshot()[1],registry.revision());self.assertTrue((self.engine.state/'backups'/result['backup']/'publications.sqlite3').is_file());before=self.config.read_bytes();revision=registry.revision();m=self.manager.catalog()['services'][0];m['name']='Rollback';_,draft=self.preview(m)
        with patch.object(registry,'commit',side_effect=sqlite3.OperationalError('simulated failure')):
            with self.assertRaisesRegex(ValueError,'восстановлен'):self.engine.apply(draft)
        self.assertEqual(before,self.config.read_bytes());self.assertEqual(revision,registry.revision())
    def test_service_certificate_choice_does_not_remove_other_domain_certificate(self):
        registry,c=self.install();(self.certs/'new.pem').write_bytes((self.certs/'leaf.pem').read_bytes());m=c['services'][0];m['set_certificates']=[dict(domain=m['domain'],certificates=['new.pem'])];checked,draft=self.preview(m);self.assertTrue(checked['ok'],checked['output']);self.assertEqual('new.pem',clean(draft['raw'])[1][0]['certificate_assignments'][0]['certificates'][0]);self.assertEqual(c['revision'],registry.revision())
    def test_shared_certificate_cannot_be_removed_from_another_publication(self):
        _,draft=self.preview(self.data());self.config.write_bytes(draft['raw']);_,draft=self.preview(self.data(name='Other service',domain='other.example.test'));self.config.write_bytes(draft['raw']);m=clean(draft['raw'])[1][0];(self.certs/'new.pem').write_bytes((self.certs/'leaf.pem').read_bytes())
        with self.assertRaisesRegex(ValueError,'принадлежит также'):select(self.manager,draft['raw'],m,[dict(domain='app.example.test',certificates=['new.pem'])])

    def test_imported_exchange_uses_scoped_domain_choices_in_one_transaction(self):
        from test_exchange_groups import ExchangeGroupTests
        from haproxy_studio.importer import Importer
        from haproxy_studio.exchange_groups import preview as group_preview
        source=ExchangeGroupTests.source(self).replace(b'bind 127.0.0.1:18080',('bind 127.0.0.1:18443 ssl crt '+str(self.certs/'leaf.pem')).encode());self.config.write_bytes(source);importer=Importer(self.manager);scan=importer.scan(dict(revision=self.engine.snapshot()[1]));_,draft=importer.preview(dict(revision=self.engine.snapshot()[1],fingerprint=scan['fingerprint'],selected=[r['id'] for r in scan['candidates']]));self.config.write_bytes(draft['raw']);registry=Registry(self.engine);self.engine.registry=registry;c=self.manager.catalog();(self.certs/'alias.pem').write_bytes((self.certs/'leaf.pem').read_bytes())
        for m in c['services']:m['set_certificates']=[dict(domain=d,certificates=['alias.pem']) for d in m['domains']]
        checked,new=group_preview(self.manager,dict(id=c['exchange_groups'][0]['id'],revision=c['revision'],services=c['services']));self.assertTrue(checked['ok'],checked['output']);models=clean(new['raw'])[1];self.assertTrue(all(m['certificate_assignments'][0]['certificates']==['alias.pem'] for m in models));self.assertNotIn(b'crt '+str(self.certs/'leaf.pem').encode(),new['raw']);self.assertEqual(c['revision'],registry.revision())

    def test_non_sni_tls_keeps_its_explicit_certificate_not_entire_inventory(self):
        registry,c=self.install(self.data('smtps',tls_mode='terminate',domain='',redirect=False));m=c['services'][0];rows=c['service_bindings'][m['id']];self.assertEqual('',rows[0]['domain']);self.assertEqual(['leaf.pem'],rows[0]['certificates']);(self.certs/'new.pem').write_bytes((self.certs/'leaf.pem').read_bytes());m['set_certificates']=[dict(domain='',certificates=['new.pem'])];checked,draft=self.preview(m);self.assertTrue(checked['ok'],checked['output']);self.assertEqual(['new.pem'],clean(draft['raw'])[1][0]['certificate_assignments'][0]['certificates'])

    def test_adding_a_name_and_certificate_in_one_imported_exchange_edit(self):
        import subprocess
        from test_exchange_groups import ExchangeGroupTests
        from haproxy_studio.importer import Importer
        from haproxy_studio.exchange_groups import preview as group_preview
        new_domain='new.child.example.test';key=self.root/'new.key';file=self.certs/'new.pem'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(key),'-out',str(file),'-days','2','-subj','/CN='+new_domain,'-addext','subjectAltName=DNS:'+new_domain],check=True,capture_output=True);file.write_bytes(file.read_bytes()+key.read_bytes())
        self.config.write_bytes(ExchangeGroupTests.source(self).replace(b'bind 127.0.0.1:18080',('bind 127.0.0.1:18443 ssl crt '+str(self.certs/'leaf.pem')).encode()));importer=Importer(self.manager);scan=importer.scan(dict(revision=self.engine.snapshot()[1]));_,draft=importer.preview(dict(revision=self.engine.snapshot()[1],fingerprint=scan['fingerprint'],selected=[r['id'] for r in scan['candidates']]));self.config.write_bytes(draft['raw']);c=self.manager.catalog()
        for model in c['services']:model['aliases']=[new_domain];model['set_certificates']=[dict(domain=new_domain,certificates=['new.pem'])]
        checked,new=group_preview(self.manager,dict(id=c['exchange_groups'][0]['id'],revision=c['revision'],services=c['services']));self.assertTrue(checked['ok'],checked['output']);models=clean(new['raw'])[1];self.assertTrue(all(new_domain in m['domains'] for m in models));self.assertTrue(all(any(r['domain']==new_domain and r['certificates']==['new.pem'] for r in m['certificate_assignments']) for m in models));self.assertIn(('crt '+str(file)).encode(),new['raw'])

    def test_native_tls_adds_name_and_certificate_together_without_registry_mutation(self):
        registry,c=self.install();(self.certs/'new.pem').write_bytes((self.certs/'leaf.pem').read_bytes());m=c['services'][0];m['aliases']=['other.example.test'];m['set_certificates']=[dict(domain='other.example.test',certificates=['new.pem'])]
        checked,draft=self.preview(m);self.assertTrue(checked['ok'],checked['output']);updated=clean(draft['raw'])[1][0];self.assertIn('other.example.test',updated['domains']);self.assertIn(dict(domain='other.example.test',certificates=['new.pem']),updated['certificate_assignments']);self.assertEqual(c['revision'],registry.revision())
        for changes in ['invalid',[dict(domain='foreign.example.test',certificates=['new.pem'])],[dict(domain='other.example.test',certificates='new.pem')]]:
            with self.subTest(changes=changes),self.assertRaises(ValueError):self.preview(dict(m,set_certificates=changes))
