import copy
from test_services import ServicesFixture
from haproxy_studio.exchange_mail import preview
from haproxy_studio.services import clean
from haproxy_studio.domain_bindings import prepare

class DomainBindingsTests(ServicesFixture):
    def rows(self):
        return [dict(domains=['app.example.test'],certificate='leaf.pem',services=['https','imaps'],primary=True),dict(domains=['other.example.test'],certificate='leaf.pem',services=['https','smtps','submission'],primary=False)]

    def test_explicit_matrix_generates_protocol_specific_domains_and_survives_reload(self):
        value=self.data('exchange',domain_bindings=self.rows(),upstream_verify=False,upstream_sni=False)
        checked,draft=preview(self.manager,value,self.engine.snapshot()[1]);self.assertTrue(checked['ok'],checked['output'])
        models=clean(draft['raw'])[1];root=next(m for m in models if m['protocol']=='exchange')
        self.assertEqual(self.rows(),root['domain_bindings']);self.assertEqual(['app.example.test','other.example.test'],root['domains'])
        imaps=next(m for m in models if m['protocol']=='imaps');smtps=next(m for m in models if m['protocol']=='smtps');submission=next(m for m in models if m['protocol']=='submission')
        self.assertEqual(['app.example.test'],imaps['domains']);self.assertEqual(['other.example.test'],smtps['domains']);self.assertEqual([],submission['domains']);self.assertFalse(submission['sni_routing']);self.assertFalse(submission['upstream_tls'])
        self.config.write_bytes(draft['raw']);checked,again=preview(self.manager,root,self.engine.snapshot()[1]);self.assertTrue(checked['ok'],checked['output']);self.assertEqual(draft['raw'],again['raw'])

    def test_remove_protocol_disables_child_without_leaving_active_listener(self):
        value=self.data('exchange',domain_bindings=self.rows());_,draft=preview(self.manager,value,self.engine.snapshot()[1]);self.config.write_bytes(draft['raw']);root=next(m for m in clean(draft['raw'])[1] if m['protocol']=='exchange')
        root['domain_bindings'][0]['services']=['https'];checked,changed=preview(self.manager,root,self.engine.snapshot()[1]);self.assertTrue(checked['ok'],checked['output']);m=next(m for m in clean(changed['raw'])[1] if m['protocol']=='imaps');self.assertFalse(m['enabled'])

    def test_rejects_duplicate_primary_domains_unknown_protocol_and_wrong_certificate(self):
        for mutate in [lambda r:r[1].update(primary=True),lambda r:r[1].update(domains=['app.example.test']),lambda r:r[1].update(services=['rdp']),lambda r:r[0].update(certificate='missing.pem'),lambda r:r[1].update(domains=['foreign.example.test']),lambda r:r[0].update(services=['imaps'])]:
            rows=self.rows();mutate(rows)
            with self.subTest(rows=rows),self.assertRaises(ValueError):prepare(self.manager,self.data('exchange',domain_bindings=rows))

    def test_main_certificate_order_and_unchecked_web_service_denies(self):
        rows=self.rows();rows[0]['primary']=False;rows[1]['primary']=True
        value=self.data('exchange',domain_bindings=rows,routes=[dict(path='/owa',action='backend'),dict(path='/ecp',action='deny')]);checked,draft=preview(self.manager,value,self.engine.snapshot()[1]);self.assertTrue(checked['ok'],checked['output']);root=next(m for m in clean(draft['raw'])[1] if m['protocol']=='exchange');self.assertEqual('other.example.test',root['domain']);self.assertIn(b'http-request deny deny_status 403',draft['raw'])

    def test_change_certificate_updates_shared_bind_baseline_and_saved_domain_table(self):
        from pathlib import Path
        from haproxy_studio.resources import Resources
        folder=Path(self.crypto.name);(self.certs/'new.pem').write_bytes((folder/'other.crt').read_bytes()+(folder/'other.key').read_bytes())
        self.config.write_bytes(('global\ndefaults\n mode http\n timeout connect 5s\n timeout client 30s\n timeout server 30s\nfrontend shared\n bind 127.0.0.1:18443 ssl crt '+str(self.certs/'leaf.pem')+'\n mode http\n').encode())
        value=self.data(domain_bindings=[dict(domains=['app.example.test'],certificate='leaf.pem',services=['https'],primary=True)],port=18443,bind_address='127.0.0.1',redirect=False)
        checked,draft=self.preview(value);self.assertTrue(checked['ok'],checked['output']);self.config.write_bytes(draft['raw']);root=clean(draft['raw'])[1][0]
        root['domain_bindings'][0]['certificate']='new.pem'
        checked,changed=self.preview(root);self.assertTrue(checked['ok'],checked['output']);self.assertNotIn(b'crt '+str(self.certs/'leaf.pem').encode(),changed['raw']);self.config.write_bytes(changed['raw']);self.assertEqual([],Resources(self.engine).certificate_references('leaf.pem'));self.assertEqual('new.pem',clean(changed['raw'])[1][0]['domain_bindings'][0]['certificate'])

    def test_inherited_mail_servers_follow_parent_without_changing_internal_port(self):
        value=self.data('exchange',domain_bindings=self.rows());_,draft=preview(self.manager,value,self.engine.snapshot()[1]);self.config.write_bytes(draft['raw']);root=next(m for m in clean(draft['raw'])[1] if m['protocol']=='exchange')
        root['balance']='leastconn';root['backends'].append(dict(host='192.0.2.16',port=443,weight=1,backup=False));checked,new=preview(self.manager,root,self.engine.snapshot()[1]);self.assertTrue(checked['ok'],checked['output'])
        mail=[m for m in clean(new['raw'])[1] if m['protocol']!='exchange'];self.assertTrue(all(len(m['backends'])==2 for m in mail));self.assertTrue(all(m['balance']=='leastconn' for m in mail));self.assertTrue(all({b['port'] for b in m['backends']}=={m['port']} for m in mail))

    def test_existing_smtps_to_plain_submission_preserves_backend_transport(self):
        rows=self.rows();value=self.data('exchange',domain_bindings=rows,exchange_mail=[self.data('smtps',name='Existing mail',domain='',port=465,tls_mode='terminate',sni_routing=True,sni_domains=['other.example.test'],upstream_tls=False,upstream_verify=False,backends=[dict(host='192.0.2.15',port=587)])])
        checked,draft=preview(self.manager,value,self.engine.snapshot()[1]);self.assertTrue(checked['ok'],checked['output']);mail=next(m for m in clean(draft['raw'])[1] if m['protocol']=='smtps');self.assertFalse(mail['upstream_tls']);self.assertEqual(587,mail['backends'][0]['port'])
