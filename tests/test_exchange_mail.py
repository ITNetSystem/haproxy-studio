from test_services import ServicesFixture
from haproxy_studio.exchange_mail import preview
from haproxy_studio.exchange_groups import groups
from haproxy_studio.services import clean

class ExchangeMailTests(ServicesFixture):
    def test_smtps_and_submission_can_use_same_internal_port(self):
        value=self.data('exchange')
        value['domain_bindings']=[dict(domains=['app.example.test'],certificate='leaf.pem',
                                       primary=True,services=['https','smtps','submission'])]
        value['exchange_mail']=[
            self.data('smtps',port=465,tls_mode='terminate',upstream_tls=False,exchange_inherit_pool=True),
            self.data('submission',port=587,tls_mode='plain',exchange_inherit_pool=True),
        ]
        for mail in value['exchange_mail']:
            mail['backends'][0]['port']=587
        checked,draft=preview(self.manager,value,self.engine.snapshot()[1])
        self.assertTrue(checked['ok'],checked['output'])
        _,models=clean(draft['raw'])
        smtps=next(m for m in models if m['protocol']=='smtps')
        submission=next(m for m in models if m['protocol']=='submission')
        self.assertEqual((465,587),(smtps['port'],submission['port']))
        self.assertEqual({587},{s['port'] for m in (smtps,submission) for s in m['backends']})
        self.assertFalse(smtps['upstream_tls'])
        self.assertIn(b':465 ssl crt ',draft['raw'])
        self.assertIn(b'bind 0.0.0.0:587\n',draft['raw'])

    def test_bundle_create_edit_disable_delete_and_single_card(self):
        value=self.data('exchange',name='Company Exchange')
        value['exchange_mail']=[self.data(p,name=p.upper(),domain='',sni_routing=True,sni_domains=['app.example.test'],tls_mode='passthrough',redirect=False) for p in ('imaps','smtps')]
        checked,draft=preview(self.manager,value,self.engine.snapshot()[1]);self.assertTrue(checked['ok'],checked['output']);self.assertEqual(3,len(clean(draft['raw'])[1]));self.config.write_bytes(draft['raw'])
        base,models=clean(draft['raw']);g=groups(models,base,self.settings)[0];self.assertEqual(3,len(g['members']));root=next(m for m in models if m['protocol']=='exchange');self.assertTrue(all(m.get('exchange_parent')==root['id'] for m in models if m!=root))
        checked,again=preview(self.manager,root,self.engine.snapshot()[1]);self.assertTrue(checked['ok']);self.assertEqual(draft['raw'],again['raw'])
        checked,disabled=preview(self.manager,dict(root,enabled=False),self.engine.snapshot()[1]);self.assertTrue(checked['ok']);self.assertTrue(all(not m['enabled'] for m in clean(disabled['raw'])[1]))
        checked,deleted=preview(self.manager,root,self.engine.snapshot()[1],'delete');self.assertTrue(checked['ok']);self.assertEqual([],clean(deleted['raw'])[1])
    def test_ambiguous_domains_are_not_grouped(self):
        a=self.manager.normalize(self.data('exchange'),'a'*16);b=dict(a,id='b'*16);mail=self.manager.normalize(self.data('imaps',sni_routing=True,sni_domains=['app.example.test']),'c'*16)
        result=groups([a,b,mail],'',self.settings);self.assertTrue(all(mail['id'] not in g['members'] for g in result))
    def test_port_conflict_blocks_entire_bundle_without_writes(self):
        original=self.config.read_bytes();value=self.data('exchange');value['exchange_mail']=[self.data('imaps',port=18080,sni_routing=True,sni_domains=['app.example.test'])]
        with self.assertRaises(ValueError):preview(self.manager,value,self.engine.snapshot()[1])
        self.assertEqual(original,self.config.read_bytes())

    def test_recognized_tls_mail_joins_exchange_without_rewriting_transport(self):
        root=self.manager.normalize(self.data('exchange'),'a'*16)
        mail=self.manager.normalize(self.data('tls',port=465,sni_routing=True,sni_domains=['app.example.test'],tls_mode='terminate'),'b'*16)
        before=dict(mail)
        result=groups([root,mail],'',self.settings)
        self.assertEqual(['a'*16,'b'*16],result[0]['members'])
        self.assertEqual('SMTPS',result[0]['roles']['b'*16])
        self.assertEqual(before['protocol'],mail['protocol'])

    def test_imported_exchange_can_edit_new_native_mail_member(self):
        from test_exchange_groups import ExchangeGroupTests
        from haproxy_studio.importer import Importer
        from haproxy_studio.exchange_groups import preview as group_preview
        self.config.write_bytes(ExchangeGroupTests.source(self))
        request=dict(revision=self.engine.snapshot()[1]);scan=Importer(self.manager).scan(request)
        checked,draft=Importer(self.manager).preview(dict(request,fingerprint=scan['fingerprint'],selected=[c['id'] for c in scan['candidates']]))
        self.config.write_bytes(draft['raw']);root=clean(draft['raw'])[1][0]
        checked,added=self.preview(self.data('imaps',name='IMAPS Exchange',exchange_parent=root['id'],sni_routing=True,sni_domains=['app.example.test']))
        self.assertTrue(checked['ok'],checked['output']);self.config.write_bytes(added['raw']);catalog=self.manager.catalog();group=catalog['exchange_groups'][0]
        self.assertEqual(9,len(group['members']))
        checked,edited=group_preview(self.manager,dict(id=group['id'],revision=catalog['revision'],services=catalog['services']))
        self.assertTrue(checked['ok'],checked['output']);self.assertEqual(added['raw'],edited['raw'])
        old_models=clean(added['raw'])[1]
        checked,new=preview(self.manager,self.data('exchange',name='Independent Exchange',domain='other.example.test',exchange_mail=[]),self.engine.snapshot()[1])
        self.assertTrue(checked['ok'],checked['output']);self.assertEqual(old_models,clean(new['raw'])[1][:-1]);self.assertEqual(1,len(clean(new['raw'])[1])-len(old_models))

    def test_exchange_can_publish_starttls_143_and_587_without_sni(self):
        value=self.data('exchange');value['exchange_mail']=[self.data(p,name=p,domain='',certificate='',redirect=False) for p in ('imap','submission')]
        checked,draft=preview(self.manager,value,self.engine.snapshot()[1]);self.assertTrue(checked['ok'],checked['output'])
        base,models=clean(draft['raw']);mail=[m for m in models if m['protocol']!='exchange']
        self.assertEqual({143,587},{m['port'] for m in mail});self.assertTrue(all(m['tls_mode']=='plain' and not m['sni_routing'] and not m['upstream_tls'] for m in mail))
        self.assertEqual(3,len(groups(models,base,self.settings)[0]['members']))

    def test_manual_submission_shown_inside_exchange_without_claiming_import(self):
        from haproxy_studio.exchange_mail import attach_inventory
        from haproxy_studio.discovery import discover
        from haproxy_studio.services import bindings
        root=self.manager.normalize(self.data('exchange'),'a'*16)
        source=b'global\ndefaults\n mode tcp\n timeout connect 5s\n timeout client 30s\n timeout server 30s\nfrontend mail_smtp_587\n bind :587\n mode tcp\n use_backend submission_pool if { ssl_fc_sni app.example.test }\nbackend submission_pool\n mode tcp\n server mail 192.0.2.15:587\n'
        farms=groups([root],'',self.settings);items=discover(source,settings=self.settings);self.assertEqual(1,len(items));attach_inventory(farms,items,[root])
        self.assertEqual(farms[0]['id'],items[0]['exchange_group']);self.assertIn('ssl_fc_sni',items[0]['routing_issue']);self.assertEqual('manual',items[0]['management']);self.assertEqual(1,len(farms[0]['retained_mail']))

    def test_plain_mail_groups_by_unique_exchange_ip_ignoring_port(self):
        root=self.manager.normalize(self.data('exchange'),'a'*16)
        mail=self.manager.normalize(self.data('submission',certificate=''),'b'*16)
        self.assertEqual([],mail['domains'])
        self.assertEqual(['a'*16,'b'*16],groups([root,mail],'',self.settings)[0]['members'])
        other=dict(root,id='c'*16)
        self.assertTrue(all(mail['id'] not in g['members'] for g in groups([root,other,mail],'',self.settings)))

    def test_conflicting_domain_and_pool_addresses_do_not_cross_link_farms(self):
        a=self.manager.normalize(self.data('exchange',domain='app.example.test'),'a'*16)
        b=self.manager.normalize(self.data('exchange',domain='other.example.test',backends=[dict(host='192.0.2.99',port=443)]),'b'*16)
        mail=self.manager.normalize(self.data('imaps',sni_routing=True,sni_domains=['app.example.test'],backends=[dict(host='192.0.2.99',port=993)]),'c'*16)
        self.assertTrue(all(mail['id'] not in g['members'] for g in groups([a,b,mail],'',self.settings)))

    def test_delete_root_with_empty_mail_payload_deletes_all_managed_children(self):
        value=self.data('exchange');value['exchange_mail']=[self.data('imap')]
        checked,draft=preview(self.manager,value,self.engine.snapshot()[1]);self.assertTrue(checked['ok']);self.config.write_bytes(draft['raw'])
        root=next(m for m in clean(draft['raw'])[1] if m['protocol']=='exchange')
        checked,deleted=preview(self.manager,dict(root,exchange_mail=[]),self.engine.snapshot()[1],'delete')
        self.assertTrue(checked['ok']);self.assertEqual([],clean(deleted['raw'])[1])

    def test_bad_compound_payload_is_rejected_as_validation_error(self):
        for value in (None,[],dict(self.data('exchange'),exchange_mail=[{}])):
            with self.subTest(value=type(value)):
                with self.assertRaises(ValueError):preview(self.manager,value,self.engine.snapshot()[1])

    def test_manual_fallback_does_not_inherit_other_exchange_domain_acls(self):
        from haproxy_studio.discovery import discover
        from haproxy_studio.exchange_mail import attach_inventory
        ev=self.manager.normalize(self.data('exchange',name='Exchange EV',domain='other.example.test',backends=[dict(host='192.0.2.99',port=443)]),'e'*16)
        pmir=self.manager.normalize(self.data('exchange',name='Exchange PMIR'),'a'*16)
        source=b'global\ndefaults\n mode tcp\nfrontend mail_smtp_587\n bind :587\n mode tcp\n acl pmir ssl_fc_sni -i app.example.test\n acl vcs ssl_fc_sni -i vcs.example.test\n use_backend pmir_pool if pmir\n use_backend vcs_pool if vcs\n default_backend ev_pool\nbackend ev_pool\n mode tcp\n server ev1 192.0.2.99:587\nbackend pmir_pool\n mode tcp\n server pmir1 192.0.2.15:587\nbackend vcs_pool\n mode tcp\n server vcs1 192.0.2.44:587\n'
        self.config.write_bytes(source);before=self.config.read_bytes();items=discover(source,settings=self.settings);fallback=next(m for m in items if m['backend']=='ev_pool');self.assertEqual([],fallback['domains']);self.assertEqual(['app.example.test'],next(m for m in items if m['backend']=='pmir_pool')['domains'])
        farms=groups([ev,pmir],'',self.settings);attach_inventory(farms,items,[ev,pmir]);ev_group=next(g for g in farms if g['native']==ev['id']);self.assertEqual([fallback],ev_group['retained_mail']);self.assertNotIn('app.example.test',{d for m in ev_group['retained_mail'] for d in m['domains']});self.assertEqual(before,self.config.read_bytes())
        compiled,_=self.manager.render(source.decode(),[ev,pmir],probe=False);self.config.write_bytes(compiled);catalog=self.manager.catalog();card=next(g for g in catalog['exchange_groups'] if g.get('native')==ev['id']);self.assertEqual(['other.example.test'],card['domains']);self.assertEqual([],card['retained_mail'][0]['domains']);self.assertEqual(compiled,self.config.read_bytes())

    def test_manual_shared_pool_collects_only_its_positive_route_domains(self):
        from haproxy_studio.discovery import discover
        source=b'global\ndefaults\n mode tcp\nfrontend mail\n bind :587\n mode tcp\n acl a ssl_fc_sni -i app.example.test\n acl b ssl_fc_sni -i other.example.test\n acl foreign ssl_fc_sni -i foreign.example.test\n default_backend shared\n use_backend shared if a\n use_backend shared if b\n use_backend denied unless foreign\nbackend shared\n mode tcp\n server one 192.0.2.15:587\nbackend denied\n mode tcp\n server two 192.0.2.99:587\n'
        items=discover(source,settings=self.settings);self.assertEqual({'app.example.test','other.example.test'},set(next(m for m in items if m['backend']=='shared')['domains']));self.assertEqual([],next(m for m in items if m['backend']=='denied')['domains'])
