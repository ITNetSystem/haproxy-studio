from test_services import ServicesFixture,BASE
from haproxy_studio.services import clean,bindings

class MixedTLSTests(ServicesFixture):
    def gateway(self):return self.data('rdgateway',domain='',port=18443,bind_address='127.0.0.1',sni_domains=['gateway.example.test'],backends=[dict(host='192.0.2.90',port=443)],redirect=False)
    def test_existing_http_listener_is_moved_with_rules_and_certificates_intact(self):
        source=BASE+('frontend https_in\n bind 127.0.0.1:18443 ssl crt '+str(self.certs/'leaf.pem')+'\n mode http\n acl app hdr(host) -i app.example.test\n use_backend old if app\n').encode();self.config.write_bytes(source)
        checked,draft=self.preview(self.gateway());self.assertTrue(checked['ok'],checked['output']);text=draft['raw'].decode();self.assertIn('bind 127.0.0.1:8443 accept-proxy ssl crt',text);self.assertEqual(1,text.count('bind 127.0.0.1:18443'));self.assertIn('send-proxy-v2',text);self.assertIn('use_backend old if app',text);self.assertIn('req.ssl_sni',text);self.assertEqual(source,self.config.read_bytes());self.assertTrue(any('общий TCP/SNI' in w for w in checked['warnings']))
        self.config.write_bytes(draft['raw']);model=clean(draft['raw'])[1][0];checked,again=self.preview(model);self.assertTrue(checked['ok'],checked['output']);self.assertEqual(draft['raw'],again['raw'])
    def test_managed_https_and_gateway_share_port_in_either_order(self):
        web=self.data(name='Website',port=18443,bind_address='127.0.0.1',redirect=False)
        for first,second in [(web,self.gateway()),(self.gateway(),web)]:
            with self.subTest(first=first['protocol']):
                self.config.write_bytes(BASE);checked,draft=self.preview(first);self.assertTrue(checked['ok'],checked['output']);self.config.write_bytes(draft['raw']);checked,draft=self.preview(second);self.assertTrue(checked['ok'],checked['output']);sections=bindings(draft['raw'].decode());public=[s for s in sections if any(b['lo']==18443 for b in s['binds'])];self.assertEqual(1,len(public));self.assertEqual('tcp',public[0]['mode']);self.assertTrue(any(s['mode']=='http' and any(b['host']=='127.0.0.1' and b['lo']!=18443 for b in s['binds']) for s in sections))

    def test_imported_exchange_routes_remain_editable_after_mixed_conversion(self):
        from test_exchange_groups import ExchangeGroupTests
        from haproxy_studio.importer import Importer
        source=ExchangeGroupTests.source(self).replace(b'bind 127.0.0.1:18080',('bind 127.0.0.1:18443 ssl crt '+str(self.certs/'leaf.pem')).encode());self.config.write_bytes(source);importer=Importer(self.manager);scan=importer.scan(dict(revision=self.engine.snapshot()[1]));checked,draft=importer.preview(dict(revision=self.engine.snapshot()[1],fingerprint=scan['fingerprint'],selected=[r['id'] for r in scan['candidates']]));self.assertTrue(checked['ok'],checked['output']);self.config.write_bytes(draft['raw']);checked,mixed=self.preview(self.gateway());self.assertTrue(checked['ok'],checked['output']);self.config.write_bytes(mixed['raw']);imports=[m for m in clean(mixed['raw'])[1] if m.get('import_pool')];self.assertTrue(imports);self.assertTrue(all(m['import_acl']['listener_port']==8443 for m in imports));checked,again=self.preview(next(m for m in self.manager.catalog()['services'] if m['id']==imports[0]['id']));self.assertTrue(checked['ok'],checked['output']);self.assertEqual(mixed['raw'],again['raw'])

    def test_live_tls_routes_web_gateway_and_no_sni_to_correct_terminator(self):
        import socket,ssl,subprocess,time,threading,hashlib
        from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
        from pathlib import Path
        class Handler(BaseHTTPRequestHandler):
            def do_GET(handler):
                body=handler.server.reply;handler.send_response(200);handler.send_header('Content-Length',str(len(body)));handler.end_headers();handler.wfile.write(body)
            def log_message(self,*args):pass
        class Server(ThreadingHTTPServer):
            def handle_error(self,*args):pass
        web=Server(('127.0.0.1',0),Handler);web.reply=b'website';gateway=Server(('127.0.0.1',0),Handler);gateway.reply=b'gateway';tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);folder=Path(self.crypto.name);gateway_pem=self.root/'gateway.pem';gateway_pem.write_bytes((folder/'other.crt').read_bytes()+(folder/'other.key').read_bytes());tls.load_cert_chain(str(gateway_pem));gateway.socket=tls.wrap_socket(gateway.socket,server_side=True)
        for server in (web,gateway):threading.Thread(target=server.serve_forever,daemon=True).start()
        with socket.socket() as sock:sock.bind(('127.0.0.1',0));public=sock.getsockname()[1]
        process=None
        try:
            _,draft=self.preview(self.data(port=public,bind_address='127.0.0.1',redirect=False,backends=[dict(host='127.0.0.1',port=web.server_port)]));self.config.write_bytes(draft['raw']);checked,draft=self.preview(dict(self.gateway(),port=public,backends=[dict(host='127.0.0.1',port=gateway.server_port)]));self.assertTrue(checked['ok'],checked['output']);self.config.write_bytes(draft['raw']);process=subprocess.Popen([self.settings['haproxy_binary'],'-db','-f',str(self.config)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            for i in range(60):
                try:
                    with socket.create_connection(('127.0.0.1',public),timeout=.1):break
                except OSError:time.sleep(.03)
            context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);context.check_hostname=False;context.verify_mode=ssl.CERT_NONE
            fingerprints=[]
            for name,expected in [('app.example.test',b'website'),('gateway.example.test',b'gateway'),(None,b'website')]:
                with context.wrap_socket(socket.create_connection(('127.0.0.1',public),timeout=4),server_hostname=name) as client:
                    client.settimeout(4);fingerprints.append(hashlib.sha256(client.getpeercert(binary_form=True)).digest());client.sendall(b'GET / HTTP/1.1\r\nHost: app.example.test\r\nConnection: close\r\n\r\n');response=b''
                    while True:
                        part=client.recv(65536)
                        if not part:break
                        response+=part
                    self.assertIn(expected,response)
            self.assertEqual(fingerprints[0],fingerprints[2]);self.assertNotEqual(fingerprints[0],fingerprints[1])
        finally:
            if process:process.terminate();process.communicate(timeout=5)
            for server in (web,gateway):server.shutdown();server.server_close()

    def test_local_https_port_does_not_take_a_configured_backend_port(self):
        checked,draft=self.preview(self.data(port=18443,bind_address='127.0.0.1',redirect=False,backends=[dict(host='127.0.0.1',port=8443)]));self.assertTrue(checked['ok'],checked['output']);self.config.write_bytes(draft['raw']);checked,mixed=self.preview(self.gateway());self.assertTrue(checked['ok'],checked['output']);self.assertIn(b'bind 127.0.0.1:8444 accept-proxy',mixed['raw'])
