import subprocess
from test_services import ServicesFixture
from haproxy_studio.certificates import upload

class SeparateCertificateFilesTests(ServicesFixture):
    def chain(self):
        root=self.root
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(root/'ca.key'),'-out',str(root/'ca.crt'),'-days','2','-subj','/CN=Test CA'],check=True,capture_output=True)
        subprocess.run(['openssl','req','-newkey','rsa:2048','-nodes','-keyout',str(root/'leaf.key'),'-out',str(root/'leaf.csr'),'-subj','/CN=mail.example.test'],check=True,capture_output=True)
        (root/'ext').write_text('subjectAltName=DNS:mail.example.test\n')
        subprocess.run(['openssl','x509','-req','-in',str(root/'leaf.csr'),'-CA',str(root/'ca.crt'),'-CAkey',str(root/'ca.key'),'-CAcreateserial','-out',str(root/'leaf.crt'),'-days','2','-extfile',str(root/'ext')],check=True,capture_output=True)
        return (root/'leaf.crt').read_text(),(root/'leaf.key').read_text(),(root/'ca.crt').read_text()

    def test_selected_files_can_be_in_any_order_and_duplicate_ca_is_removed(self):
        leaf,key,ca=self.chain()
        result=upload(self.engine,dict(label='Ordered certificate',certificate=ca+key+leaf+ca,separate_files=True))
        saved=(self.certs/result['name']).read_text();self.assertTrue(saved.startswith(leaf.strip()));self.assertEqual(2,saved.count('BEGIN CERTIFICATE'))

    def test_unrelated_selected_certificate_is_rejected_without_writing(self):
        leaf,key,ca=self.chain();before=set(self.certs.iterdir())
        with self.assertRaisesRegex(ValueError,'цепочку'):upload(self.engine,dict(label='Wrong chain',certificate=leaf+key+ca+self.cert,separate_files=True))
        self.assertEqual(before,set(self.certs.iterdir()))
