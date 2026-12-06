import sys, unittest, tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from main import analyze
from common import render_report

class ToolTest(unittest.TestCase):
    def test_analysis(self):
        import datetime as dt
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        k=ec.generate_private_key(ec.SECP256R1()); n=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'example.test')]); now=dt.datetime.now(dt.timezone.utc)
        c=x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(1).not_valid_before(now-dt.timedelta(days=1)).not_valid_after(now+dt.timedelta(days=5)).sign(k,hashes.SHA256())
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'c.pem'; p.write_bytes(c.public_bytes(serialization.Encoding.PEM)); self.assertTrue(analyze(str(p))['summary']['Currently within dates'])

    def test_report_escaping(self):
        page=render_report("Test", {"summary":{"x":"<script>alert(1)</script>"},"details":{},"notes":[]},0)
        self.assertNotIn("<script>alert(1)</script>",page)
        self.assertIn("&lt;script&gt;",page)
