from common import *
from cryptography import x509
from cryptography.hazmat.primitives import hashes

def analyze(target):
    b=read_bytes(target,1024*1024)
    c=x509.load_pem_x509_certificate(b) if b.startswith(b'-----BEGIN CERTIFICATE-----') else x509.load_der_x509_certificate(b)
    now=dt.datetime.now(dt.timezone.utc); start=c.not_valid_before_utc; end=c.not_valid_after_utc; key=c.public_key()
    return result({'Currently within dates':start<=now<=end,'Days until expiry':(end-now).days,'Key type':type(key).__name__},{'Subject':c.subject.rfc4514_string(),'Issuer':c.issuer.rfc4514_string(),'Not before':start.isoformat(),'Not after':end.isoformat(),'SHA256 fingerprint':c.fingerprint(hashes.SHA256()).hex(),'Key bits':getattr(key,'key_size',None)},['Date validation only; certificate chain, hostname, revocation and live server settings are not validated.'])

if __name__ == "__main__":
    raise SystemExit(cli('CertVision', 'Target PEM or DER Certificate', analyze, optional=False, secret=False))
