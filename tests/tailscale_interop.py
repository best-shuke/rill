"""Two ephemeral devices with the upstream Tailscale testcontrol and DERP servers.

The test-only Cargo workspace trusts a one-off CA for local HTTPS. Only the
dependency's root store changes. The verifier, transport and rill adapter are
the normal implementations. Requires Python cryptography and Go 1.25.5.
"""
import datetime as dt
import ipaddress
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parents[1]
SUPPORT = ROOT / 'crates/rill-proxy/tests/support/tailscale-local'


def certificates(work):
    authority = ec.generate_private_key(ec.SECP256R1())
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)

    def name(value):
        return x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, value)])

    def issue(subject, is_ca):
        cert = (x509.CertificateBuilder()
                .subject_name(name('Test CA' if is_ca else 'localhost'))
                .issuer_name(name('Test CA')).public_key(subject.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - dt.timedelta(minutes=5))
                .not_valid_after(now + dt.timedelta(hours=1))
                .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), True))
        if not is_ca:
            alt = [x509.DNSName('localhost'), x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]
            cert = cert.add_extension(x509.SubjectAlternativeName(alt), False)
        return cert.sign(authority, hashes.SHA256())

    (work / 'tls/root.der').write_bytes(issue(authority, True).public_bytes(ser.Encoding.DER))
    (work / 'server.pem').write_bytes(issue(key, False).public_bytes(ser.Encoding.PEM))
    (work / 'key.pem').write_bytes(key.private_bytes(
        ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))


def prepare(work):
    manifest = (ROOT / 'crates/rill-proxy/Cargo.toml')
    meta = subprocess.check_output([
        'cargo', 'metadata', '--format-version', '1', '--locked',
        '--manifest-path', manifest, '--no-default-features', '--features', 'tailscale'])
    tls = next(Path(pkg['manifest_path']).parent for pkg in json.loads(meta)['packages']
               if pkg['name'] == 'ts_tls_util' and pkg['version'] == '0.8.1')
    shutil.copytree(tls, work / 'tls')
    src = work / 'tls/src/lib.rs'
    default = 'Arc::new(RootCertStore {\n        roots: webpki_roots::TLS_SERVER_ROOTS.into(),\n    })'
    content = src.read_text()
    if content.count(default) != 1:
        raise RuntimeError('review ts_tls_util root store before running')
    src.write_text(content.replace(default, '''let mut roots = RootCertStore::empty();
    roots.add(include_bytes!("../root.der").to_vec().into()).unwrap();
    Arc::new(roots)'''))
    certificates(work)
    (work / 'src').mkdir()
    shutil.copy(SUPPORT / 'main.rs', work / 'src')
    shutil.copy(ROOT / 'Cargo.lock', work)
    (work / 'Cargo.toml').write_text(f'''[workspace]
[package]
name="ts-local-test"
edition="2024"
version="0.0.1"
[dependencies]
rill-common={{path={json.dumps(str(ROOT/'crates/rill-common'))}}}
rill-proxy={{path={json.dumps(str(ROOT/'crates/rill-proxy'))},default-features=false,features=["tailscale"]}}
tailscale={{version="=0.8.1",default-features=false}}
tokio={{version="1",features=["full"]}}
tracing-subscriber={{version="0.3",features=["env-filter"]}}
[patch.crates-io]
ts_tls_util={{path="tls"}}
ts_dataplane={{path={json.dumps(str(ROOT/'vendor/ts_dataplane'))}}}
ts_runtime={{path={json.dumps(str(ROOT/'vendor/ts_runtime'))}}}
''')


def run(work):
    prepare(work)
    server = work / 'testcontrol'
    subprocess.run(['go', 'build', '-o', server, '.'], check=True, cwd=SUPPORT,
                   env=dict(os.environ, GOTOOLCHAIN='go1.25.5'))
    target = ROOT / 'target/tailscale-test'
    subprocess.run(['cargo', 'build', '--target-dir', target], cwd=work, check=True)
    rounds = int(os.environ.get('TAILSCALE_TEST_ROUNDS', '3'))
    if rounds < 1:
        raise ValueError('TAILSCALE_TEST_ROUNDS must be positive')
    for _ in range(rounds):
        with subprocess.Popen([server], cwd=work, stdout=subprocess.PIPE, text=True) as peer:
            try:
                url = peer.stdout.readline().strip()
                if not url.startswith('https://127.0.0.1:'):
                    raise RuntimeError('expected a local control server')
                result = subprocess.run([target / 'debug/ts-local-test', url], cwd=work,
                                        timeout=50, capture_output=True, text=True)
                print(result.stdout, end='')
                print(result.stderr, end='')
                result.check_returncode()
                if 'panicked' in (result.stdout + result.stderr).lower():
                    raise RuntimeError('Tailscale background worker failed')
            finally:
                peer.kill()


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as temp:
        run(Path(temp))
