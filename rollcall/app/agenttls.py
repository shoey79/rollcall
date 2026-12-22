"""Built-in HTTPS for agents (1.93.0): Rollcall's own key and certificate, and agents that trust exactly that key.

No certificate to buy or install, and nothing in Windows' certificate store. Rollcall makes an EC P-256 key once
(kept in its data folder) and a self-signed certificate for it, and listens for agents over HTTPS on its own port
(8101 by default) beside plain HTTP on the agent port (8100), which stays on until an admin turns it off.

Agents check the server's public key itself (its SubjectPublicKeyInfo's SHA-256, "pinning"), not names or
certificate authorities, so a certificate for the right name from anyone else is refused. They learn the key's
fingerprint from the script they were downloaded with, or from Rollcall's reply signed with the update key they
already trust (updatesign.py), so the hand-over can't be changed on the way either. The router agent can't pin or
check signatures: it's given the certificate itself (uclient-fetch --ca-certificate), so the certificate lists the
addresses agents use (remade, same key, when a new one turns up).

Pinning the key, not the certificate, means the certificate can be remade (new addresses, or near its end in 25
years) without agents noticing.

Separate authority key (1.140, security review R6): until then the authority (ca.pem) was made with the HTTPS key
itself. Now it has its own key (ca_key.pem) and certificate (ca2.pem); the HTTPS key, and so the pin, stays the same.
Router and firewall agents move in two steps: first they're sent a copy trusting both authorities ("both"), and once
every one that trusts an authority has it, Rollcall issues its certificate from the new one ("new") and they're sent a
copy trusting only that. A new install starts on "new".
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import ipaddress
import json
import os
import ssl
from pathlib import Path

# A P-256 public key's SubjectPublicKeyInfo is this header and then the 65-byte point (04 || X || Y). The Windows
# agent builds it the same way from the certificate's key, so all three sides hash the same bytes.
P256_SPKI_HEADER = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
YEARS = 25


def tls_text(port: int, pin: str) -> bytes:
    """What's signed when Rollcall tells agents about its HTTPS port and key (agents build the same)."""
    return f"rollcall-agent-tls/1\nport={int(port)}\npin={pin}\n".encode()


# Rollcall's HTTPS turned off, signed (1.132): agents go back to plain HTTP only on this, with the reply's serial after it
TLS_OFF_TEXT = b"rollcall-agent-tls/1\noff\n"


def tls_state_text(nonce: str, on: bool, port: int = 0, pin: str = "") -> bytes:
    """What's signed in answer to an agent asking whether HTTPS is on, and on which port with which key (with its own
    random number, so an old answer can't be replayed)."""
    if not on:
        return f"rollcall-agent-tls-state/1\nnonce={nonce}\nhttps=off\n".encode()
    return f"rollcall-agent-tls-state/1\nnonce={nonce}\nhttps=on\nport={int(port)}\npin={pin}\n".encode()


class AgentTLS:
    def __init__(self, folder: Path):
        self.dir = Path(folder)
        self.key_path, self.cert_path, self.state_path = self.dir / "key.pem", self.dir / "cert.pem", self.dir / "state.json"
        self.ca_path = self.dir / "ca.pem"  # never reissued: what the router agent trusts (review F1); the HTTPS key's
        self.ca2_path, self.ca_key_path = self.dir / "ca2.pem", self.dir / "ca_key.pem"   # its own key (review R6)
        self.state = {"https": False, "plain_http": True}
        try:
            self.state.update(json.loads(self.state_path.read_text()))
        except (OSError, ValueError):
            pass
        self._key = None
        self._pin = None

    def reload(self) -> None:
        """After an import replaced the folder's files (main.py reads this at start-up, before applying one, and
        until 1.130 kept the old settings, turning plain HTTP back on: owner, 11 Dec)."""
        self.state = {"https": False, "plain_http": True}
        try:
            self.state.update(json.loads(self.state_path.read_text()))
        except (OSError, ValueError):
            pass
        self._key = None
        self._pin = None

    # -- settings ----------------------------------------------------------------
    @property
    def on(self) -> bool:
        return bool(self.state.get("https"))

    @property
    def plain_http(self) -> bool:
        return not self.on or bool(self.state.get("plain_http", True))

    def set(self, **kw) -> None:
        self.state.update(kw)
        self.dir.mkdir(parents=True, exist_ok=True)
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.state))
        os.replace(tmp, self.state_path)

    def decided(self) -> bool:
        return self.state_path.exists()

    # -- key and certificate -------------------------------------------------------
    def _load_or_make_key(self, path: Path):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        if path.exists():
            return serialization.load_pem_private_key(path.read_bytes(), password=None)
        k = ec.generate_private_key(ec.SECP256R1())
        self.dir.mkdir(parents=True, exist_ok=True)
        fd = os.open(path.with_suffix(".tmp"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        os.replace(path.with_suffix(".tmp"), path)
        return k

    def key(self):
        if self._key is None:
            self._key = self._load_or_make_key(self.key_path)
        return self._key

    def ca_key(self):
        """The authority's own key (1.140, review R6): signs certificates only, never used for HTTPS."""
        return self._load_or_make_key(self.ca_key_path)

    # -- which authority (1.140, review R6) ------------------------------------------
    @property
    def ca_phase(self) -> str:
        """"both": the certificate is still from the old authority (the HTTPS key's own); agents are sent both.
        "new": it's from the authority with its own key; agents are sent only that."""
        return "new" if self.state.get("ca") == "new" else "both"

    def ca_bundle(self, phase: str | None = None) -> str:
        """What router and firewall agents are told to trust, for a phase (now, if not given)."""
        phase = phase or self.ca_phase
        try:
            new = self.ca2_path.read_text().strip() if self.ca2_path.exists() else ""
            old = self.ca_path.read_text().strip() if self.ca_path.exists() and phase == "both" else ""
        except OSError:
            return ""
        return "\n".join(p for p in (old, new) if p)

    @staticmethod
    def bundle_id(bundle: str) -> str:
        """A short name for what an agent trusts, built into its copy and sent back in its reports."""
        return hashlib.sha256(bundle.strip().encode()).hexdigest()[:16] if bundle.strip() else ""

    def ca_id(self, phase: str | None = None) -> str:
        return self.bundle_id(self.ca_bundle(phase))

    def switch_ca(self) -> None:
        """Issue Rollcall's certificate from the authority with its own key from now on (the HTTPS key stays)."""
        self.ensure_ca()
        self.set(ca="new")   # ensure_cert then remakes the certificate from it, with the same names

    def pin(self) -> str:
        """base64 SHA-256 of the key's SubjectPublicKeyInfo: what agents check."""
        from cryptography.hazmat.primitives import serialization
        if self._pin is None:
            spki = self.key().public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            assert spki.startswith(P256_SPKI_HEADER) and len(spki) == len(P256_SPKI_HEADER) + 65
            self._pin = base64.b64encode(hashlib.sha256(spki).digest()).decode()
        return self._pin

    def names(self) -> list[str]:
        """The addresses the certificate lists now."""
        from cryptography import x509
        try:
            cert = x509.load_pem_x509_certificate(self.cert_path.read_bytes())
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            return sorted({str(n.value) for n in san})
        except Exception:  # noqa: BLE001
            return []

    def ensure_cert(self, hosts) -> bool:
        """A certificate for the key that lists these hosts (and what it already listed). True if it was (re)made."""
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.x509.oid import NameOID
        want = {"localhost", "127.0.0.1"} | {str(h).strip().lower().strip("[]") for h in hosts if str(h).strip()}
        have = set(self.names())
        self.ensure_ca()
        ca, issuer_key = self._issuer()
        if self.cert_path.exists() and want <= have and self._issued_by_ca(ca):
            return False
        names = sorted(want | have)[:100]
        sans = []
        for n in names:
            try:
                ip = ipaddress.ip_address(n)
                sans.append(x509.IPAddress(ip))
                if ip.version == 4:
                    sans.append(x509.DNSName(n))  # some TLS libraries (the router's) only compare names
            except ValueError:
                if all(c.isalnum() or c in "-." for c in n):
                    sans.append(x509.DNSName(n))
        now = datetime.datetime.now(datetime.timezone.utc)
        # The certificate Rollcall serves: its names, for the HTTPS key (so agents that pin the key see no change),
        # issued by the current authority and sent with it, so router agents can check it against the ones they trust
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Rollcall agents")])
        pub = self.key().public_key()
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(ca.subject).public_key(pub)
                .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(min(now + datetime.timedelta(days=365 * YEARS), getattr(ca, "not_valid_after_utc", None) or ca.not_valid_after.replace(tzinfo=datetime.timezone.utc)))
                .add_extension(x509.SubjectAlternativeName(list(dict.fromkeys(sans))), critical=False)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
                .sign(issuer_key, hashes.SHA256()))
        tmp = self.cert_path.with_suffix(".tmp")
        tmp.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + ca.public_bytes(serialization.Encoding.PEM))
        os.replace(tmp, self.cert_path)
        return True

    def _make_ca(self, path: Path, name: str, key):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.x509.oid import NameOID
        now = datetime.datetime.now(datetime.timezone.utc)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        pub = key.public_key()
        ca = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(pub)
              .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
              .not_valid_after(now + datetime.timedelta(days=365 * 25))
              .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
              .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False,
                                           key_encipherment=False, data_encipherment=False, key_agreement=False,
                                           encipher_only=False, decipher_only=False), critical=True)
              .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False)
              .sign(key, hashes.SHA256()))
        self.dir.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
        os.replace(tmp, path)
        return ca

    def _load_ca(self, path: Path):
        from cryptography import x509
        try:
            return x509.load_pem_x509_certificate(path.read_bytes()) if path.exists() else None
        except ValueError:
            return None

    def ensure_ca(self):
        """Rollcall's certificate authorities for agent HTTPS, each made once and never reissued, so a router agent
        that trusts one never needs a new one (review F1). Lasts 25 years. Since 1.140 (review R6) the one in use has
        its own key (ca2.pem); the old one, made with the HTTPS key, is kept only while agents move off it. A new
        install has only the new one. Returns the authority certificates are issued from now."""
        new = self._load_ca(self.ca2_path)
        if new is not None and self.ca_key_path.exists() and new.public_key().public_numbers() != self.ca_key().public_key().public_numbers():
            new = None   # (restored without its key: an export without a passphrase) made again with this install's key
        if new is None:
            fresh = not self.ca_path.exists() and not self.cert_path.exists()
            new = self._make_ca(self.ca2_path, "Rollcall agents CA 2", self.ca_key())
            if fresh and self.state.get("ca") != "new":
                self.set(ca="new")   # nothing trusts the old one yet: start on the new one
        return self._issuer()[0]

    def _issuer(self):
        """The authority certificates are issued from now, and its key."""
        if self.ca_phase == "new":
            return self._load_ca(self.ca2_path), self.ca_key()
        old = self._load_ca(self.ca_path)
        if old is None:   # (an install with only the new one is on "new")
            old = self._make_ca(self.ca_path, "Rollcall agents CA", self.key())
        return old, self.key()

    def _issued_by_ca(self, ca=None) -> bool:
        """False for a certificate from before 1.99 (self-signed, no authority), or not from the authority in use now
        (1.140): it's remade."""
        from cryptography import x509
        try:
            cert = x509.load_pem_x509_certificate(self.cert_path.read_bytes())
            return cert.issuer != cert.subject and (ca is None or cert.issuer == ca.subject)
        except (OSError, ValueError):
            return False

    def cert_pem(self) -> str:
        """What router and firewall agents trust: the authorities (never the served certificate, which changes), as
        the phase has it (1.140, review R6)."""
        return self.ca_bundle()

    def context(self) -> ssl.SSLContext:
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(self.cert_path, self.key_path)
        return ctx


def spki_pin_from_der(der: bytes) -> str:
    """What the Linux agent does: the SubjectPublicKeyInfo out of a DER certificate, hashed (standard library only)."""
    def tlv(b, i):
        tag, ln = b[i], b[i + 1]
        i += 2
        if ln & 0x80:
            n = ln & 0x7F
            ln = int.from_bytes(b[i:i + n], "big")
            i += n
        return tag, i, i + ln
    _, i, _ = tlv(der, 0)          # Certificate
    _, j, _ = tlv(der, i)          # tbsCertificate
    k = j
    fields = []
    while len(fields) < 7:
        tag, s, e = tlv(der, k)
        fields.append((tag, k, e))
        k = e
    if fields[0][0] != 0xA0:       # no [0] version: SPKI is the 6th field, not the 7th
        fields = fields[:6]
    _, start, end = fields[-1]
    return base64.b64encode(hashlib.sha256(der[start:end]).digest()).decode()
