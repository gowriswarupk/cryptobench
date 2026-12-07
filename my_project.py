"""CryptoBench: time key establishment, signatures and AEAD with pyca/cryptography.

Usage:  python my_project.py results/run-1
Writes  results/run-1/raw.csv  (one row per timed run, warm-up included).
"""

import csv
import os
import sys
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, mlkem, padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESGCMSIV, ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

RUNS = 101          # run 0 is the warm-up
RSA_KEYGEN_RUNS = 21
MESSAGE_LENGTHS = [64, 1024, 16384, 1048576]

clock = time.perf_counter_ns


def bench(writer, part, algorithm, operation, func, runs=RUNS, message_bytes=0, before=None):
    """Time func() `runs` times, one row per run. `before` runs untimed before each call
    and its result is passed to func (used only for the AEAD nonce)."""
    for run in range(runs):
        if before is None:
            start = clock()
            func()
            end = clock()
        else:
            arg = before()
            start = clock()
            func(arg)
            end = clock()
        writer.writerow([part, algorithm, operation, message_bytes, run, end - start])
    print(f"  {algorithm:<20} {operation:<12} {message_bytes:>8}", flush=True)


# ---------------------------------------------------------------- Part 1: KEMs

OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def kem_rsa(writer, name, bits):
    keygen = lambda: rsa.generate_private_key(public_exponent=65537, key_size=bits)
    bench(writer, "kem", name, "keygen", keygen, runs=RSA_KEYGEN_RUNS)
    priv = keygen()
    pub = priv.public_key()
    encapsulate = lambda: pub.encrypt(os.urandom(32), OAEP)   # secret generated inside timing
    bench(writer, "kem", name, "encapsulate", encapsulate)
    ct = encapsulate()
    bench(writer, "kem", name, "decapsulate", lambda: priv.decrypt(ct, OAEP))


def kem_ecdh(writer, name, curve):
    keygen = lambda: ec.generate_private_key(curve)
    bench(writer, "kem", name, "keygen", keygen)
    priv = keygen()
    pub = priv.public_key()

    def encapsulate():
        eph = ec.generate_private_key(curve)
        secret = eph.exchange(ec.ECDH(), pub)
        ct = eph.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
        return secret, ct

    bench(writer, "kem", name, "encapsulate", encapsulate)
    _, ct = encapsulate()

    def decapsulate():
        eph_pub = ec.EllipticCurvePublicKey.from_encoded_point(curve, ct)
        return priv.exchange(ec.ECDH(), eph_pub)

    bench(writer, "kem", name, "decapsulate", decapsulate)


def kem_x25519(writer, name):
    keygen = x25519.X25519PrivateKey.generate
    bench(writer, "kem", name, "keygen", keygen)
    priv = keygen()
    pub = priv.public_key()

    def encapsulate():
        eph = x25519.X25519PrivateKey.generate()
        secret = eph.exchange(pub)
        return secret, eph.public_key().public_bytes_raw()

    bench(writer, "kem", name, "encapsulate", encapsulate)
    _, ct = encapsulate()
    bench(writer, "kem", name, "decapsulate",
          lambda: priv.exchange(x25519.X25519PublicKey.from_public_bytes(ct)))


def kem_mlkem(writer, name, key_class):
    keygen = key_class.generate
    bench(writer, "kem", name, "keygen", keygen)
    priv = keygen()
    pub = priv.public_key()
    bench(writer, "kem", name, "encapsulate", pub.encapsulate)
    _, ct = pub.encapsulate()
    bench(writer, "kem", name, "decapsulate", lambda: priv.decapsulate(ct))


# ---------------------------------------------------------- Part 2: signatures

PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)


def sig_generic(writer, name, keygen, sign, verify, keygen_runs=RUNS):
    bench(writer, "signature", name, "keygen", keygen, runs=keygen_runs)
    priv = keygen()
    pub = priv.public_key()
    bench(writer, "signature", name, "sign", lambda: sign(priv))
    signature = sign(priv)
    bench(writer, "signature", name, "verify", lambda: verify(pub, signature))


def signatures(writer, message):
    for name, bits in [("RSA-PSS-3072", 3072), ("RSA-PSS-7680", 7680)]:
        sig_generic(writer, name,
                    lambda b=bits: rsa.generate_private_key(public_exponent=65537, key_size=b),
                    lambda k: k.sign(message, PSS, hashes.SHA256()),
                    lambda k, s: k.verify(s, message, PSS, hashes.SHA256()),
                    keygen_runs=RSA_KEYGEN_RUNS)
    for name, curve, h in [("ECDSA-P-256", ec.SECP256R1(), hashes.SHA256()),
                           ("ECDSA-P-384", ec.SECP384R1(), hashes.SHA384()),
                           ("ECDSA-P-521", ec.SECP521R1(), hashes.SHA512())]:
        sig_generic(writer, name,
                    lambda c=curve: ec.generate_private_key(c),
                    lambda k, h=h: k.sign(message, ec.ECDSA(h)),
                    lambda k, s, h=h: k.verify(s, message, ec.ECDSA(h)))
    sig_generic(writer, "Ed25519", ed25519.Ed25519PrivateKey.generate,
                lambda k: k.sign(message), lambda k, s: k.verify(s, message))
    for name, cls in [("ML-DSA-44", mldsa.MLDSA44PrivateKey),
                      ("ML-DSA-65", mldsa.MLDSA65PrivateKey),
                      ("ML-DSA-87", mldsa.MLDSA87PrivateKey)]:
        sig_generic(writer, name, cls.generate,
                    lambda k: k.sign(message), lambda k, s: k.verify(s, message))


# ---------------------------------------------------------------- Part 3: AEAD

def aead(writer):
    algorithms = [("AES-128-GCM", AESGCM, 16), ("AES-256-GCM", AESGCM, 32),
                  ("ChaCha20-Poly1305", ChaCha20Poly1305, 32), ("AES-256-GCM-SIV", AESGCMSIV, 32)]
    for name, cls, key_len in algorithms:
        for length in MESSAGE_LENGTHS:
            cipher = cls(os.urandom(key_len))
            msg = os.urandom(length)
            new_nonce = lambda: os.urandom(12)          # generated before the clock starts
            bench(writer, "aead", name, "encrypt",
                  lambda nonce: cipher.encrypt(nonce, msg, None),
                  message_bytes=length, before=new_nonce)
            nonce = new_nonce()
            ct = cipher.encrypt(nonce, msg, None)
            bench(writer, "aead", name, "decrypt",
                  lambda: cipher.decrypt(nonce, ct, None), message_bytes=length)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: python my_project.py <output-directory>")
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    with open(out / "raw.csv", "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["part", "algorithm", "operation", "message_bytes", "run", "nanoseconds"])
        print("Key establishment")
        kem_rsa(writer, "RSA-OAEP-3072", 3072)
        kem_rsa(writer, "RSA-OAEP-7680", 7680)
        kem_ecdh(writer, "ECDH-P-256", ec.SECP256R1())
        kem_ecdh(writer, "ECDH-P-384", ec.SECP384R1())
        kem_ecdh(writer, "ECDH-P-521", ec.SECP521R1())
        kem_x25519(writer, "X25519")
        kem_mlkem(writer, "ML-KEM-768", mlkem.MLKEM768PrivateKey)
        kem_mlkem(writer, "ML-KEM-1024", mlkem.MLKEM1024PrivateKey)
        f.flush()
        print("Digital signatures")
        signatures(writer, os.urandom(1024))   # one random 1 KiB message for every algorithm
        f.flush()
        print("Authenticated encryption")
        aead(writer)
    print(f"Wrote {out / 'raw.csv'}")


if __name__ == "__main__":
    main()
