"""Registered names decomposed by rule (schema/registries.yaml): one test per form of name, and the catalogue
checked against the rule."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "generator"))

from shorlist import registries as R  # noqa: E402
from shorlist.adapters.base import Record  # noqa: E402
from shorlist.catalogue import load, load_families, row_axis  # noqa: E402
from shorlist.run import _registry_names  # noqa: E402
from shorlist.score import score_row  # noqa: E402

ROWS = load()
FAMS = load_families()


def fams(registry, name):
    return [(c["family"], c.get("size")) for c in R.decompose(registry, name)["components"]]


def unnamed(registry, name):
    return R.decompose(registry, name)["unnamed"]


# ---------------------------------------------------------------- the copies and their record
def test_each_registry_copy_is_the_one_recorded():
    for reg, s in R.spec().items():
        assert R.sha256(reg) == s["sha256"], reg
        assert s["date_read"] and s["url"].startswith("https://www.iana.org/") and s["rule_source"]


def test_every_assigned_name_decomposes():
    for reg in R.spec():
        t = R.table(reg)
        assert t, reg
        assert [x["name"] for x in t if x["decomposition"] is None] == [], reg


# ---------------------------------------------------------------- TLS cipher suites, one test per form
@pytest.mark.parametrize("name,expected", [
    ("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", [("ECDH", None), ("RSA", None), ("AES", 256), ("SHA-2", 384)]),
    ("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", [("ECDH", None), ("ECDSA", None), ("ChaCha20", None), ("SHA-2", 256)]),
    ("TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA", [("DH", None), ("DSA", None), ("3DES", None), ("SHA-1", None)]),
    ("TLS_RSA_WITH_AES_128_GCM_SHA256", [("RSA", None), ("AES", 128), ("SHA-2", 256)]),       # static RSA
    ("TLS_RSA_EXPORT_WITH_RC4_40_MD5", [("RSA", None), ("RC4", 40), ("MD5", None)]),         # export
    ("TLS_RSA_PSK_WITH_NULL_SHA384", [("RSA", None), ("SHA-2", 384)]),                       # RSA + PSK
    ("TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256", [("ECDH", None), ("AES", 128), ("SHA-2", 256)]),
    ("TLS_PSK_DHE_WITH_AES_128_CCM_8", [("DH", None), ("AES", 128)]),                        # AEAD, no MAC
    ("TLS_DH_anon_WITH_DES_CBC_SHA", [("DH", None), ("DES", 56), ("SHA-1", None)]),
    ("TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5", [("RSA", None), ("RC2", 40), ("MD5", None)]),
    ("TLS_PSK_WITH_AES_128_GCM_SHA256", [("AES", 128), ("SHA-2", 256)]),                     # no public key
    ("TLS_AES_128_GCM_SHA256", [("AES", 128), ("SHA-2", 256)]),                              # TLS 1.3
    ("TLS_SHA256_SHA256", [("SHA-2", None)]),                                                # RFC 9150
    ("TLS_NULL_WITH_NULL_NULL", []),
])
def test_cipher_suite(name, expected):
    assert fams("tls-cipher-suites", name) == expected


def test_cipher_suite_parts_outside_the_vocabulary_are_named_not_guessed():
    assert unnamed("tls-cipher-suites", "TLS_ECDH_RSA_WITH_CAMELLIA_128_CBC_SHA256") == ["CAMELLIA_128_CBC"]
    assert fams("tls-cipher-suites", "TLS_ECDH_RSA_WITH_CAMELLIA_128_CBC_SHA256")[:2] == [("ECDH", None), ("RSA", None)]
    assert unnamed("tls-cipher-suites", "TLS_KRB5_WITH_3DES_EDE_CBC_SHA") == ["KRB5"]
    assert unnamed("tls-cipher-suites", "TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA") == ["SRP"]
    assert fams("tls-cipher-suites", "TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L") == []
    assert R.decompose("tls-cipher-suites", "TLS_FALLBACK_SCSV") == {"components": [], "unnamed": []}
    assert R.decompose("tls-cipher-suites", "TLS_ECDHE_FOO_WITH_AES_128_GCM_SHA256") is None


# ---------------------------------------------------------------- TLS supported groups
@pytest.mark.parametrize("name,expected", [
    ("secp256r1", [("ECDH", 256)]), ("sect571k1", [("ECDH", 571)]), ("brainpoolP384r1tls13", [("ECDH", 384)]),
    ("x25519", [("X25519", None)]), ("x448", [("X448", None)]),
    ("ffdhe3072", [("DH", 3072)]),
    ("MLKEM768", [("ML-KEM", None)]),
    ("X25519MLKEM768", [("X25519", None), ("ML-KEM", None)]),          # hybrid: both halves
    ("MLKEM512X25519", [("X25519", None), ("ML-KEM", None)]),
    ("SecP384r1MLKEM1024", [("ECDH", 384), ("ML-KEM", None)]),
    ("MLKEM1024X448", [("X448", None), ("ML-KEM", None)]),
    ("arbitrary_explicit_prime_curves", [("ECDH", None)]),
])
def test_group(name, expected):
    assert fams("tls-supported-groups", name) == expected


def test_group_parts_outside_the_vocabulary():
    assert unnamed("tls-supported-groups", "X25519Kyber768Draft00 (OBSOLETE)") == ["Kyber768Draft00"]
    assert unnamed("tls-supported-groups", "curveSM2MLKEM768") == ["curveSM2"]
    assert fams("tls-supported-groups", "GC256A") == []


def test_hybrid_parameters_follow_the_name():
    d = R.decompose("tls-supported-groups", "SecP256r1MLKEM768")["components"]
    assert [c.get("parameter") for c in d] == ["secp256r1", "ML-KEM-768"]


# ---------------------------------------------------------------- TLS signature schemes
@pytest.mark.parametrize("name,expected", [
    ("rsa_pkcs1_sha256", [("RSA", None), ("SHA-2", 256)]),
    ("rsa_pkcs1_sha512_legacy", [("RSA", None), ("SHA-2", 512)]),
    ("rsa_pkcs1_sha1", [("RSA", None), ("SHA-1", None)]),
    ("rsa_pss_pss_sha384", [("RSA", None), ("SHA-2", 384)]),
    ("ecdsa_secp521r1_sha512", [("ECDSA", 521), ("SHA-2", 512)]),
    ("ecdsa_brainpoolP256r1tls13_sha256", [("ECDSA", 256), ("SHA-2", 256)]),
    ("ecdsa_sha1", [("ECDSA", None), ("SHA-1", None)]),
    ("ed448", [("EdDSA", None)]),
    ("mldsa65", [("ML-DSA", None)]),
    ("slhdsa_shake_256f", [("SLH-DSA", None)]),
    ("sm2sig_sm3", []),
])
def test_signature_scheme(name, expected):
    assert fams("tls-signature-schemes", name) == expected


# ---------------------------------------------------------------- JOSE algorithms
@pytest.mark.parametrize("name,expected", [
    ("RS256", [("RSA", None), ("SHA-2", 256)]), ("PS512", [("RSA", None), ("SHA-2", 512)]),
    ("RS1", [("RSA", None), ("SHA-1", None)]),
    ("ES512", [("ECDSA", 521), ("SHA-2", 512)]), ("ES256K", [("ECDSA", 256), ("SHA-2", 256)]),
    ("EdDSA", [("EdDSA", None)]), ("Ed25519", [("EdDSA", None)]),
    ("RSA-OAEP-256", [("RSA", None)]), ("RSA1_5", [("RSA", None)]),
    ("ECDH-ES", [("ECDH", None)]), ("ECDH-ES+A192KW", [("ECDH", None), ("AES", 192)]),
    ("ML-DSA-87", [("ML-DSA", None)]),
    ("HPKE-1", [("ECDH", 384), ("AES", 256)]), ("HPKE-4", [("X25519", None), ("ChaCha20", None)]),
    ("HPKE-5-KE", [("X448", None), ("AES", 256)]),
    ("HS384", [("HMAC", None), ("SHA-2", 384)]),
    ("PBES2-HS256+A128KW", [("PBKDF2", None), ("HMAC", None), ("SHA-2", 256), ("AES", 128)]),
    ("A256GCM", [("AES", 256)]),
    ("none", []), ("dir", []),
])
def test_jose_algorithm(name, expected):
    assert fams("jose-algorithms", name) == expected


def test_every_component_family_is_in_the_vocabulary():
    for reg in R.spec():
        for x in R.table(reg):
            for c in x["decomposition"]["components"]:
                assert c["family"] in FAMS, (reg, x["name"], c)


# ---------------------------------------------------------------- the catalogue against the rule
def test_name_in_uses_letter_and_digit_lookarounds():
    assert R.name_in('BLOCKED_ALGS = {"PS512"}', "jose-algorithms") == "PS512"
    assert R.name_in('header = {"alg": "ECDH-ES+A128KW"}', "jose-algorithms") == "ECDH-ES+A128KW"
    assert R.name_in('TLS_GROUP = "X25519MLKEM768"', "tls-supported-groups") == "X25519MLKEM768"
    assert R.name_in('ENABLED = {"brainpoolP512r1": False}', "tls-supported-groups") == "brainpoolP512r1"
    assert R.name_in("x25519_secret = 1", "tls-supported-groups") is None


def test_every_registry_row_expects_a_component_of_its_name():
    assert R.check_rows(ROWS) == []


def test_the_check_catches_a_family_the_name_does_not_carry():
    row = next(r for r in ROWS if r["id"] == "SL-0593")  # RS256
    bad = dict(row, expected=dict(row["expected"], family="ECDSA"))
    assert R.check_rows([bad]) == ["SL-0593: ECDSA is not a component of RS256 (['RSA', 'SHA-2'])"]
    row = next(r for r in ROWS if r["id"] == "SL-0161")  # secp256r1
    assert R.check_rows([dict(row, expected=dict(row["expected"], size=384))]) == \
        ["SL-0161: size 384 is not the size secp256r1 pins"]


def test_the_catalogue_picks_one_component_by_a_fixed_rule():
    # quantum axis: a suite's key exchange, a hybrid group's post-quantum half; weak axis: a weak primitive
    for row in ROWS:
        rc = R.row_components(row)
        if not rc or row_axis(row, FAMS) == "defect":
            continue
        if row_axis(row, FAMS) == "weak":
            fam = row["expected"]["family"]
            assert FAMS[fam]["group"] == "classically_weak" and fam in rc["families"], row["id"]
            continue
        quantum = [c["family"] for c in rc["components"] if FAMS[c["family"]]["axis"] == "quantum"]
        if rc["registry"] == "tls-supported-groups" and len(quantum) == 2:
            assert row["expected"]["family"] == "ML-KEM", row["id"]
        else:
            assert row["expected"]["family"] == quantum[0], row["id"]


# ---------------------------------------------------------------- beside the outcome
def test_name_components_are_reported_beside_the_outcome():
    row = next(r for r in ROWS if r["literal"] == 'CIPHER_SUITE = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"'
               and not r["negative"] and "weakness" not in r)
    from shorlist.catalogue import literal_line
    rec = lambda fam: Record(path=row["context_filename"], line=literal_line(row), family=fam, role=None,  # noqa: E731
                             size=None, is_use=True)
    only_rsa = score_row(row, [rec("RSA")], FAMS)
    assert only_rsa["outcome"] == "wrong_family"
    assert only_rsa["name_components"] == {"name": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                                           "in_scope": ["ECDH", "RSA"], "reported": ["RSA"]}
    both = score_row(row, [rec("RSA"), rec("ECDH")], FAMS)
    assert both["outcome"] == "hit" and both["name_components"]["reported"] == ["ECDH", "RSA"]
    summary = _registry_names([only_rsa, both])
    assert summary == {"n": 2, "all_components_reported": 1, "wrong_family_on_a_component": 1}


def test_a_hybrid_rows_classical_half_is_visible_beside_the_outcome():
    row = next(r for r in ROWS if r["id"] == "SL-0182")  # X25519MLKEM768
    from shorlist.catalogue import literal_line
    s = score_row(row, [Record(path=row["context_filename"], line=literal_line(row), family="ML-KEM", role=None,
                               size=None, is_use=True)], FAMS)
    assert s["outcome"] == "hit"
    assert s["name_components"]["in_scope"] == ["ML-KEM", "X25519"] and s["name_components"]["reported"] == ["ML-KEM"]
