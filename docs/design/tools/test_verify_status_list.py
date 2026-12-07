#!/usr/bin/env python3
"""Tests for verify_status_list.py (M-11f): one mutation per problem code of the M-11b table, mirroring
certify-testkit-mdoc/IndependentStatusListVerifierTest.

The fixtures are built here with `cryptography` and `cbor2` alone — an IACA, the Document Signer it issued, and a list
signed by that Document Signer as ISO/IEC 18013-5 second edition 12.3.6.3 and draft-ietf-oauth-status-list-21 section 5.2
describe — so a token that passes is one this tool's own reading accepts, and every mutation changes exactly one thing.

    .venv-verify/bin/python -m unittest docs/design/tools/test_verify_status_list.py
"""
import cbor2
import contextlib
import hashlib
import io
import tempfile
import unittest
import zlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import ExtensionOID, NameOID

import verify_status_list as v

NOW = datetime(2026, 11, 14, 12, 0, 0, tzinfo=timezone.utc)
URI = "https://credentials.example/v1/certify/credentials/token-status-list/1"
IDX = 3
EKU_STATUS_SIGNING = x509.ObjectIdentifier("1.3.6.1.5.5.7.3.45")
EKU_MDL_DS = x509.ObjectIdentifier("1.0.18013.5.1.2")


def key():
    return ec.generate_private_key(ec.SECP256R1())


def name(common_name, country="IN"):
    return x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, country),
                      x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def certificate(subject_key, subject, issuer=None, issuer_key=None, ca=False, eku=None, digital_signature=True,
                serial=None, not_before=None, not_after=None, path_length=None, key_cert_sign=True,
                basic_constraints_ca=None, extensions=()):
    """A certificate; `ca` adds basicConstraints CA and keyCertSign, `eku` the extended key usage.

    `basic_constraints_ca` adds a basicConstraints extension with that cA value next to the default (an explicit
    cA=FALSE), `path_length` the RFC 5280 4.2.1.9 constraint on a CA, `key_cert_sign` the key usage bit, and
    `extensions` further (extension value, critical) pairs."""
    issuer = issuer or subject
    issuer_key = issuer_key or subject_key
    builder = (x509.CertificateBuilder()
               .subject_name(subject).issuer_name(issuer)
               .public_key(subject_key.public_key())
               .serial_number(serial if serial is not None else x509.random_serial_number())
               .not_valid_before(not_before or NOW - timedelta(days=1))
               .not_valid_after(not_after or NOW + timedelta(days=365)))
    if ca or basic_constraints_ca is not None:
        builder = builder.add_extension(x509.BasicConstraints(ca=ca if basic_constraints_ca is None
                                                             else basic_constraints_ca, path_length=path_length),
                                        critical=True)
    if ca:
        builder = builder.add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False,
                                                      key_encipherment=False, data_encipherment=False,
                                                      key_agreement=False, key_cert_sign=key_cert_sign, crl_sign=True,
                                                      encipher_only=False, decipher_only=False), critical=True)
    else:
        builder = builder.add_extension(x509.KeyUsage(digital_signature=digital_signature, content_commitment=False,
                                                      key_encipherment=False, data_encipherment=False,
                                                      key_agreement=False, key_cert_sign=False, crl_sign=False,
                                                      encipher_only=False, decipher_only=False), critical=True)
    if eku is not None:
        builder = builder.add_extension(x509.ExtendedKeyUsage(eku), critical=True)
    for value, critical in extensions:
        builder = builder.add_extension(value, critical=critical)
    return builder.sign(issuer_key, hashes.SHA256())


def unknown_extension(critical=True):
    """An extension no profile defines and no path validator knows (an arbitrary OID, its value an ASN.1 NULL)."""
    return x509.UnrecognizedExtension(x509.ObjectIdentifier("1.2.3.4.5.6.7"), b"\x05\x00"), critical


def undecodable_extension():
    """A nameConstraints extension whose value is an ASN.1 NULL, not the SEQUENCE RFC 5280 4.2.1.10 defines:
    `cryptography` builds it, and raises ValueError when the certificate's extensions are read (M-11f review round 7)."""
    return x509.UnrecognizedExtension(ExtensionOID.NAME_CONSTRAINTS, b"\x05\x00"), False


def der(cert):
    return cert.public_bytes(serialization.Encoding.DER)


class Fixture:
    """An IACA, the mDL's Document Signer, and a list signed by it."""

    def __init__(self):
        self.iaca_key, self.dsc_key = key(), key()
        # pathLen 0, as the real IACA (ISO/IEC 18013-5 Annex B): the passing fixture chain then proves an IACA with
        # pathLen 0 may issue the Document Signer directly (M-11f review round 3)
        self.iaca = certificate(self.iaca_key, name("Lorem Ipsum Demo IACA"), ca=True, path_length=0)
        self.dsc = certificate(self.dsc_key, name("Lorem Ipsum Demo Document Signer"), issuer=self.iaca.subject,
                               issuer_key=self.iaca_key, eku=[EKU_MDL_DS])

    def token(self, *, chain=None, claims=None, protected=None, unprotected={}, tags=(18,), signature=None,
              body=None, key_for_signature=None):
        """A Status List Token over the fixture's DSC: the default is the token that must pass every check."""
        claims = claims if claims is not None else self.claims()
        protected = protected if protected is not None else {1: -7, 16: v.TYP, 33: der(self.dsc)}
        protected = cbor2.dumps(protected, canonical=True)
        # the unprotected header is a map on the wire (RFC 9052 4.2), never a bstr
        payload = cbor2.dumps(claims, canonical=True)
        signature = signature if signature is not None else self.sign(protected, payload,
                                                                      key_for_signature or self.dsc_key)
        value = [protected, unprotected, payload, signature]
        token = cbor2.dumps(value)
        for tag in reversed(tags):
            token = cbor2.dumps(cbor2.CBORTag(tag, cbor2.loads(token)))
        return body if body is not None else token

    def claims(self, override=None):
        """The claims of a fresh list, with the given ones replaced (a None value removes a claim)."""
        claims = {2: URI, 4: int((NOW + timedelta(hours=2)).timestamp()), 6: int(NOW.timestamp()),
                  65533: {"lst": zlib.compress(bytes(16)), "bits": 1},
                  65534: 3600}
        claims.update(override or {})
        return {key: value for key, value in claims.items() if value is not None}

    @staticmethod
    def sign(protected, payload, signing_key):
        der_signature = signing_key.sign(cbor2.dumps(["Signature1", protected, b"", payload]), ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der_signature)
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    def mdoc(self, chain=None, status="default"):
        """An IssuerSigned whose IssuerAuth carries the chain and whose MSO carries the status reference. Its own
        signature is not verified here, which is M-01's check."""
        mso = {"docType": "org.iso.18013.5.1.mDL", "validityInfo": {}}
        if status == "default":
            mso["status"] = {"status_list": {"uri": URI, "idx": IDX}}
        elif status is not None:
            mso["status"] = status
        chain = chain if chain is not None else [self.dsc]
        protected = cbor2.dumps({1: -7}, canonical=True)
        unprotected = cbor2.dumps({33: [der(cert) for cert in chain]})
        payload = cbor2.dumps(cbor2.CBORTag(24, cbor2.dumps(mso)))
        issuer_auth = cbor2.dumps(cbor2.CBORTag(18, [protected, unprotected, payload, b"\x00" * 64]))
        return cbor2.dumps({"nameSpaces": {}, "issuerAuth": cbor2.loads(issuer_auth)})


class Case(unittest.TestCase):

    def setUp(self):
        self.f = Fixture()
        self.directory = Path(tempfile.mkdtemp(prefix="status-list-"))
        self.iaca_path = self.directory / "iaca.pem"
        self.iaca_path.write_bytes(self.f.iaca.public_bytes(serialization.Encoding.PEM))
        self.mdoc_path = self.directory / "sample.mdoc"
        self.mdoc_path.write_bytes(self.f.mdoc())

    def report(self, body, *, content_type=v.MEDIA_TYPE, uri=URI, idx=IDX, iaca=True, mdoc=True, at=NOW,
               expected_status=0):
        return v.verify(body, content_type, uri, idx, self.iaca_path if iaca else None,
                        self.mdoc_path if mdoc else None, expected_status, at)

    def assertProblems(self, report, expected, message=""):
        actual = {check: report.problem_codes(check) for check in v.CHECKS if report.problems[check]}
        self.assertEqual(expected, actual, message or actual)

    # ---- the token that passes ----------------------------------------------------------------------------------

    def test_the_fixtures_token_passes_every_check(self):
        report = self.report(self.f.token())
        self.assertFalse(report.failed_any(), {c: report.problems[c] for c in v.CHECKS if report.problems[c]})
        self.assertEqual(set(v.CHECKS), report.ran, "every check of the table ran")

    def test_a_revoked_sample_passes_with_the_status_it_declares(self):
        body = self.f.token(claims=self.f.claims({65533: {"lst": zlib.compress(bytes([1 << IDX])), "bits": 1}}))
        report = self.report(body, expected_status=1)
        self.assertFalse(report.failed_any(), {c: report.problems[c] for c in v.CHECKS if report.problems[c]})

    # ---- statusList.http, statusList.envelope -------------------------------------------------------------------

    def test_a_jwt_content_type_or_body_is_refused(self):
        report = self.report(self.f.token(), content_type="application/statuslist+jwt")
        self.assertProblems(report, {"statusList.http": ["contentType"]})
        report = self.report(b"eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln")
        self.assertProblems(report, {"statusList.envelope": ["notTagged18"]}, "a JWT body is not CBOR")

    def test_an_untagged_cose_sign1_is_refused(self):
        report = self.report(self.f.token(tags=()))
        self.assertProblems(report, {"statusList.envelope": ["notTagged18"]})

    def test_tag_61_and_tag_17_are_refused(self):
        report = self.report(self.f.token(tags=(61, 18)))
        self.assertProblems(report, {"statusList.envelope": ["cwtTag61"]})
        report = self.report(self.f.token(tags=(17,)))
        self.assertProblems(report, {"statusList.envelope": ["mac0"]}, "tag 17 has its own code")

    def test_the_self_describe_tag_and_a_doubled_tag_are_refused(self):
        for tags in ((55799, 18), (18, 18)):
            self.assertProblems(self.report(self.f.token(tags=tags)), {"statusList.envelope": ["notTagged18"]}, tags)

    def test_a_detached_payload_is_refused(self):
        body = self.f.token()
        token = cbor2.loads(body)
        value = list(token.value)
        value[2] = None
        self.assertProblems(self.report(cbor2.dumps(cbor2.CBORTag(18, value))),
                            {"statusList.envelope": ["detachedPayload"]})

    def test_a_header_or_payload_bstr_must_hold_exactly_one_cbor_item(self):
        # M-11f review round 5 (minor): cbor2.loads decodes the first item of a bstr and ignores the rest, so an item
        # appended after the protected header or the claims (and re-signed) passed every check. A protected header is
        # `bstr .cbor header_map` (RFC 9052 3), one data item; the payload is the CWT Claims Set map (RFC 8392 7.2 step 7)
        header = cbor2.dumps({1: -7, 16: v.TYP, 33: der(self.f.dsc)}, canonical=True)
        payload = cbor2.dumps(self.f.claims(), canonical=True)
        trailing = cbor2.dumps("trailing item")

        def signed(protected, unprotected, claims):
            signature = self.f.sign(protected, claims, self.f.dsc_key)
            return cbor2.dumps(cbor2.CBORTag(18, [protected, unprotected, claims, signature]))

        # the hand-built envelope without a trailing item passes, so each case below differs by the item alone
        self.assertProblems(self.report(signed(header, {}, payload)), {})
        for case, body in (("protected header", signed(header + trailing, {}, payload)),
                           ("payload", signed(header, {}, payload + trailing)),
                           # a bstr unprotected header (RFC 9052 makes it a map; this tool reads a bstr one as well)
                           ("unprotected header", signed(header, cbor2.dumps({}) + trailing, payload))):
            report = self.report(body)
            self.assertProblems(report, {"statusList.envelope": ["notTagged18"]}, case)
            self.assertIn(f"byte(s) follow the {case}", report.problems["statusList.envelope"][0][1], case)

    def test_crit_must_be_protected_non_empty_and_name_only_processed_parameters(self):
        # M-11f review round 5 (major): {2: [1001], 1001: true}, re-signed, passed every check, pycose's included.
        # RFC 9052 3.1: crit is protected, an array of at least one label, a label whose parameter is not in the
        # protected header is "a fatal error in processing the message", and a critical parameter must be processed
        base = {1: -7, 16: v.TYP, 33: der(self.f.dsc)}
        cases = {
            "an unprocessed label": ({**base, 2: [1001], 1001: True}, {}, "does not process"),
            "an unprocessed text label": ({**base, 2: ["x-extension"], "x-extension": 1}, {}, "does not process"),
            "a label not in the protected header": ({**base, 2: [1001]}, {1001: True}, "not in the protected header"),
            "an empty array": ({**base, 2: []}, {}, "at least one label"),
            "not an array": ({**base, 2: 16}, {}, "at least one label"),
            "a float": ({**base, 2: [16.0]}, {}, "not a label"),
            # True equals 1 to Python, so without its own branch it would read as alg's label and pass
            "a bool": ({**base, 2: [True]}, {}, "not a label"),
            "the unprotected header": (base, {2: [16]}, "unprotected header"),
        }
        for case, (protected, unprotected, reason) in cases.items():
            report = self.report(self.f.token(protected=protected, unprotected=unprotected))
            self.assertProblems(report, {"statusList.envelope": ["notTagged18"]}, case)
            message = report.problems["statusList.envelope"][0][1]
            self.assertIn("crit (2)", message, case)
            self.assertIn(reason, message, case)
        # a crit that names only parameters this tool processes is accepted: the refusal is the label, not crit itself
        for crit in ([16], [33], [1, 2, 16, 33]):
            self.assertProblems(self.report(self.f.token(protected={**base, 2: crit})), {}, crit)

    def test_a_header_parameter_this_tool_does_not_understand_is_refused(self):
        # M-11f review round 7 (minor): RFC 8392 7.2 step 4 was cited but not enforced, so a protected {1001: true},
        # signed and with no crit, passed every check, and so did the same parameter unprotected. A label outside
        # PROCESSED_HEADER_LABELS, in either bucket, is now refused; each token is otherwise the fixture's
        base = {1: -7, 16: v.TYP, 33: der(self.f.dsc)}
        cases = {
            "an unknown integer label, protected": ({**base, 1001: True}, {}, "1001"),
            "an unknown integer label, unprotected": (base, {1001: True}, "1001"),
            "an unknown text label, protected": ({**base, "x-extension": 1}, {}, "'x-extension'"),
            "an unknown text label, unprotected": (base, {"x-extension": 1}, "'x-extension'"),
            "a private-use label": ({**base, -70000: b"\x00"}, {}, "-70000"),
            "IV (5)": (base, {5: bytes(12)}, "5"),
            "Partial IV (6)": (base, {6: b"\x01"}, "6"),
            "counter signature (7)": (base, {7: [b"", {}, bytes(64)]}, "7"),
            "x5bag (32)": ({**base, 32: der(self.f.iaca)}, {}, "32"),
            "x5t (34), even when it is the leaf's": ({**base, 34: [-16, hashlib.sha256(der(self.f.dsc)).digest()]}, {},
                                                     "34"),
            "x5u (35)": ({**base, 35: "https://credentials.example/dsc.pem"}, {}, "35"),
        }
        for case, (protected, unprotected, label) in cases.items():
            report = self.report(self.f.token(protected=protected, unprotected=unprotected))
            self.assertProblems(report, {"statusList.envelope": ["notTagged18"]}, case)
            message = report.problems["statusList.envelope"][0][1]
            self.assertIn(f"header carries the parameter {label}, which this tool does not understand", message, case)
            self.assertIn("RFC 8392 7.2 step 4", message, case)
            self.assertIn("unprotected" if unprotected else "the protected header", message, case)
        # a key that is not a label: 16.0 finds typ's 16 in a Python dict and True alg's 1, so either would otherwise read
        # as a parameter the wire does not carry
        for case, (protected, unprotected) in {"a float key equal to typ's label": ({1: -7, 33: der(self.f.dsc),
                                                                                    16.0: v.TYP}, {}),
                                               "a bool key equal to alg's label": (base, {True: -7})}.items():
            report = self.report(self.f.token(protected=protected, unprotected=unprotected))
            self.assertProblems(report, {"statusList.envelope": ["notTagged18"]}, case)
            self.assertIn("which is not a label", report.problems["statusList.envelope"][0][1], case)

    def test_crit_may_name_kid_and_content_type_which_this_tool_processes(self):
        # M-11f review round 7 (minor): crit [4] with a kid present was refused, although RFC 9052 3.1 defines kid and
        # content type for every implementation to understand. Both are now processed (kid a bstr, only a hint: the key
        # is the x5chain leaf's; content type a CoAP Content-Format or a media type), so crit may name them
        base = {1: -7, 16: v.TYP, 33: der(self.f.dsc)}
        cases = {
            "crit [4], kid protected": ({**base, 2: [4], 4: b"k1"}, {}),
            "crit [3], content type protected": ({**base, 2: [3], 3: "application/cbor"}, {}),
            "crit [3, 4], CoAP Content-Format 60": ({**base, 2: [3, 4], 3: 60, 4: b"k1"}, {}),
            "crit over every understood label": ({**base, 2: [1, 2, 3, 4, 16, 33], 3: 60, 4: b"k1"}, {}),
            "kid unprotected, no crit": (base, {4: b"a kid that names no key here"}),
            "content type unprotected": (base, {3: "application/cbor"}),
            "a media type with a parameter": ({**base, 3: 'application/cose; cose-type="cose-sign1"'}, {}),
            "the smallest Content-Format": ({**base, 3: 0}, {}),
            "the largest Content-Format": ({**base, 3: 65535}, {}),
        }
        for case, (protected, unprotected) in cases.items():
            self.assertProblems(self.report(self.f.token(protected=protected, unprotected=unprotected)), {}, case)

    def test_kid_must_be_a_bstr_and_content_type_a_coap_format_or_a_media_type(self):
        # the processing step behind accepting kid (4) and content type (3): a value the tool does not understand is
        # refused, in either bucket, with or without crit (RFC 9052 3 and 3.1, RFC 8392 7.2 step 4)
        base = {1: -7, 16: v.TYP, 33: der(self.f.dsc)}
        cases = {
            "a text kid, critical": ({**base, 2: [4], 4: "k1"}, {}, "kid (4) in the protected header"),
            "an integer kid, unprotected": (base, {4: 7}, "kid (4) in the unprotected header"),
            "a bstr content type": ({**base, 3: b"application/cbor"}, {}, "not a uint or a tstr"),
            "a bool content type": (base, {3: True}, "not a uint or a tstr"),
            "a float content type": ({**base, 3: 60.0}, {}, "not a uint or a tstr"),
            "a negative content type": ({**base, 3: -1}, {}, "not a CoAP Content-Format"),
            "a content type above 65535": ({**base, 3: 65536}, {}, "not a CoAP Content-Format"),
            "leading whitespace": ({**base, 3: " application/cbor"}, {}, "whitespace is not permitted"),
            "trailing whitespace": (base, {3: "application/cbor "}, "whitespace is not permitted"),
            "no subtype": ({**base, 3: "cbor"}, {}, "type-name/subtype-name"),
            "an empty subtype": ({**base, 3: "application/"}, {}, "type-name/subtype-name"),
            "the CWT Content-Format": ({**base, 2: [3], 3: 61}, {}, "nested CWT"),
            "the CWT media type": ({**base, 3: "application/cwt"}, {}, "nested CWT"),
            "the CWT media type, other case, a parameter": (base, {3: "Application/CWT; x=1"}, "nested CWT"),
        }
        for case, (protected, unprotected, reason) in cases.items():
            report = self.report(self.f.token(protected=protected, unprotected=unprotected))
            self.assertProblems(report, {"statusList.envelope": ["notTagged18"]}, case)
            self.assertIn(reason, report.problems["statusList.envelope"][0][1], case)

    # ---- statusList.typ, statusList.x5chain ---------------------------------------------------------------------

    def test_the_typ_must_be_the_protected_status_list_one(self):
        cases = {
            "missing": ({1: -7, 33: der(self.f.dsc)}, None),
            "notText": ({1: -7, 16: 16, 33: der(self.f.dsc)}, None),
            "wrong": ({1: -7, 16: "statuslist+cwt", 33: der(self.f.dsc)}, None),
        }
        for code, (protected, _) in cases.items():
            self.assertProblems(self.report(self.f.token(protected=protected)),
                                {"statusList.typ": [code]}, code)
        # an unprotected typ is not the protected one (TSL 5.2)
        self.assertProblems(self.report(self.f.token(protected={1: -7, 16: v.TYP, 33: der(self.f.dsc)},
                                                     unprotected={16: v.TYP})),
                            {"statusList.typ": ["unprotected"]})
        self.assertProblems(self.report(self.f.token(protected={1: -7, 33: der(self.f.dsc)}, unprotected={16: v.TYP})),
                            {"statusList.typ": ["unprotected"]})

    def test_the_x5chain_must_be_protected_and_carry_no_anchor(self):
        self.assertProblems(self.report(self.f.token(protected={1: -7, 16: v.TYP})),
                            {"statusList.x5chain": ["missing"]})
        self.assertProblems(self.report(self.f.token(protected={1: -7, 16: v.TYP, 33: der(self.f.dsc)},
                                                     unprotected={33: der(self.f.dsc)})),
                            {"statusList.x5chain": ["unprotectedOnly"]})
        # a token signed by a self-signed certificate carries its own trust anchor
        self_signed_key = key()
        self_signed = certificate(self_signed_key, name("Self Signed"))
        self.assertIn("carriesAnchor",
                      self.report(self.f.token(protected={1: -7, 16: v.TYP, 33: der(self_signed)},
                                               key_for_signature=self_signed_key)).problem_codes("statusList.x5chain"))
        # RFC 5280 4.1.2.2 (a serial of at most 20 octets) has no fixture here: `cryptography` refuses to build a
        # certificate whose serial breaks it (positive and at most 159 bits), so the code is decided by the check and
        # only the Java harness, whose fixtures sign raw DER, has a negative one.

    def test_an_empty_x5chain_array_is_a_malformed_chain(self):
        # `33: []` names no signer and no chain: accepted, the x5chain check then read certificates[0] and raised
        # IndexError out of the tool instead of failing the run with a code a .gaps sidecar can name
        report = self.report(self.f.token(protected={1: -7, 16: v.TYP, 33: []}))
        self.assertEqual(["missing"], report.problem_codes("statusList.x5chain"))
        self.assertIn("empty array", report.problems["statusList.x5chain"][0][1])
        self.assertIn("statusList.signature", report.unchecked, "nothing below it had a signer to check")

    # ---- statusList.signature, statusList.chain -----------------------------------------------------------------

    def test_a_bad_signature_names_both_oracles(self):
        good = self.f.sign(cbor2.dumps({1: -7, 16: v.TYP, 33: der(self.f.dsc)}, canonical=True),
                           cbor2.dumps(self.f.claims(), canonical=True), self.f.dsc_key)
        bad = bytes([good[0] ^ 0xFF]) + good[1:]
        self.assertProblems(self.report(self.f.token(signature=bad)),
                            {"statusList.signature": ["invalid:multipaz", "invalid:authlete"]})

    def test_an_unsupported_algorithm_is_refused_by_the_sig_structure_oracle(self):
        protected = {1: -8, 16: v.TYP, 33: der(self.f.dsc)}
        self.assertProblems(self.report(self.f.token(protected=protected)),
                            {"statusList.signature": ["invalid:multipaz", "invalid:authlete"]})

    def test_the_chain_must_reach_the_supplied_iaca(self):
        other_key = key()
        other = certificate(other_key, name("Another IACA"), ca=True)
        other_path = self.directory / "other-iaca.pem"
        other_path.write_bytes(other.public_bytes(serialization.Encoding.PEM))
        report = v.verify(self.f.token(), v.MEDIA_TYPE, URI, IDX, other_path, self.mdoc_path, 0, NOW)
        self.assertProblems(report, {"statusList.chain": ["untrusted"]})

    def test_without_an_iaca_the_chain_is_a_fail(self):
        # a trust point was not supplied: the tool decides nothing about the signer and says so with the Java harness's
        # code, which is a FAIL and not a SKIP (the check had everything a FAIL needs, the run just did not supply it)
        report = self.report(self.f.token(), iaca=False)
        self.assertProblems(report, {"statusList.chain": ["noAnchorSupplied"]})
        self.assertFalse(report.unchecked.get("statusList.chain"), "it was decided (and refused), not left unchecked")

    def test_a_certificate_outside_its_validity_fails_the_chain(self):
        expired_key = key()
        expired = certificate(expired_key, name("Expired Document Signer"), issuer=self.f.iaca.subject,
                              issuer_key=self.f.iaca_key, eku=[EKU_MDL_DS],
                              not_before=NOW - timedelta(days=30), not_after=NOW - timedelta(days=1))
        body = self.f.token(protected={1: -7, 16: v.TYP, 33: der(expired)}, key_for_signature=expired_key,
                            claims=self.f.claims({4: int((NOW - timedelta(days=2)).timestamp())}))
        # the chain is what refuses it: the signer's notAfter is before the evaluation time
        report = self.report(body)
        self.assertIn("untrusted", report.problem_codes("statusList.chain"))

    def test_a_non_ca_certificate_cannot_issue_another_in_the_path(self):
        # RFC 5280 6.1.4 (k): a Document Signer is not a CA (the fixture's DSCs carry no basicConstraints at all), so a
        # certificate it signed may not stand in the path as its intermediate. verify_directly_issued_by checks the
        # name and the signature only, and used to accept it
        rogue_key = key()
        rogue = certificate(rogue_key, name("A Document Signer That Signs Certificates"), issuer=self.f.iaca.subject,
                            issuer_key=self.f.iaca_key, eku=[EKU_MDL_DS])
        below_key = key()
        below = certificate(below_key, name("A Certificate Under A Document Signer"), issuer=rogue.subject,
                            issuer_key=rogue_key, eku=[EKU_MDL_DS])
        body = self.f.token(protected={1: -7, 16: v.TYP, 33: [der(below), der(rogue)]}, key_for_signature=below_key)
        messages = [message for _, message in self.report(body).problems["statusList.chain"]]
        self.assertTrue(any("basicConstraints" in message and "cA=TRUE" in message for message in messages), messages)

    def test_a_certificate_whose_basic_constraints_say_ca_false_cannot_issue_another(self):
        rogue_key = key()
        rogue = certificate(rogue_key, name("Not A CA"), issuer=self.f.iaca.subject, issuer_key=self.f.iaca_key,
                            eku=[EKU_MDL_DS], basic_constraints_ca=False)
        below_key = key()
        below = certificate(below_key, name("A Certificate Under Not A CA"), issuer=rogue.subject,
                            issuer_key=rogue_key, eku=[EKU_MDL_DS])
        body = self.f.token(protected={1: -7, 16: v.TYP, 33: [der(below), der(rogue)]}, key_for_signature=below_key)
        messages = [message for _, message in self.report(body).problems["statusList.chain"]]
        self.assertTrue(any("cA=FALSE" in message for message in messages), messages)

    def test_a_ca_without_key_cert_sign_cannot_issue_another(self):
        # RFC 5280 6.1.4 (n): where keyUsage is present it must carry keyCertSign
        root_key, intermediate_key, leaf_key = key(), key(), key()
        root = certificate(root_key, name("An IACA"), ca=True)
        intermediate = certificate(intermediate_key, name("A CA Without keyCertSign"), issuer=root.subject,
                                   issuer_key=root_key, ca=True, key_cert_sign=False)
        leaf = certificate(leaf_key, name("A Leaf Under It"), issuer=intermediate.subject,
                           issuer_key=intermediate_key, eku=[EKU_MDL_DS])
        root_path = self.directory / "another-iaca.pem"
        root_path.write_bytes(root.public_bytes(serialization.Encoding.PEM))
        body = self.f.token(protected={1: -7, 16: v.TYP, 33: [der(leaf), der(intermediate)]},
                            key_for_signature=leaf_key)
        report = v.verify(body, v.MEDIA_TYPE, URI, IDX, root_path, self.mdoc_path, 0, NOW)
        messages = [message for _, message in report.problems["statusList.chain"]]
        self.assertTrue(any("keyCertSign" in message for message in messages), messages)

    def test_the_path_length_constraint_is_respected(self):
        # RFC 5280 4.2.1.9: an IACA with pathLenConstraint 0 may issue Document Signers, never an intermediate CA
        root_key, intermediate_key, leaf_key = key(), key(), key()
        root = certificate(root_key, name("A Path Length Zero IACA"), ca=True, path_length=0)
        intermediate = certificate(intermediate_key, name("An Intermediate CA"), issuer=root.subject,
                                   issuer_key=root_key, ca=True)
        leaf = certificate(leaf_key, name("A Leaf Two Levels Below"), issuer=intermediate.subject,
                           issuer_key=intermediate_key, eku=[EKU_MDL_DS])
        root_path = self.directory / "path-length-zero-iaca.pem"
        root_path.write_bytes(root.public_bytes(serialization.Encoding.PEM))
        body = self.f.token(protected={1: -7, 16: v.TYP, 33: [der(leaf), der(intermediate)]},
                            key_for_signature=leaf_key)
        report = v.verify(body, v.MEDIA_TYPE, URI, IDX, root_path, self.mdoc_path, 0, NOW)
        messages = [message for _, message in report.problems["statusList.chain"]]
        self.assertTrue(any("pathLenConstraint 0" in message for message in messages), messages)
        # the same IACA issuing the Document Signer directly is what pathLen 0 allows: the fixture's chain passes
        self.assertEqual([], self.report(self.f.token()).problem_codes("statusList.chain"))

    def test_an_unrecognised_critical_extension_on_the_signer_is_refused(self):
        # M-11f review round 5 (major): the fixture's Document Signer reissued with one more extension, critical and
        # unknown, also in the mDL's IssuerAuth so nothing else differs, gave 11 PASS. RFC 5280 4.2 and 6.1.5 (f): a
        # certificate-using system MUST reject it
        for critical, expected in ((True, {"statusList.chain": ["untrusted"]}), (False, {})):
            signer = certificate(self.f.dsc_key, self.f.dsc.subject, issuer=self.f.iaca.subject,
                                 issuer_key=self.f.iaca_key, eku=[EKU_MDL_DS], extensions=[unknown_extension(critical)])
            self.mdoc_path.write_bytes(self.f.mdoc(chain=[signer]))
            report = self.report(self.f.token(protected={1: -7, 16: v.TYP, 33: der(signer)}))
            # a non-critical extension it does not recognise MAY be ignored (4.2), so only the critical one is refused
            self.assertProblems(report, expected, critical)
            if critical:
                message = report.problems["statusList.chain"][0][1]
                self.assertIn("1.2.3.4.5.6.7", message)
                self.assertIn("(the signer)", message)

    def test_an_unrecognised_critical_extension_on_an_intermediate_is_refused(self):
        # RFC 5280 6.1.4 (o): an IACA -> an intermediate CA -> the signer, the same chain with and without the extension
        root_key, intermediate_key, leaf_key = key(), key(), key()
        root = certificate(root_key, name("An IACA"), ca=True)
        root_path = self.directory / "intermediate-iaca.pem"
        root_path.write_bytes(root.public_bytes(serialization.Encoding.PEM))
        for critical, expected in ((True, {"statusList.chain": ["untrusted"]}), (False, {})):
            intermediate = certificate(intermediate_key, name("An Intermediate CA"), issuer=root.subject,
                                       issuer_key=root_key, ca=True, extensions=[unknown_extension(critical)])
            leaf = certificate(leaf_key, name("A Signer Under It"), issuer=intermediate.subject,
                               issuer_key=intermediate_key, eku=[EKU_MDL_DS])
            self.mdoc_path.write_bytes(self.f.mdoc(chain=[leaf, intermediate]))
            body = self.f.token(protected={1: -7, 16: v.TYP, 33: [der(leaf), der(intermediate)]},
                                key_for_signature=leaf_key)
            report = v.verify(body, v.MEDIA_TYPE, URI, IDX, root_path, self.mdoc_path, 0, NOW)
            self.assertProblems(report, expected, critical)
            if critical:
                self.assertIn("CN=An Intermediate CA,C=IN (an intermediate) carries the critical extension 1.2.3.4.5.6.7",
                              report.problems["statusList.chain"][0][1])

    def test_an_unrecognised_critical_extension_on_the_iaca_is_refused(self):
        # the IACA's basicConstraints, keyUsage, pathLenConstraint and validity are enforced as constraints, so a
        # critical one the tool cannot process is a constraint it cannot honour
        iaca = certificate(self.f.iaca_key, self.f.iaca.subject, ca=True, path_length=0,
                           extensions=[unknown_extension()])
        self.iaca_path.write_bytes(iaca.public_bytes(serialization.Encoding.PEM))
        report = self.report(self.f.token())
        self.assertProblems(report, {"statusList.chain": ["untrusted"]})
        self.assertIn("(the IACA) carries the critical extension 1.2.3.4.5.6.7", report.problems["statusList.chain"][0][1])

    def test_each_critical_extension_refusal_cites_the_rule_for_its_position(self):
        # M-11f review round 7 (nit): RFC 5280 6.1.4 (o) and 6.1.5 (f) are path-validation steps for an intermediate and
        # the target; the IACA is refused by this tool's own trust-anchor policy (RFC 5937), which says so
        root_key, intermediate_key, leaf_key = key(), key(), key()
        root = certificate(root_key, name("An IACA"), ca=True, extensions=[unknown_extension()])
        intermediate = certificate(intermediate_key, name("An Intermediate CA"), issuer=root.subject,
                                   issuer_key=root_key, ca=True, extensions=[unknown_extension()])
        leaf = certificate(leaf_key, name("A Signer Under It"), issuer=intermediate.subject,
                           issuer_key=intermediate_key, eku=[EKU_MDL_DS], extensions=[unknown_extension()])
        root_path = self.directory / "citing-iaca.pem"
        root_path.write_bytes(root.public_bytes(serialization.Encoding.PEM))
        self.mdoc_path.write_bytes(self.f.mdoc(chain=[leaf, intermediate]))
        body = self.f.token(protected={1: -7, 16: v.TYP, 33: [der(leaf), der(intermediate)]}, key_for_signature=leaf_key)
        report = v.verify(body, v.MEDIA_TYPE, URI, IDX, root_path, self.mdoc_path, 0, NOW)
        self.assertProblems(report, {"statusList.chain": ["untrusted"] * 3})
        messages = {message.split(" carries")[0].split("(")[-1].rstrip(")"): message
                    for _, message in report.problems["statusList.chain"]}
        self.assertEqual({"the signer", "an intermediate", "the IACA"}, set(messages), messages)
        self.assertIn("RFC 5280 4.2 and 6.1.5 (f)", messages["the signer"])
        self.assertIn("RFC 5280 4.2 and 6.1.4 (o)", messages["an intermediate"])
        self.assertIn("this tool's trust-anchor policy (RFC 5937)", messages["the IACA"])
        self.assertNotIn("6.1.4 (o)", messages["the IACA"])
        self.assertNotIn("6.1.5 (f)", messages["the IACA"])

    def test_an_iaca_whose_extensions_do_not_parse_is_untrusted_not_a_crash(self):
        # M-11f review round 7 (minor): issuer_problems read the IACA's extensions before anything caught a parse error,
        # so an IACA with an undecodable extension raised ValueError out of the tool, on the command line a traceback
        iaca = certificate(self.f.iaca_key, self.f.iaca.subject, ca=True, path_length=0,
                           extensions=[undecodable_extension()])
        self.iaca_path.write_bytes(iaca.public_bytes(serialization.Encoding.PEM))
        report = self.report(self.f.token())
        self.assertProblems(report, {"statusList.chain": ["untrusted"]})
        self.assertIn("(the IACA) has extensions that cannot be read", report.problems["statusList.chain"][0][1])
        listed = self.directory / "unreadable-iaca.cwt"
        listed.write_bytes(self.f.token())
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = v.main(["--list", str(listed), "--content-type", v.MEDIA_TYPE, "--mdoc", str(self.mdoc_path),
                             "--iaca", str(self.iaca_path), "--at", NOW.isoformat()])
        self.assertEqual(1, status, output.getvalue())
        self.assertIn("FAIL statusList.chain:untrusted: CN=Lorem Ipsum Demo IACA,C=IN (the IACA) has extensions that "
                      "cannot be read", output.getvalue())

    def test_an_intermediate_whose_extensions_do_not_parse_is_untrusted(self):
        # the same defect one position down: the intermediate issues the signer, so issuer_problems read it first
        root_key, intermediate_key, leaf_key = key(), key(), key()
        root = certificate(root_key, name("An IACA"), ca=True)
        root_path = self.directory / "unreadable-intermediate-iaca.pem"
        root_path.write_bytes(root.public_bytes(serialization.Encoding.PEM))
        intermediate = certificate(intermediate_key, name("An Intermediate CA"), issuer=root.subject,
                                   issuer_key=root_key, ca=True, extensions=[undecodable_extension()])
        leaf = certificate(leaf_key, name("A Signer Under It"), issuer=intermediate.subject,
                           issuer_key=intermediate_key, eku=[EKU_MDL_DS])
        self.mdoc_path.write_bytes(self.f.mdoc(chain=[leaf, intermediate]))
        body = self.f.token(protected={1: -7, 16: v.TYP, 33: [der(leaf), der(intermediate)]}, key_for_signature=leaf_key)
        report = v.verify(body, v.MEDIA_TYPE, URI, IDX, root_path, self.mdoc_path, 0, NOW)
        self.assertProblems(report, {"statusList.chain": ["untrusted"]})
        self.assertIn("CN=An Intermediate CA,C=IN (an intermediate) has extensions that cannot be read",
                      report.problems["statusList.chain"][0][1])

    def test_a_signer_whose_extensions_do_not_parse_fails_the_chain_and_its_purpose(self):
        # the leaf: the mDL's own Document Signer is refused by the chain alone; a dedicated signer's purpose is read
        # from the same extensions, which raised out of verify_signer_purpose
        own = certificate(self.f.dsc_key, self.f.dsc.subject, issuer=self.f.iaca.subject, issuer_key=self.f.iaca_key,
                          eku=[EKU_MDL_DS], extensions=[undecodable_extension()])
        self.mdoc_path.write_bytes(self.f.mdoc(chain=[own]))
        report = self.report(self.f.token(protected={1: -7, 16: v.TYP, 33: der(own)}))
        self.assertProblems(report, {"statusList.chain": ["untrusted"]})
        self.assertIn("(the signer) has extensions that cannot be read", report.problems["statusList.chain"][0][1])
        signer_key = key()
        dedicated = certificate(signer_key, name("A Status List Signer"), issuer=self.f.iaca.subject,
                                issuer_key=self.f.iaca_key, eku=[EKU_STATUS_SIGNING],
                                extensions=[undecodable_extension()])
        self.mdoc_path.write_bytes(self.f.mdoc())
        report = self.report(self.f.token(protected={1: -7, 16: v.TYP, 33: der(dedicated)},
                                          key_for_signature=signer_key))
        self.assertProblems(report, {"statusList.chain": ["untrusted"], "statusList.issuanceChain": ["differs"],
                                     "statusList.signerPurpose": ["kuMissing", "ekuMissing"]})
        self.assertIn("extensions cannot be read", report.problems["statusList.signerPurpose"][0][1])

    # ---- statusList.issuanceChain, statusList.mso, statusList.signerPurpose -------------------------------------

    def test_a_list_signed_by_another_key_than_the_mdls_is_refused(self):
        other_key = key()
        other = certificate(other_key, name("Another Document Signer"), issuer=self.f.iaca.subject,
                            issuer_key=self.f.iaca_key, eku=[EKU_MDL_DS])
        body = self.f.token(protected={1: -7, 16: v.TYP, 33: der(other)}, key_for_signature=other_key)
        report = self.report(body)
        self.assertEqual(["differs"], report.problem_codes("statusList.issuanceChain"))
        # Credo's rule is the reason: the list's validated chain is not the mDL's issuance chain
        self.assertIn("Credo", report.problems["statusList.issuanceChain"][0][1])

    def test_an_mdoc_that_was_supplied_but_cannot_be_read_is_a_fail_not_a_skip(self):
        # M-01 owns whether the credential is valid; a credential this run was handed and cannot read still leaves the
        # status reference unestablished, so the run may not report a list as checked against it (nor exit 0)
        for blob in (b"not cbor", b"\xa1\x64name\xa0"):
            self.mdoc_path.write_bytes(blob)
            report = self.report(self.f.token(), uri=None, idx=None)
            self.assertEqual(["malformed"], report.problem_codes("statusList.mso"), blob)
            self.assertNotIn("statusList.mso", report.unchecked, "it was decided (and refused), not left unchecked")
            self.assertNotIn("statusList.list", report.ran, "no index was established, so nothing judged one")
            self.assertIn("statusList.list", report.unchecked)
            self.assertEqual([], report.problem_codes("statusList.list"))

    def test_a_malformed_or_missing_status_reference_is_reported(self):
        for status, expected in (({"status_list": {"idx": "3", "uri": URI}}, ["malformed"]),
                                 ({"status_list": {"uri": URI}}, ["malformed"]),
                                 ({"status_list": {"idx": 3, "uri": ""}}, ["malformed"]),
                                 ({"status_list": "nope"}, ["malformed"]), ("broken", ["malformed"]),
                                 # a credential that names no Token Status List cannot be the one this list is checked
                                 # against (M-11f review round 3): absent and IdentifierList-only both fail
                                 (None, ["malformed"]), ({"identifier_list": {"id": b"x", "uri": URI}}, ["malformed"])):
            self.mdoc_path.write_bytes(self.f.mdoc(status=status))
            report = self.report(self.f.token())
            self.assertEqual(expected, report.problem_codes("statusList.mso"), status)

    def test_the_mso_the_uri_and_the_idx_must_agree(self):
        self.mdoc_path.write_bytes(self.f.mdoc(status={"status_list": {"uri": URI + "/2", "idx": IDX}}))
        self.assertIn("malformed", self.report(self.f.token()).problem_codes("statusList.mso"))
        self.mdoc_path.write_bytes(self.f.mdoc(status={"status_list": {"uri": URI, "idx": IDX + 1}}))
        self.assertIn("malformed", self.report(self.f.token()).problem_codes("statusList.mso"))

    def test_a_dedicated_signer_needs_the_status_signing_eku_and_digital_signature(self):
        dedicated_key = key()
        for eku, ku, expected in (([EKU_STATUS_SIGNING], True, []),
                                  ([EKU_STATUS_SIGNING], False, ["kuMissing"]),
                                  ([EKU_MDL_DS], True, ["ekuMissing"]),
                                  (None, True, ["ekuMissing"])):
            dedicated = certificate(dedicated_key, name("Status List Signer"), issuer=self.f.iaca.subject,
                                    issuer_key=self.f.iaca_key, eku=eku, digital_signature=ku)
            body = self.f.token(protected={1: -7, 16: v.TYP, 33: der(dedicated)}, key_for_signature=dedicated_key)
            report = self.report(body)
            self.assertEqual(expected, report.problem_codes("statusList.signerPurpose"), (eku, ku))
            self.assertEqual(["differs"], report.problem_codes("statusList.issuanceChain"),
                             "a dedicated signer is not the mDL's Document Signer")

    def test_the_mdls_own_signer_needs_no_status_eku(self):
        # the Document Signer's own EKU is the mDL one, and Credo's rule exempts the credential's key
        self.assertEqual([], self.report(self.f.token()).problem_codes("statusList.signerPurpose"))

    # ---- statusList.claims, statusList.list ---------------------------------------------------------------------

    def test_the_claims_are_held_to_tsl_5_2_and_8_3(self):
        exp = int((NOW + timedelta(hours=2)).timestamp())
        iat = int(NOW.timestamp())
        cases = {
            "subMismatch": {2: URI + "x"},
            "iatMissing": {6: None},
            "iatFuture": {6: iat + 60},
            "iatAfterExp": {6: exp + 1},  # also iatFuture: the iat moved past both
            "expMissing": {4: None},
            "expired": {4: iat},
            "ttlInvalid": {65534: 0},
        }
        for code, override in cases.items():
            report = self.report(self.f.token(claims=self.f.claims(override)))
            self.assertIn(code, report.problem_codes("statusList.claims"), code)
            self.assertTrue(set(report.problem_codes("statusList.claims")) <= {code, "iatFuture"},
                            report.problem_codes("statusList.claims"))
        self.assertProblems(self.report(self.f.token(claims=self.f.claims({4: int((NOW + timedelta(days=400)).timestamp())}))),
                            {"statusList.claims": ["expAfterSigner"]})

    def test_sub_is_compared_with_the_uri_the_credential_names(self):
        # with no --mdoc and no --uri there is nothing to compare sub with, so subMismatch cannot fire
        report = v.verify(self.f.token(claims=self.f.claims({2: "elsewhere"})), v.MEDIA_TYPE, None, IDX,
                          self.iaca_path, None, 0, NOW)
        self.assertEqual([], report.problem_codes("statusList.claims"))

    def test_an_nbf_is_held_to_the_evaluation_time_with_iats_allowance(self):
        # M-11f review round 5 (major): an nbf an hour ahead exited 0 with every check passing. RFC 8392 3.1.5 through
        # RFC 7519 4.1.5: the time MUST be after or equal to nbf, with the same 5 s allowance iat has (Multipaz's)
        at = int(NOW.timestamp())
        boundary = at + v.IAT_FUTURE_ALLOWANCE
        for nbf, expected in ((at - 3600, {}), (at, {}), (boundary - 1, {}),  # before the boundary
                              (boundary, {}), (float(boundary), {}),  # at it: after-or-equal, within the allowance
                              (boundary + 0.5, {"statusList.claims": ["iatFuture"]}),  # after it
                              (boundary + 1, {"statusList.claims": ["iatFuture"]}),
                              (at + 3600, {"statusList.claims": ["iatFuture"]})):
            report = self.report(self.f.token(claims=self.f.claims({5: nbf})))
            self.assertProblems(report, expected, nbf)
            if expected:
                self.assertIn("nbf (5)", report.problems["statusList.claims"][0][1], nbf)
                self.assertIn("not yet valid", report.problems["statusList.claims"][0][1], nbf)
        # the boundary moves with the evaluation time, not with the wall clock
        late = self.report(self.f.token(claims=self.f.claims({5: at + 3600})), at=NOW + timedelta(hours=1))
        self.assertProblems(late, {})

    def test_a_malformed_nbf_is_refused(self):
        # a NumericDate is an integer or a floating-point number without tag 1 (RFC 8392 2); a bool or a non-finite one
        # is refused too (NaN compares false with every time, so it would pass a comparison)
        at = int(NOW.timestamp())
        for nbf in ("1700000000", str(at), b"\x01", None, [at], {}, True, cbor2.CBORTag(1, at),
                    float("nan"), float("inf"), float("-inf")):
            claims = self.f.claims()
            claims[5] = nbf  # set directly: claims() drops a None, and a CBOR null is one of the cases
            report = self.report(self.f.token(claims=claims))
            self.assertProblems(report, {"statusList.claims": ["iatFuture"]}, repr(nbf))
            self.assertIn("is not a NumericDate", report.problems["statusList.claims"][0][1], repr(nbf))
        # 0 is the epoch, a NumericDate, and long past; a negative one is before it (RFC 8392 2 through RFC 7049
        # 2.4.1 allows a negative numeric date), also long past (M-11f review round 6)
        for nbf in (0, -1, -0.5, -86400 * 365):
            self.assertProblems(self.report(self.f.token(claims=self.f.claims({5: nbf}))), {}, repr(nbf))

    def test_iat_and_exp_may_be_finite_floats(self):
        # M-11f review round 7 (nit): iat and exp as floats failed iatMissing and expMissing, although RFC 8392 2 makes
        # a NumericDate an integer or a floating-point number, as nbf already was. A float is held to the same rules
        at = NOW.timestamp()
        not_after = self.f.dsc.not_valid_after_utc.timestamp()
        cases = (
            ({6: float(int(at)), 4: float(int(at) + 7200)}, {}),
            ({6: at - 0.5, 4: at + 0.5}, {}),  # the fraction is kept: exp half a second after the evaluation time
            ({6: at + 5.5}, {"statusList.claims": ["iatFuture"]}),
            ({6: at + 4.5, 4: at + 4.0}, {"statusList.claims": ["iatAfterExp"]}),
            ({6: at - 3600, 4: float(at)}, {"statusList.claims": ["expired"]}),
            ({6: at - 3600, 4: at - 0.5}, {"statusList.claims": ["expired"]}),
            ({4: not_after + 0.5}, {"statusList.claims": ["expAfterSigner"]}),
            ({6: float("nan")}, {"statusList.claims": ["iatMissing"]}),
            ({6: True}, {"statusList.claims": ["iatMissing"]}),
            ({4: float("inf")}, {"statusList.claims": ["expMissing"]}),
            ({4: cbor2.CBORTag(1, int(at) + 7200)}, {"statusList.claims": ["expMissing"]}),
        )
        for override, expected in cases:
            report = self.report(self.f.token(claims=self.f.claims(override)))
            self.assertProblems(report, expected, repr(override))

    def test_the_list_is_held_to_bits_1_zlib_and_the_idx(self):
        cases = {
            "missing": {65533: None},
            "bitsNotOne": {65533: {"lst": zlib.compress(bytes(16)), "bits": 2}},
            "lstNotZlib": {65533: {"lst": b"not zlib at all", "bits": 1}},
            "idxOutOfRange": {65533: {"lst": zlib.compress(b""), "bits": 1}},
            "statusMismatch:1": {65533: {"lst": zlib.compress(bytes([1 << IDX])), "bits": 1}},
        }
        for code, override in cases.items():
            body = self.f.token(claims=self.f.claims(override))
            report = self.report(body, idx=IDX)
            self.assertEqual([code], report.problem_codes("statusList.list"), code)

    def test_bits_true_and_one_point_zero_are_not_one(self):
        # type(bits) is int, not isinstance: TSL 4.3 makes it an integer, and True (a bool) and 1.0 are not one, though
        # both compare equal to 1 and used to pass
        for bits in (True, 1.0):
            body = self.f.token(claims=self.f.claims({65533: {"lst": zlib.compress(bytes(16)), "bits": bits}}))
            self.assertEqual(["bitsNotOne"], self.report(body).problem_codes("statusList.list"), bits)

    def test_raw_deflate_without_the_zlib_wrapper_is_refused(self):
        compressor = zlib.compressobj(wbits=-15)
        raw = compressor.compress(bytes(16)) + compressor.flush()
        body = self.f.token(claims=self.f.claims({65533: {"lst": raw, "bits": 1}}))
        self.assertEqual(["lstNotZlib"], self.report(body).problem_codes("statusList.list"))

    # ---- the command line ---------------------------------------------------------------------------------------

    def test_the_command_line_reports_each_check_and_exits_1_on_a_problem(self):
        good = self.directory / "good.cwt"
        good.write_bytes(self.f.token())
        listed = self.directory / "good.ct"
        listed.write_text(v.MEDIA_TYPE)
        status = v.main(["--list", str(good), "--content-type", listed.read_text(), "--mdoc", str(self.mdoc_path),
                         "--iaca", str(self.iaca_path), "--at", NOW.isoformat()])
        self.assertEqual(0, status)
        bad = self.directory / "bad.cwt"
        bad.write_bytes(self.f.token(protected={1: -7, 16: "wrong", 33: der(self.f.dsc)}))
        self.assertEqual(1, v.main(["--list", str(bad), "--content-type", v.MEDIA_TYPE, "--mdoc",
                                    str(self.mdoc_path), "--iaca", str(self.iaca_path), "--at", NOW.isoformat()]))

    def test_the_command_line_fails_an_mdoc_it_was_given_but_cannot_read(self):
        good = self.directory / "unreadable-mdoc.cwt"
        good.write_bytes(self.f.token())
        self.mdoc_path.write_bytes(b"not an IssuerSigned")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = v.main(["--list", str(good), "--content-type", v.MEDIA_TYPE, "--mdoc", str(self.mdoc_path),
                             "--iaca", str(self.iaca_path), "--at", NOW.isoformat()])
        printed = output.getvalue()
        self.assertEqual(1, status, printed)
        self.assertIn("FAIL statusList.mso:malformed", printed)
        self.assertNotIn("PASS statusList.list", printed, "no index was established, so the list is not a pass")

    def test_the_command_line_fails_an_mdoc_that_names_no_status_list(self):
        # with --idx and --uri too: the caller's reference is not the credential's, so nothing establishes it
        good = self.directory / "no-status-mdoc.cwt"
        good.write_bytes(self.f.token())
        for status in (None, {"identifier_list": {"id": b"x", "uri": URI}}):
            for extra in ([], ["--idx", str(IDX), "--uri", URI]):
                self.mdoc_path.write_bytes(self.f.mdoc(status=status))
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    exit_status = v.main(["--list", str(good), "--content-type", v.MEDIA_TYPE, "--mdoc",
                                          str(self.mdoc_path), "--iaca", str(self.iaca_path), "--at", NOW.isoformat()]
                                         + extra)
                printed = output.getvalue()
                self.assertEqual(1, exit_status, (status, extra, printed))
                self.assertIn("FAIL statusList.mso:malformed", printed)

    def test_the_command_line_exits_1_on_each_round_5_reproduction(self):
        # the four reproductions of the M-11f round 5 review, each of which exited 0 with 11 PASS lines
        header = cbor2.dumps({1: -7, 16: v.TYP, 33: der(self.f.dsc)})
        claims = cbor2.dumps(self.f.claims())
        trailing = cbor2.dumps("trailing item")

        def signed(protected, payload):
            return cbor2.dumps(cbor2.CBORTag(18, [protected, {}, payload, self.f.sign(protected, payload,
                                                                                      self.f.dsc_key)]))

        signer = certificate(self.f.dsc_key, self.f.dsc.subject, issuer=self.f.iaca.subject, issuer_key=self.f.iaca_key,
                             eku=[EKU_MDL_DS], extensions=[unknown_extension()])
        cases = {
            "future-nbf": (self.f.token(claims=self.f.claims({5: int((NOW + timedelta(hours=1)).timestamp())})),
                           self.f.mdoc(), "FAIL statusList.claims:iatFuture"),
            "unknown-cose-crit": (self.f.token(protected={1: -7, 16: v.TYP, 33: der(self.f.dsc), 2: [1001], 1001: True}),
                                  self.f.mdoc(), "FAIL statusList.envelope:notTagged18"),
            "trailing-claims-cbor": (signed(header, claims + trailing), self.f.mdoc(),
                                     "FAIL statusList.envelope:notTagged18"),
            "trailing-protected-cbor": (signed(header + trailing, claims), self.f.mdoc(),
                                        "FAIL statusList.envelope:notTagged18"),
            "unknown-x509-critical": (self.f.token(protected={1: -7, 16: v.TYP, 33: der(signer)}),
                                      self.f.mdoc(chain=[signer]), "FAIL statusList.chain:untrusted"),
        }
        for case, (body, mdoc, line) in cases.items():
            listed = self.directory / f"{case}.cwt"
            listed.write_bytes(body)
            self.mdoc_path.write_bytes(mdoc)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                status = v.main(["--list", str(listed), "--content-type", v.MEDIA_TYPE, "--mdoc", str(self.mdoc_path),
                                 "--iaca", str(self.iaca_path), "--at", NOW.isoformat()])
            self.assertEqual(1, status, (case, output.getvalue()))
            self.assertIn(line, output.getvalue(), case)

    def test_the_command_line_exits_1_on_each_round_7_reproduction(self):
        # the M-11f round 7 review's reproductions: the first two exited 0 with 11 PASS lines, the third was a traceback
        base = {1: -7, 16: v.TYP, 33: der(self.f.dsc)}
        unreadable_iaca = certificate(self.f.iaca_key, self.f.iaca.subject, ca=True, path_length=0,
                                      extensions=[undecodable_extension()])
        cases = {
            "unknown-protected-parameter": (self.f.token(protected={**base, 1001: True}), self.f.iaca,
                                            "FAIL statusList.envelope:notTagged18"),
            "unknown-unprotected-parameter": (self.f.token(unprotected={1001: True}), self.f.iaca,
                                              "FAIL statusList.envelope:notTagged18"),
            "undecodable-iaca-extension": (self.f.token(), unreadable_iaca, "FAIL statusList.chain:untrusted"),
        }
        for case, (body, iaca, line) in cases.items():
            listed = self.directory / f"{case}.cwt"
            listed.write_bytes(body)
            anchor = self.directory / f"{case}.iaca.pem"
            anchor.write_bytes(iaca.public_bytes(serialization.Encoding.PEM))
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                status = v.main(["--list", str(listed), "--content-type", v.MEDIA_TYPE, "--mdoc", str(self.mdoc_path),
                                 "--iaca", str(anchor), "--at", NOW.isoformat()])
            self.assertEqual(1, status, (case, output.getvalue()))
            self.assertIn(line, output.getvalue(), case)

    def test_an_unreadable_mdoc_is_named_in_the_checks_it_leaves_undecided(self):
        self.mdoc_path.write_bytes(b"not an IssuerSigned")
        report = self.report(self.f.token())
        for check in ("statusList.issuanceChain", "statusList.signerPurpose"):
            self.assertIn("cannot be read", report.unchecked[check], check)

    # ---- what the run did not give the tool to decide ------------------------------------------------------------

    def test_a_check_with_nothing_to_decide_it_is_skipped_and_never_passes(self):
        report = self.report(self.f.token(), mdoc=False)
        self.assertFalse(report.failed_any(), {c: report.problems[c] for c in v.CHECKS if report.problems[c]})
        for check in v.MDOC_CHECKS:
            self.assertNotIn(check, report.ran, f"{check} did not run, so it is not a pass")
            self.assertIn(check, report.unchecked)
            self.assertTrue(report.unchecked[check])
        self.assertEqual(set(v.CHECKS) - set(v.MDOC_CHECKS), report.ran)

    def test_the_command_line_prints_skip_lines_and_still_exits_0(self):
        good = self.directory / "skip.cwt"
        good.write_bytes(self.f.token())
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = v.main(["--list", str(good), "--content-type", v.MEDIA_TYPE, "--iaca", str(self.iaca_path),
                             "--at", NOW.isoformat()])
        lines = output.getvalue().splitlines()
        skipped = [line for line in lines if line.startswith("SKIP ")]
        self.assertEqual([f"SKIP {check}" for check in v.MDOC_CHECKS], [line.split(":")[0] for line in skipped], lines)
        for line in skipped:
            self.assertIn("--mdoc", line)  # the reason, so a SKIP is never a bare pass
        self.assertEqual(0, status, "a SKIP is not a problem: the exit status stays 0")
        self.assertEqual(len(v.CHECKS) - len(v.MDOC_CHECKS), len([line for line in lines if line.startswith("PASS ")]))

    def test_a_token_that_does_not_parse_reports_the_rest_as_skipped(self):
        report = self.report(b"not cbor")
        self.assertEqual(["notTagged18"], report.problem_codes("statusList.envelope"))
        self.assertNotIn("statusList.claims", report.ran)
        self.assertIn("statusList.claims", report.unchecked)

    def test_the_problem_codes_are_the_java_tables(self):
        # the same map ProblemCodeRegistryTest holds IndependentStatusListVerifier.PROBLEM_CODES to
        self.assertEqual(["statusList.mso", "statusList.http", "statusList.envelope", "statusList.typ",
                          "statusList.x5chain", "statusList.signature", "statusList.chain", "statusList.issuanceChain",
                          "statusList.claims", "statusList.list", "statusList.signerPurpose"], v.CHECKS)
        self.assertEqual(["notTagged18", "cwtTag61", "mac0", "detachedPayload", "duplicateKey"],
                         v.PROBLEM_CODES["statusList.envelope"])
        self.assertEqual(["invalid:multipaz", "invalid:authlete"], v.PROBLEM_CODES["statusList.signature"])


if __name__ == "__main__":
    unittest.main()
