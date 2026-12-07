#!/usr/bin/env python3
"""Independent verifier of a Status List Token in CWT form, the CI second opinion of the Java harness (M-11f).

The Java gate is `certify-testkit-mdoc/IndependentStatusListVerifier` (M-11b), which reads the list a sample's mSO points
at with Multipaz's `CompressedStatusList.fromCwt` and Authlete's COSE verifier. This tool is the second, non-Java
opinion the plan's section 4.9 asks for: `pycose` 1.1.0 for the COSE_Sign1 signature, `cbor2` 5.9.0 for the CBOR and
`cryptography` 50.0.2 for the X.509 chain, all pinned in `requirements-verify.txt`. It implements the M-11b table except
the checks only Multipaz can decide (its `fromCwt` maximimum validity and its own `validateCwt` order) and the
`duplicateKey` walk Authlete's pair-keeping decoder does; those print SKIP, as does any check the run gave this tool
nothing to decide, and a SKIP is never a PASS.

    python3.12 -m venv .venv-verify && .venv-verify/bin/pip install -r docs/design/tools/requirements-verify.txt
    .venv-verify/bin/python docs/design/tools/verify_status_list.py --list sample.statuslist.cwt \\
        --content-type "$(cat sample.statuslist.ct)" --mdoc sample.mdoc --iaca sample.iaca.pem

Every check prints PASS, FAIL or SKIP, and the exit status is 1 when any check failed. The problem codes are the ones
`certify-testkit-mdoc/IndependentStatusListVerifier.PROBLEM_CODES` reports, held equal by `ProblemCodeRegistryTest`, so a
FAIL line and a `.gaps` line mean the same thing. The two signature codes name the first and the second signature oracle,
in the same order as the Java harness: `invalid:multipaz` is pycose here, `invalid:authlete` is the raw `cryptography`
check over COSE's Sig_structure (RFC 9052 section 4.4), which is the verification Authlete performs.

Which parts of the M-11b table are decided:

  statusList.mso             the MSO's status.status_list: present, {uri: tstr, idx: uint}, and equal to --uri/--idx;
                             an --mdoc that was given but cannot be read is malformed, never a skip (M-01 owns the
                             credential, but a status reference that cannot be established is this list's finding)
  statusList.http            Content-Type is application/statuslist+cwt (parameters ignored; TSL 8.2)
  statusList.envelope        exactly tag 18 (not 61, not 17/MAC0), a COSE_Sign1 of four elements, a payload present,
                             a protected header, an unprotected header and a payload that are maps, each bstr exactly
                             one CBOR data item (RFC 9052 3's `bstr .cbor`); in either header bucket only parameters
                             this tool understands (RFC 8392 7.2 step 4: alg, crit, content type, kid, typ, x5chain,
                             see PROCESSED_HEADER_LABELS), a kid (4) that is a bstr and a content type (3) that is a
                             CoAP Content-Format or a media type and not a nested CWT; and a crit (2) that is
                             protected, a non-empty array of labels, each present in the protected header and one this
                             tool processes (RFC 9052 3.1)
  statusList.typ             the protected typ (16) is application/statuslist+cwt
  statusList.x5chain         the protected x5chain (33): present, no self-signed certificate, RFC 5280 serials
  statusList.signature       pycose and the raw Sig_structure check
  statusList.chain           each certificate issued by the next, the top by the IACA (cryptography
                             verify_directly_issued_by), every certificate that issues another one in the path a CA
                             (RFC 5280 6.1.4: basicConstraints cA=TRUE, keyUsage keyCertSign when keyUsage is
                             present, pathLenConstraint respected), every certificate valid at the evaluation time, no
                             certificate whose extensions do not parse, and no critical extension but
                             basicConstraints, keyUsage and extendedKeyUsage on the signer or an intermediate (RFC 5280
                             4.2, 6.1.4 (o), 6.1.5 (f)) or on the IACA (this tool's trust-anchor policy, RFC 5937)
  statusList.issuanceChain   the token's x5chain is the mDL's IssuerAuth x5chain, certificate for certificate
  statusList.claims          sub = the uri, iat and exp NumericDates (an integer or a finite float, RFC 8392 2), ttl,
                             exp not after the signer's notAfter, and an nbf (5), when present, a NumericDate not after
                             the evaluation time plus iat's allowance (reported as iatFuture: the M-11b table has no nbf
                             code)
  statusList.list            bits 1, the zlib lst, idx in range, the status at idx
  statusList.signerPurpose   EKU 1.3.6.1.5.5.7.3.45 and digitalSignature when the signer is not the mDL's own key

Printed SKIP, with the reason, and never counted as a pass: the `duplicateKey` walk, and everything that needs the mdoc
(`statusList.mso`, `statusList.issuanceChain`, `statusList.signerPurpose`) without `--mdoc`. `statusList.chain` without
`--iaca` is not skipped: with no trust point supplied the signer cannot be judged, which is a FAIL (`noAnchorSupplied`,
the Java harness's code). An `--mdoc` this run was given and cannot read is neither: `statusList.mso:malformed` fails,
and no index is defaulted, so `statusList.list` is skipped rather than judged at an index nothing named.

Findings the M-11b table has no code for are reported under the existing code that names their consequence, with a
message that names the rule, because a new code would change `IndependentStatusListVerifier.PROBLEM_CODES` too:

  statusList.envelope:notTagged18   the envelope catch-all: besides a tag stack other than [18], a body that is not
                                    CBOR or not a four-element COSE_Sign1, bytes after the token or after a header or
                                    payload item, a header or payload that is not a map, a crit that breaks RFC 9052
                                    3.1, and a header parameter or value this tool does not understand (RFC 8392 7.2
                                    step 4)
  statusList.claims:iatFuture       also covers nbf (5): one ahead of the evaluation time plus the allowance, and one
                                    that is not a NumericDate

Follow-up (G50 in docs/design/20-mdl-issuer.md): nbfFuture/nbfInvalid and critUnsupported codes to be added with the
next Java ProblemCodeRegistry change, in both tables at once.
"""
import argparse
import io
import math
import re
import sys
import zlib
from datetime import datetime, timezone

import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.x509.oid import ExtensionOID
from pycose.keys import CoseKey
from pycose.messages import Sign1Message

MEDIA_TYPE = "application/statuslist+cwt"
TYP = "application/statuslist+cwt"
# TSL section 10, IANA SMI PKIX extended key purpose 45; Credo assertStatusListSignerKeyPurpose.ts:14-25
EKU_STATUS_SIGNING = x509.ObjectIdentifier("1.3.6.1.5.5.7.3.45")
# Multipaz validateCwt's own allowance for a list's iat (validateCwt.kt): 5 s, not the smoke run's 60. A present nbf is
# held to the same clock and the same allowance (RFC 7519 4.1.5 allows "some small leeway"); Multipaz 0.102.0's
# validateCwt does not read nbf at all.
IAT_FUTURE_ALLOWANCE = 5
# The COSE header parameters this tool understands, in either bucket: RFC 8392 7.2 step 4 accepts a CWT only when "the
# resulting COSE Header includes only parameters and values whose syntax and semantics are both understood and
# supported or that are specified as being ignored when not understood", so any other label is refused rather than
# ignored. They are also the only labels a crit (2) may name here (RFC 9052 3.1: "the only requirement is that the
# header parameter is processed"). Each with where it is processed:
#   alg (1)           both signature oracles (an algorithm outside ALGORITHMS is invalid:authlete)
#   crit (2)          crit_problems
#   content type (3)  content_type_problem: a CoAP Content-Format or a media type (RFC 9052 3.1), never the nested
#                     CWT (61, application/cwt), whose unwrapping (RFC 8392 7.2) this tool does not do and which a
#                     Status List Token, whose payload is the claims set (TSL 5.2), never is
#   kid (4)           a bstr (RFC 9052 3's Generic_Headers). It is only a hint: the key that verifies the token is
#                     always the x5chain leaf (ISO2 12.3.6.3, TSL 5.2), never one looked up by kid, so a kid can name
#                     no other key and is not compared with anything ("Key identifier values are hints about which
#                     key to use", RFC 9052 3.1)
#   typ (16)          statusList.typ
#   x5chain (33)      statusList.x5chain, statusList.chain and the signature oracles
# Refused, so that a token carrying one fails instead of passing with it unread: IV (5) and Partial IV (6), which
# RFC 9052 uses for encryption and which mean nothing to a COSE_Sign1; counter signature (7, RFC 8152, which RFC 9052
# 3.1 asks implementations to understand: understood here, and refused because this tool does not verify a
# countersignature) and its RFC 9338 successors (11, 12); x5bag (32), x5t (34) and x5u (35) (RFC 9360), which this
# tool does not read: the signer is the x5chain leaf, and a thumbprint or a URI it does not check against that leaf
# would be a parameter it accepts without supporting; and every other integer or text label.
PROCESSED_HEADER_LABELS = {1: "alg", 2: "crit", 3: "content type", 4: "kid", 16: "typ", 33: "x5chain"}
# RFC 6838 4.2's restricted-name, for a content type's type-name and subtype-name (RFC 9052 3.1).
RESTRICTED_NAME = r"[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,126}"
MEDIA_TYPE_SYNTAX = re.compile(rf"{RESTRICTED_NAME}/{RESTRICTED_NAME}(\s*;.*)?", re.DOTALL)
# The certificate extensions this tool recognises, the only ones it accepts marked critical on the signer and an
# intermediate (RFC 5280 4.2, 6.1.4 (o), 6.1.5 (f)) and on the IACA (this tool's trust-anchor policy, RFC 5937: the
# IACA's basicConstraints, keyUsage, pathLenConstraint and validity are enforced as constraints). Where each is processed:
#   basicConstraints  issuer_problems, on every certificate that issues another in the path, the IACA included
#                     (RFC 5280 6.1.4 (k)-(m))
#   keyUsage          issuer_problems for keyCertSign on the same certificates (6.1.4 (n)), and verify_signer_purpose
#                     for digitalSignature on the leaf of a dedicated signer
#   extendedKeyUsage  read in one place only, verify_signer_purpose, on the leaf of a dedicated signer, which must carry
#                     1.3.6.1.5.5.7.3.45 (TSL 10). On the mDL's own Document Signer it is recognised and deliberately
#                     not constrained: ISO2 12.3.6.3 lets that certificate sign the list whatever purpose its EKU
#                     names (M-11 section 1.2, D-M11-1 (a)). On an intermediate or the IACA it is recognised and, as
#                     in RFC 5280's path validation (section 6.1 has no EKU step), not constrained.
# They are the only ones certify-pki's IsoMdocProfiles (its reading of the ISO/IEC 18013-5:2021 Annex B profiles) and
# the recorded M-11e samples mark critical.
PROCESSED_EXTENSIONS = {ExtensionOID.BASIC_CONSTRAINTS: "basicConstraints", ExtensionOID.KEY_USAGE: "keyUsage",
                        ExtensionOID.EXTENDED_KEY_USAGE: "extendedKeyUsage"}
# COSE algorithm identifiers (RFC 9053 sections 2 and 3) and the hash each signs with.
ALGORITHMS = {-7: hashes.SHA256, -35: hashes.SHA384, -36: hashes.SHA512}
MEDIA_TYPE_JWT = "application/statuslist+jwt"

# BEGIN PROBLEM CODES (a JSON-compatible literal; ProblemCodeRegistryTest parses it and holds it to IndependentStatusListVerifier.PROBLEM_CODES, order included, because one .gaps sidecar serves both verifiers)
PROBLEM_CODES = {
    "statusList.mso": ["malformed"],
    "statusList.http": ["contentType"],
    "statusList.envelope": ["notTagged18", "cwtTag61", "mac0", "detachedPayload", "duplicateKey"],
    "statusList.typ": ["missing", "unprotected", "notText", "wrong"],
    "statusList.x5chain": ["missing", "unprotectedOnly", "carriesAnchor", "serialNumber"],
    "statusList.signature": ["invalid:multipaz", "invalid:authlete"],
    "statusList.chain": ["untrusted", "noAnchorSupplied"],
    "statusList.issuanceChain": ["differs"],
    "statusList.claims": ["subMismatch", "iatMissing", "iatFuture", "iatAfterExp", "expMissing", "expired",
                          "expAfterSigner", "ttlInvalid"],
    "statusList.list": ["missing", "bitsNotOne", "lstNotZlib", "idxOutOfRange", "statusMismatch:*"],
    "statusList.signerPurpose": ["ekuMissing", "kuMissing"]
}
# END PROBLEM CODES

CHECKS = list(PROBLEM_CODES)
# The checks that need the mdoc a sample carries, beside the token.
MDOC_CHECKS = ["statusList.mso", "statusList.issuanceChain", "statusList.signerPurpose"]


class Report:
    """One entry per check of the table: the problems it found, whether it ran, and why not when it did not."""

    def __init__(self):
        self.problems = {check: [] for check in CHECKS}
        self.ran = set()
        self.unchecked = {}
        self.notes = {}

    def done(self, check, note=""):
        self.ran.add(check)
        if note:
            self.notes[check] = note

    def skipped(self, check, note=""):
        """The check decided nothing: nothing to decide it on, or a walk only the Java harness makes. Printed SKIP - not
        PASS - and it does not change the exit status: a FAIL is a problem found, a SKIP is a check that did not run."""
        self.unchecked[check] = note or "not run"

    def failed(self, check, code, message=""):
        self.ran.add(check)
        self.problems[check].append((code, message))

    def failed_any(self):
        return any(self.problems[check] for check in CHECKS)

    def problem_codes(self, check):
        return [code for code, _ in self.problems[check]]


class TokenShape:
    """What a token's bytes say before any check decides anything, including the shape defects a check reports."""

    def __init__(self, body, tags, protected, unprotected, payload, signature):
        self.body = body
        self.tags = tags
        self.protected = protected
        self.unprotected = unprotected
        self.payload = payload
        self.signature = signature
        self.header = None
        self.unprotected_header = None
        self.claims = None
        self.x5chain = []

    def leaf(self):
        return x509.load_der_x509_certificate(self.x5chain[0])


def untag(value):
    """The tag stack a value carries and the value under it (RFC 8949 section 3.4): cbor2 nests CBORTag objects."""
    tags = []
    while isinstance(value, cbor2.CBORTag):
        tags.append(value.tag)
        value = value.value
    return tags, value


def tag_stack(body):
    """The tags the wire carries around the item, read from the first bytes (RFC 8949 section 3.4), and the offset of
    the item itself. `cbor2.loads` would hide the self-describe tag 55799, and a self-describe tag is a tag stack this
    check refuses, so the stack is read here rather than from a decoder's objects."""
    tags, index = [], 0
    while index < len(body):
        head = body[index]
        if head >> 5 != 6:
            break
        additional = head & 0x1f
        if additional < 24:
            tag, index = additional, index + 1
        elif additional == 24:
            tag, index = body[index + 1], index + 2
        elif additional == 25:
            tag, index = int.from_bytes(body[index + 1:index + 3], "big"), index + 3
        elif additional == 26:
            tag, index = int.from_bytes(body[index + 1:index + 5], "big"), index + 5
        elif additional == 27:
            tag, index = int.from_bytes(body[index + 1:index + 9], "big"), index + 9
        else:
            break  # an indefinite-length tag is not one CBOR allows (section 3.4)
        tags.append(tag)
    return tags, index


def read_token(body):
    """A Status List Token's parts, or the shape problems that leave nothing to check. Never raises."""
    shape = []
    if not isinstance(body, (bytes, bytearray)) or not body:
        return None, [("notTagged18", "the body is empty")]
    if body.lstrip()[:3] == b"eyJ" or body.lstrip()[:1] in (b"{", b"["):
        return None, [("notTagged18", "the body is a JWT, not a CWT: an mDoc's status list is a CWT (ISO2 12.3.6.3), "
                                      "and @owf/mdoc (Paradym, Credo) refuses a JWT with "
                                      "JwtNotSupportForStatusListError")]
    stream = io.BytesIO(bytes(body))
    try:
        token = cbor2.CBORDecoder(stream).decode()
    except Exception as e:  # noqa: BLE001 - a body that is not CBOR is one finding
        return None, [("notTagged18", f"the body is not CBOR: {e}")]
    if stream.tell() != len(body):
        return None, [("notTagged18", f"{len(body) - stream.tell()} byte(s) follow the token")]
    tags, _ = tag_stack(bytes(body))
    _, value = untag(token)
    if 61 in tags:
        shape.append(("cwtTag61", "the token carries the CWT tag 61; TSL 5.2: a Status List Token MUST NOT be tagged "
                                 "with the CWT tag"))
    if 17 in tags:
        shape.append(("mac0", "the token is a COSE_Mac0 (tag 17); an mDoc's Status List Token is signed"))
    if tags != [18] and not shape:  # 61 and 17 are their own codes, not also "not 18"
        shape.append(("notTagged18", f"the tag stack is {tags}, not exactly [18] (COSE_Sign1_Tagged, RFC 9052 4.2)"))
    if not isinstance(value, list) or len(value) != 4:
        if not any(code == "notTagged18" for code, _ in shape):
            shape.append(("notTagged18", f"the tagged value is not the four-element COSE_Sign1 array: "
                                        f"{type(value).__name__}"))
        return None, shape
    protected, unprotected, payload, signature = value
    if payload is None:
        shape.append(("detachedPayload", "the payload is detached; a Status List Token carries its claims"))
    record = TokenShape(body, tags, protected, unprotected, payload, signature)
    try:
        record.header = loads_whole(protected if isinstance(protected, (bytes, bytearray)) else b"", "protected header")
        record.unprotected_header = loads_whole(unprotected, "unprotected header") \
            if isinstance(unprotected, (bytes, bytearray)) else unprotected if unprotected is not None else {}
    except Exception as e:  # noqa: BLE001
        shape.append(("notTagged18", f"the protected or unprotected header is not one CBOR data item: {e}"))
        return record, shape
    if not isinstance(record.header, dict) or not isinstance(record.unprotected_header, dict):
        shape.append(("notTagged18", "the protected or unprotected header is not a map"))
        return record, shape
    for problem in header_problems(record.header, record.unprotected_header):
        shape.append(("notTagged18", problem))
    if payload is not None:
        try:
            record.claims = loads_whole(payload, "payload")
        except Exception as e:  # noqa: BLE001
            shape.append(("notTagged18", f"the payload is not one CBOR data item: {e}"))
            return record, shape
        if not isinstance(record.claims, dict):
            shape.append(("notTagged18", "the payload is not a map"))
    return record, shape


def loads_whole(data, what):
    """The one CBOR data item `data` carries, which must be all of it. `cbor2.loads` decodes the first item and ignores
    what follows, so an item appended after a header or the claims went unseen (M-11f review round 5). A protected header
    is `bstr .cbor header_map` (RFC 9052 section 3): one encoded data item (RFC 8610 3.8.4), not the sequence `.cborseq`
    describes; the payload is the CWT Claims Set, which RFC 8392 7.2 step 7 requires to be a valid CBOR map. The outer
    token is held to the same rule in `read_token`."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError(f"the {what} is not a bstr")
    stream = io.BytesIO(bytes(data))
    value = cbor2.CBORDecoder(stream).decode()
    if stream.tell() != len(data):
        raise ValueError(f"{len(data) - stream.tell()} byte(s) follow the {what}'s data item")
    return value


def crit_problems(header, unprotected):
    """RFC 9052 3.1's crit (2), [problem, ...]: "When present, the "crit" header parameter MUST be placed in the
    protected-header-parameters bucket. The array MUST have at least one value in it."; its values are labels
    (`label = int / tstr`, 1.5); "If the "crit" value list includes a label for which the header parameter is not in the
    protected-header-parameters bucket, this is a fatal error in processing the message"; and a header parameter it names
    must be processed, so a label outside PROCESSED_HEADER_LABELS is refused. pycose 1.1.0 checks none of this."""
    if 2 in unprotected:
        return ["crit (2) is in the unprotected header; RFC 9052 3.1: when present it MUST be placed in the "
                "protected-header-parameters bucket"]
    if 2 not in header:
        return []
    crit = header[2]
    if not isinstance(crit, list) or not crit:
        return [f"crit (2) is {crit!r}, not an array of at least one label (RFC 9052 3.1: \"The array MUST have at least "
                f"one value in it\")"]
    problems = []
    for label in crit:
        # is_label: True is an int equal to 1 to Python, so it would otherwise read as alg's label
        if not is_label(label):
            problems.append(f"crit (2) lists {label!r}, which is not a label (RFC 9052 1.5: int / tstr)")
        elif label not in header:
            problems.append(f"crit (2) lists {label!r}, which is not in the protected header: \"a fatal error in "
                            f"processing the message\" (RFC 9052 3.1)")
        elif label not in PROCESSED_HEADER_LABELS:
            problems.append(f"crit (2) lists {label!r}, a header parameter this tool does not process (it processes "
                            f"{sorted(PROCESSED_HEADER_LABELS)}); RFC 9052 3.1 requires a critical header parameter to "
                            f"be processed, so the message is refused")
    return problems


def is_label(value):
    """A COSE label (RFC 9052 1.5: `label = int / tstr`). A bool is not one, although Python makes True an int equal
    to 1, and neither is a float, although 16.0 finds the key 16 in a Python dict: either would read as a parameter the
    wire does not carry."""
    return isinstance(value, str) or (isinstance(value, int) and not isinstance(value, bool))


def header_problems(header, unprotected):
    """RFC 8392 7.2 step 4 over both header buckets, [problem, ...]: crit (crit_problems), then every label in either
    bucket, which must be one of PROCESSED_HEADER_LABELS, then the values of kid (4) and content type (3), the two
    understood parameters no other check reads. A label crit lists and crit_problems has refused is not reported twice."""
    problems = crit_problems(header, unprotected)
    crit = header.get(2) if 2 not in unprotected else None
    refused_by_crit = {label for label in crit if is_label(label) and label not in PROCESSED_HEADER_LABELS} \
        if isinstance(crit, list) else set()
    understood = ", ".join(f"{name} ({label})" for label, name in PROCESSED_HEADER_LABELS.items())
    for bucket, parameters in (("protected", header), ("unprotected", unprotected)):
        for label, value in parameters.items():
            if not is_label(label):
                problems.append(f"the {bucket} header has the key {label!r}, which is not a label (RFC 9052 1.5: int / "
                                f"tstr)")
            elif label in refused_by_crit:
                continue
            elif label not in PROCESSED_HEADER_LABELS:
                problems.append(f"the {bucket} header carries the parameter {label!r}, which this tool does not "
                                f"understand (it understands {understood}); RFC 8392 7.2 step 4 accepts a CWT only when "
                                f"its COSE header includes only parameters whose syntax and semantics are understood and "
                                f"supported, so the token is refused rather than the parameter ignored")
            elif label == 4 and not isinstance(value, (bytes, bytearray)):
                problems.append(f"kid (4) in the {bucket} header is {value!r}, not a bstr (RFC 9052 3's "
                                f"Generic_Headers); the key is the x5chain leaf's, and kid is read only as a hint")
            elif label == 3:
                problem = content_type_problem(value)
                if problem:
                    problems.append(f"content type (3) in the {bucket} header {problem}")
    return problems


def content_type_problem(value):
    """Why a content type (3) is not one this tool understands, or None. RFC 9052 3.1: an unsigned integer from the CoAP
    Content-Formats registry (0-65535, RFC 7252 12.3) or a text value of the form type-name/subtype-name (RFC 6838 4.2),
    parameters allowed, without leading or trailing whitespace. The CWT content type (61, application/cwt) marks a
    nested CWT (RFC 8392 7.2), which a Status List Token is not and this tool does not unwrap."""
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        return f"is {value!r}, not a uint or a tstr (RFC 9052 3.1)"
    if isinstance(value, int):
        if not 0 <= value <= 0xFFFF:
            return f"is {value}, not a CoAP Content-Format (an unsigned integer up to 65535, RFC 7252 12.3)"
        nested = value == 61
    else:
        if value != value.strip():
            return f"is {value!r}: leading and trailing whitespace is not permitted (RFC 9052 3.1)"
        if not MEDIA_TYPE_SYNTAX.fullmatch(value):
            return f"is {value!r}, not a media type of the form type-name/subtype-name (RFC 9052 3.1, RFC 6838 4.2)"
        nested = value.split(";", 1)[0].strip().lower() == "application/cwt"
    if nested:
        return (f"is {value!r}, the CWT content type: it marks a nested CWT (RFC 8392 7.2), which this tool does not "
                f"unwrap and a Status List Token, whose payload is its claims set (TSL 5.2), is not")
    return None


def verify_http(content_type, report):
    media_type = (content_type or "").split(";")[0].strip().lower()
    if media_type != MEDIA_TYPE:
        report.failed("statusList.http", "contentType", f"Content-Type {content_type!r} is not {MEDIA_TYPE} (TSL 8.2)")
    else:
        report.done("statusList.http", media_type)


def verify_envelope(shape, report):
    for code, message in shape:
        report.failed("statusList.envelope", code, message)
    report.done("statusList.envelope", "shape only: the duplicateKey walk is the Java harness's (Authlete keeps every "
                                        "pair of a map)")


def verify_typ(token, report):
    header, unprotected = token.header, token.unprotected_header
    if 16 in header:
        typ = header[16]
        if not isinstance(typ, str):
            report.failed("statusList.typ", "notText", f"the protected typ (16) is {typ!r}, not a text string")
        elif typ != TYP:
            report.failed("statusList.typ", "wrong", f"the protected typ (16) is {typ!r}, not {TYP!r} (TSL 5.2)")
        elif 16 in unprotected:
            report.failed("statusList.typ", "unprotected", "the typ (16) is also in the unprotected header (RFC 9052 3)")
        else:
            report.done("statusList.typ", typ)
    elif 16 in unprotected:
        report.failed("statusList.typ", "unprotected", "the typ (16) is in the unprotected header; TSL 5.2 requires "
                                                       "the protected one")
    else:
        report.failed("statusList.typ", "missing", "the protected header carries no typ (16); TSL 5.2 requires "
                                                   f"{TYP!r}")


def verify_x5chain(token, report):
    header, unprotected = token.header, token.unprotected_header
    if 33 not in header:
        if 33 in unprotected:
            report.failed("statusList.x5chain", "unprotectedOnly", "the x5chain (33) is in the unprotected header; "
                                                                   "ISO2 12.3.6.3 requires the protected one")
        else:
            report.failed("statusList.x5chain", "missing", "the protected header carries no x5chain (33)")
        return
    raw = header[33] if isinstance(header[33], list) else [header[33]]
    if 33 in unprotected:
        report.failed("statusList.x5chain", "unprotectedOnly", "the x5chain (33) is in both headers (RFC 9052 3)")
    if not raw:
        report.failed("statusList.x5chain", "missing", "the protected x5chain (33) is an empty array: a chain of no "
                                                       "certificate names no signer and no chain to trust (RFC "
                                                       "9360 2: the end-entity certificate first)")
        return
    certificates = []
    for der in raw:
        if not isinstance(der, (bytes, bytearray)) or not der:
            report.failed("statusList.x5chain", "serialNumber", f"{der!r} is not a certificate")
            return
        try:
            certificates.append(x509.load_der_x509_certificate(bytes(der)))
        except Exception as e:  # noqa: BLE001
            report.failed("statusList.x5chain", "serialNumber", f"a certificate of the x5chain does not parse: {e}")
            return
    for certificate in certificates:
        if certificate.subject == certificate.issuer:
            report.failed("statusList.x5chain", "carriesAnchor",
                          f"{certificate.subject.rfc4514_string()} is self-signed: the chain is stated without its "
                          f"anchors (ISO2 12.3.6.2, HAIP 6.1)")
        serial = certificate.serial_number
        if serial <= 0 or serial.bit_length() > 160:
            report.failed("statusList.x5chain", "serialNumber",
                          f"serial {serial} is not a positive integer of at most 20 octets (RFC 5280 4.1.2.2)")
    token.x5chain = [certificate.public_bytes(serialization.Encoding.DER) for certificate in certificates]
    report.done("statusList.x5chain", f"{len(certificates)} certificate(s), leaf "
                                      f"{certificates[0].subject.rfc4514_string()}")


def sig_structure(token):
    return cbor2.dumps(["Signature1", token.protected, b"", token.payload])


def verify_signature(token, report):
    if not token.x5chain:
        report.skipped("statusList.signature", "no readable x5chain names the key")
        return
    leaf = token.leaf()
    algorithm = token.header.get(1)
    # oracle 1: pycose, a COSE implementation that parses the wire bytes itself (so a tag stack or an unprotected
    # header this tool reads differently is pycose's to refuse)
    try:
        message = Sign1Message.decode(token.body)
        message.key = CoseKey.from_pem_public_key(
            leaf.public_key().public_bytes(serialization.Encoding.PEM,
                                           serialization.PublicFormat.SubjectPublicKeyInfo).decode())
        if not message.verify_signature():
            report.failed("statusList.signature", "invalid:multipaz", "pycose refuses the COSE_Sign1 signature")
    except Exception as e:  # noqa: BLE001 - a COSE message pycose cannot read is a signature it cannot accept
        report.failed("statusList.signature", "invalid:multipaz", f"pycose cannot verify the token: {e}")
    # oracle 2: the raw Sig_structure check over the leaf's public key, the verification Authlete performs
    hash_algorithm = ALGORITHMS.get(algorithm)
    if hash_algorithm is None:
        report.failed("statusList.signature", "invalid:authlete",
                      f"COSE algorithm {algorithm!r} is not one this tool verifies ({sorted(ALGORITHMS)})")
        return
    signature = token.signature or b""
    if len(signature) % 2 or not signature:
        report.failed("statusList.signature", "invalid:authlete", f"the signature is {len(signature)} bytes, not r || s")
        return
    half = len(signature) // 2
    der = encode_dss_signature(int.from_bytes(signature[:half], "big"), int.from_bytes(signature[half:], "big"))
    try:
        leaf.public_key().verify(der, sig_structure(token), ec.ECDSA(hash_algorithm()))
    except Exception as e:  # noqa: BLE001 - InvalidSignature, or a key the signature cannot be checked with
        report.failed("statusList.signature", "invalid:authlete", f"the signature does not verify with the leaf: {e}")
        return
    report.done("statusList.signature", f"{algorithm} over the leaf of the x5chain")


def issuer_problems(certificate, below):
    """RFC 5280 6.1.4 over a certificate that issues another one in the path: (k) basicConstraints with cA=TRUE,
    (n) keyUsage keyCertSign when the extension is present, (l)/(m) pathLenConstraint, counted in the non-self-issued
    intermediate certificates that follow it (`below`). [problem, ...]."""
    subject = certificate.subject.rfc4514_string()
    try:
        constraints = certificate.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        return [f"{subject} issues another certificate in the path but carries no basicConstraints; RFC 5280 6.1.4 (k) "
                f"requires cA=TRUE for every certificate that issues another"]
    if not constraints.ca:
        return [f"{subject} issues another certificate in the path but its basicConstraints is cA=FALSE; a certificate "
                f"that issues another must be a CA (RFC 5280 6.1.4 (k))"]
    problems = []
    try:
        usage = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        usage = None  # 6.1.4 (n) applies only when the extension is present
    if usage is not None and not usage.key_cert_sign:
        problems.append(f"{subject} is a CA whose keyUsage lacks keyCertSign; RFC 5280 6.1.4 (n) requires it for a "
                        f"certificate that signs another")
    if constraints.path_length is not None and below > constraints.path_length:
        problems.append(f"{subject} carries pathLenConstraint {constraints.path_length} but {below} intermediate "
                        f"certificate(s) follow it (RFC 5280 6.1.4 (l), (m); 4.2.1.9 defines what it counts)")
    return problems


# Why a critical extension this tool does not process is refused, by the certificate's position in the path.
CRITICAL_EXTENSION_RULES = {
    "the signer": "RFC 5280 4.2 and 6.1.5 (f) require a certificate-using system to reject it",
    "an intermediate": "RFC 5280 4.2 and 6.1.4 (o) require a certificate-using system to reject it",
    "the IACA": "this tool's trust-anchor policy (RFC 5937) enforces the IACA's basicConstraints, keyUsage, "
                "pathLenConstraint and validity as constraints, so a critical extension it cannot process is a "
                "constraint it cannot honour",
}


def unreadable_extensions(certificate):
    """Why a certificate's extensions cannot be read, or None. `cryptography` parses them on first use and raises
    (ValueError) for one whose value does not decode, so a certificate is checked here before anything reads them: an
    unchecked read raised out of the tool (M-11f review round 7)."""
    try:
        list(certificate.extensions)
    except Exception as e:  # noqa: BLE001 - an undecodable or a duplicated extension: none of them can be processed
        return str(e) or type(e).__name__
    return None


def critical_extension_problems(certificate, role):
    """RFC 5280 4.2: "A certificate-using system MUST reject the certificate if it encounters a critical extension it
    does not recognize or a critical extension that contains information that it cannot process" (6.1.4 (o) for an
    intermediate, 6.1.5 (f) for the signer). The IACA is held to it by this tool's trust-anchor policy (RFC 5937), which
    enforces its extensions as constraints. The certificate's extensions are readable (unreadable_extensions). [problem,
    ...]."""
    subject = certificate.subject.rfc4514_string()
    return [f"{subject} ({role}) carries the critical extension {extension.oid.dotted_string}, which this tool does not "
            f"process (it processes {', '.join(PROCESSED_EXTENSIONS.values())}); {CRITICAL_EXTENSION_RULES[role]}"
            for extension in certificate.extensions
            if extension.critical and extension.oid not in PROCESSED_EXTENSIONS]


def verify_chain(token, iaca, at, report):
    """The signer's chain to the IACA the mdoc trusts (ISO2 12.3.6.2): each certificate issued by the next, the top by
    the configured IACA, every certificate that issues another one in the path a CA (RFC 5280 6.1.4), every certificate
    valid at the evaluation time, readable extensions and no critical one this tool does not process."""
    if iaca is None:
        report.failed("statusList.chain", "noAnchorSupplied",
                      "no --iaca was given, so there is no trust point to judge the signer against (D16)")
        return
    if not token.x5chain:
        report.skipped("statusList.chain", "no readable x5chain")
        return
    certificates = [x509.load_der_x509_certificate(der) for der in token.x5chain]
    path = certificates + [iaca]
    roles = ["the signer"] + ["an intermediate"] * (len(certificates) - 1) + ["the IACA"]
    unreadable = [unreadable_extensions(certificate) for certificate in path]
    untrusted = []
    for index, certificate in enumerate(certificates):
        issuer = path[index + 1]
        try:
            certificate.verify_directly_issued_by(issuer)
        except Exception as e:  # noqa: BLE001 - a name or a signature that does not match
            untrusted.append(f"{certificate.subject.rfc4514_string()} is not issued by "
                             f"{issuer.subject.rfc4514_string()}: {e}")
        # the issuer signs a certificate in the path, so it must be one: `below` counts the intermediate certificates
        # between it and the leaf, which is what pathLenConstraint limits (RFC 5280 4.2.1.9). An issuer whose
        # extensions cannot be read is reported once, below, as a certificate that cannot be validated.
        if unreadable[index + 1] is None:
            untrusted.extend(issuer_problems(issuer, below=index))
    for certificate, role, reason in zip(path, roles, unreadable):
        if reason is not None:
            untrusted.append(f"{certificate.subject.rfc4514_string()} ({role}) has extensions that cannot be read "
                             f"({reason}), so neither its basicConstraints and keyUsage nor its critical extensions "
                             f"can be processed and the path cannot be validated (RFC 5280 4.2, 6.1)")
        else:
            untrusted.extend(critical_extension_problems(certificate, role))
        if not (certificate.not_valid_before_utc <= at <= certificate.not_valid_after_utc):
            # cryptography normalises the deprecated naive accessors to the new UTC ones; the checks read the new ones
            untrusted.append(f"{certificate.subject.rfc4514_string()} is not valid at {at.isoformat()} "
                             f"({certificate.not_valid_before_utc.isoformat()} to "
                             f"{certificate.not_valid_after_utc.isoformat()})")
    if untrusted:
        for message in untrusted:
            report.failed("statusList.chain", "untrusted", message)
    else:
        report.done("statusList.chain", f"issued by {iaca.subject.rfc4514_string()}")


def verify_issuance_chain(token, issuer_auth_chain, report, mdoc_given=False):
    if issuer_auth_chain is None:
        report.skipped("statusList.issuanceChain", "the --mdoc's IssuerAuth chain cannot be read (statusList.mso)"
                       if mdoc_given else "no --mdoc gives the IssuerAuth chain")
        return
    if not token.x5chain:
        report.skipped("statusList.issuanceChain", "no readable x5chain")
        return
    expected = [certificate.public_bytes(serialization.Encoding.DER) for certificate in issuer_auth_chain]
    if token.x5chain != expected:
        report.failed("statusList.issuanceChain", "differs",
                      "the list's x5chain is not the mDL's IssuerAuth x5chain certificate for certificate (Credo's "
                      f"receipt rule, mdocUtil.ts:76-115): list {describe(token.x5chain)}, "
                      f"mDL {describe(expected)}")
    else:
        report.done("statusList.issuanceChain", "equal to the IssuerAuth x5chain")


def verify_claims(token, uri, at, report):
    claims = token.claims or {}
    sub, exp, iat, ttl = claims.get(2), claims.get(4), claims.get(6), claims.get(65534)
    if not isinstance(sub, str) or not sub:
        report.failed("statusList.claims", "subMismatch", f"sub (2) {sub!r} is not a non-empty text string")
    elif uri is not None and sub != uri:
        report.failed("statusList.claims", "subMismatch",
                      f"sub (2) {sub!r} is not the uri the credential names {uri!r} (TSL 8.3 step 4a)")
    # iat and exp are NumericDates (RFC 8392 3.1.6, 3.1.4), so a finite float is one as much as an integer is, as for
    # nbf below (M-11f review round 7; the Java harness reads them as integers only, G50)
    if not numeric_date(iat):
        report.failed("statusList.claims", "iatMissing",
                      f"iat (6) {iat!r} is missing or not a NumericDate (RFC 8392 2: an integer or a floating-point "
                      f"number, without tag 1; a bool or a non-finite one is refused too)")
    else:
        if iat > at.timestamp() + IAT_FUTURE_ALLOWANCE:
            report.failed("statusList.claims", "iatFuture",
                          f"iat (6) {iat} is more than {IAT_FUTURE_ALLOWANCE} s ahead of {int(at.timestamp())} "
                          f"(Multipaz validateCwt's clock allowance)")
        if numeric_date(exp) and iat > exp:
            report.failed("statusList.claims", "iatAfterExp", f"iat (6) {iat} is after exp (4) {exp}")
    if 5 in claims:
        # nbf (RFC 8392 3.1.5, through RFC 7519 4.1.5: "the current date/time MUST be after or equal to the not-before
        # date/time"), which TSL 5.2 rule 3 and 8.3 step 3a bring in. The M-11b table has no nbf code, and one would
        # change the Java harness's table too (ProblemCodeRegistryTest), so both refusals are iatFuture: a list that is
        # not yet valid at the evaluation time, the same finding as an iat ahead of it.
        nbf = claims[5]
        if not numeric_date(nbf):
            report.failed("statusList.claims", "iatFuture",
                          f"nbf (5) {nbf!r} is not a NumericDate (RFC 8392 2 and 3.1.5: an integer or a floating-point "
                          f"number, without tag 1; a bool or a non-finite one is refused too), so the time the list "
                          f"is valid from cannot be read")
        elif nbf > at.timestamp() + IAT_FUTURE_ALLOWANCE:
            report.failed("statusList.claims", "iatFuture",
                          f"nbf (5) {nbf} is more than {IAT_FUTURE_ALLOWANCE} s ahead of {int(at.timestamp())}: the "
                          f"list is not yet valid (RFC 8392 3.1.5 through RFC 7519 4.1.5; the allowance is iat's)")
    if not numeric_date(exp):
        report.failed("statusList.claims", "expMissing",
                      f"exp (4) {exp!r} is missing or not a NumericDate (RFC 8392 2); ISO2 12.3.6.3 makes an mDoc's "
                      f"list carry it")
    elif exp <= at.timestamp():
        report.failed("statusList.claims", "expired",
                      f"exp (4) {exp} is not after the evaluation time {int(at.timestamp())} "
                      f"(RFC 8392 3.1.4 through RFC 7519 4.1.4: the time MUST be before exp)")
    if ttl is not None and (not isinstance(ttl, int) or isinstance(ttl, bool) or ttl <= 0):
        report.failed("statusList.claims", "ttlInvalid", f"ttl (65534) {ttl!r} is not a positive integer")
    if token.x5chain:
        not_after = token.leaf().not_valid_after_utc
        if numeric_date(exp) and exp > not_after.timestamp():
            report.failed("statusList.claims", "expAfterSigner",
                          f"exp (4) {exp} is after the signer's notAfter {int(not_after.timestamp())}: no verifier's "
                          f"path reaches it (ISO2 12.3.6.3)")
    if not report.problems["statusList.claims"]:
        report.done("statusList.claims", f"sub {sub}, iat {iat}, exp {exp}, ttl {ttl}")


def numeric_date(value):
    """A NumericDate as RFC 8392 section 2 defines it: an integer or a floating-point number (the claim table of 3.1), with
    tag 1 omitted (a tag 1 decodes to a datetime here, which is neither). A bool is not one although Python makes it an
    int, and this tool refuses a non-finite one: NaN compares false with every time, so it would pass. A negative value
    is a valid NumericDate (RFC 8392 section 2 takes the CBOR numeric-date form, which RFC 7049 section 2.4.1 allows to be
    negative): it is a time before the epoch, so long past (M-11f review round 6)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    if isinstance(value, float) and not math.isfinite(value):
        return False
    return True


def verify_list(token, uri, idx, expected_status, report):
    if idx is None:
        report.skipped("statusList.list", "no status reference names an index: the credential's status.status_list "
                                           "is unreadable or absent (statusList.mso says which), and no --idx was "
                                           "given")
        return
    claims = token.claims or {}
    status_list = claims.get(65533)
    if not isinstance(status_list, dict):
        report.failed("statusList.list", "missing",
                      f"claim 65533 (status_list) {status_list!r} is missing or not a map (TSL 4.3)")
        return
    bits = status_list.get("bits")
    # `type(bits) is int` and not `isinstance`: TSL 4.3 makes `bits` an integer, and True (bool) and 1.0 are not one
    if type(bits) is not int or bits != 1:
        report.failed("statusList.list", "bitsNotOne",
                      f"bits {bits!r} is not 1 (TSL 4.3 makes it an integer, so not True or 1.0 either; ISO2 "
                      f"12.3.6.5)")
        return
    lst = status_list.get("lst")
    if not isinstance(lst, (bytes, bytearray)) or not lst:
        report.failed("statusList.list", "lstNotZlib", f"lst {lst!r} is not a bstr")
        return
    try:
        raw = zlib.decompress(bytes(lst))
    except Exception as e:  # noqa: BLE001 - zlib.error, and raw DEFLATE without the wrapper
        report.failed("statusList.list", "lstNotZlib", f"lst does not inflate as a zlib stream (RFC 1950): {e}")
        return
    capacity = len(raw) * 8 // bits
    if not 0 <= idx < capacity:
        report.failed("statusList.list", "idxOutOfRange",
                      f"idx {idx} is outside the {capacity} statuses the list carries (TSL 8.3 step 6)")
        return
    status = (raw[idx // 8] >> (idx % 8)) & 1  # bits=1, least significant bit first (TSL 4.1)
    if status != expected_status:
        report.failed("statusList.list", f"statusMismatch:{status}",
                      f"the status at {idx} is {status}, expected {expected_status}")
        return
    report.done("statusList.list", f"{capacity} statuses, status {status} at {idx}")


def verify_signer_purpose(token, issuer_auth_chain, report, mdoc_given=False):
    """Credo's `assertStatusListSignerKeyPurpose` (1.4-25): a list key that is not the credential's own key needs the
    status-signing EKU and digitalSignature; a list signed by the mDL's Document Signer needs neither."""
    if issuer_auth_chain is None:
        report.skipped("statusList.signerPurpose", "the --mdoc's IssuerAuth chain cannot be read (statusList.mso)"
                       if mdoc_given else "no --mdoc to compare the signer with")
        return
    if not token.x5chain or not issuer_auth_chain:
        report.skipped("statusList.signerPurpose", "no readable x5chain")
        return
    leaf = token.leaf()
    credential_leaf = issuer_auth_chain[0]
    if leaf.public_key().public_numbers() == credential_leaf.public_key().public_numbers():
        report.done("statusList.signerPurpose", "the list is signed by the mDL's own Document Signer")
        return
    reason = unreadable_extensions(leaf)
    if reason is not None:
        # statusList.chain reports the certificate as untrusted; here neither purpose can be established
        message = (f"the signer's extensions cannot be read ({reason}), so neither its keyUsage nor its extended key "
                   f"usage can be established")
        report.failed("statusList.signerPurpose", "kuMissing", message)
        report.failed("statusList.signerPurpose", "ekuMissing", message)
        return
    try:
        usage = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        report.failed("statusList.signerPurpose", "kuMissing", "the signer has no key usage extension")
    else:
        if not usage.digital_signature:
            report.failed("statusList.signerPurpose", "kuMissing", "the signer's key usage lacks digitalSignature")
    try:
        eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        report.failed("statusList.signerPurpose", "ekuMissing",
                      "the signer has no extended key usage; TSL 10 delegates list signing with "
                      f"{EKU_STATUS_SIGNING.dotted_string}")
    else:
        if EKU_STATUS_SIGNING not in eku:
            report.failed("statusList.signerPurpose", "ekuMissing",
                          f"the signer's extended key usage does not carry {EKU_STATUS_SIGNING.dotted_string}")
    if not report.problems["statusList.signerPurpose"]:
        report.done("statusList.signerPurpose", "the signer is delegated the status-signing purpose")


# ---- the mdoc a sample carries (IssuerSigned, or a draft-13 Document) ----------------------------------------------

def mdoc_issuer_signed(blob):
    value = cbor2.loads(blob)
    if isinstance(value, dict) and "issuerSigned" in value:
        value = value["issuerSigned"]  # the draft-13 Document wrapper
    if not isinstance(value, dict) or "issuerAuth" not in value:
        raise ValueError("the credential is neither an IssuerSigned nor a Document carrying one")
    return value


def mdoc_issuer_auth(issuer_signed):
    """(x5chain as certificates, MSO map) of an IssuerSigned, read without verifying it: M-01 owns that."""
    tags, auth = untag(issuer_signed["issuerAuth"])
    if not isinstance(auth, list) or len(auth) != 4:
        raise ValueError(f"issuerAuth is not a COSE_Sign1 array (tag stack {tags})")
    protected, unprotected, payload, _ = auth
    header = cbor2.loads(protected)
    unprotected_header = cbor2.loads(unprotected) if isinstance(unprotected, (bytes, bytearray)) \
        else unprotected if unprotected is not None else {}
    raw = header.get(33, unprotected_header.get(33))
    if raw is None:
        raise ValueError("issuerAuth carries no x5chain (33)")
    chain = raw if isinstance(raw, list) else [raw]
    certificates = [x509.load_der_x509_certificate(bytes(cert)) for cert in chain]
    tags, payload = untag(cbor2.loads(payload))
    if isinstance(payload, (bytes, bytearray)):
        payload = cbor2.loads(bytes(payload))  # tag 24: the embedded CBOR of the MSO
    if not isinstance(payload, dict):
        raise ValueError("the IssuerAuth payload is not the MSO map")
    return certificates, payload


def mso_status_reference(mso):
    """(reference, problem): ISO2 12.3.6's `Status = {? status_list, ? identifier_list, * tstr => RFU}`."""
    status = mso.get("status")
    if status is None:
        return None, None
    if not isinstance(status, dict):
        return None, f"the MSO's status is not a map: {status!r}"
    if "status_list" not in status:
        return None, None  # an IdentifierList only, or no status at all: valid and absent for a Token Status List
    entry = status["status_list"]
    if not isinstance(entry, dict):
        return None, f"status.status_list is not a map: {entry!r}"
    uri, idx = entry.get("uri"), entry.get("idx")
    if not isinstance(uri, str) or not uri.strip():
        return None, f"status.status_list.uri {uri!r} is not a non-blank text string"
    if not isinstance(idx, int) or isinstance(idx, bool) or idx < 0:
        return None, f"status.status_list.idx {idx!r} is not an unsigned integer"
    return {"uri": uri, "idx": idx}, None


def read_mdoc(blob, uri, idx, report):
    """(IssuerAuth chain, status reference) of a sample, or (None, None) when the MSO has none; the mso check is filled
    here so the token checks can use what it read."""
    try:
        chain, mso = mdoc_issuer_auth(mdoc_issuer_signed(blob))
    except Exception as e:  # noqa: BLE001 - one finding whatever the decoder's exception is
        # M-01 decides whether the credential is valid, but a credential this run was handed and cannot read leaves the
        # status reference unestablished: a FAIL, because a SKIP here would let the CLI exit 0 for a list it never tied
        # to the mDL it belongs to
        report.failed("statusList.mso", "malformed",
                      f"the credential's IssuerAuth or MSO cannot be read ({e}), so nothing establishes the status "
                      f"reference this list is checked against")
        return None, None
    reference, problem = mso_status_reference(mso)
    if problem:
        report.failed("statusList.mso", "malformed", problem)
        return chain, None
    if reference is None:
        # valid for the credential (no status, or an IdentifierList only), but this run was handed a list to check
        # against it: a credential that names no status_list cannot establish the reference, and a SKIP here would
        # let the CLI exit 0 for a list that is not its list (M-11f review round 3). The Java harness's sample-side
        # mso check, which has no list in hand, keeps treating an absent reference as valid.
        report.failed("statusList.mso", "malformed",
                      "the credential's MSO names no status.status_list, so it names no list and no index: the list "
                      "supplied is not this credential's list")
        return chain, None
    if uri is not None and reference["uri"] != uri:
        report.failed("statusList.mso", "malformed",
                      f"the MSO names {reference['uri']!r}, but --uri is {uri!r}")
    if idx is not None and reference["idx"] != idx:
        report.failed("statusList.mso", "malformed", f"the MSO names idx {reference['idx']}, but --idx is {idx}")
    if not report.problems["statusList.mso"]:
        report.done("statusList.mso", f"{reference['uri']} #{reference['idx']}")
    return chain, reference


def _bytes(source):
    """The bytes of a path or of an open file (the command line hands argparse file objects)."""
    return source.read_bytes() if hasattr(source, "read_bytes") else source.read()


def describe(chain):
    described = []
    for der in chain:
        try:
            described.append(x509.load_der_x509_certificate(der).subject.rfc4514_string())
        except Exception:  # noqa: BLE001
            described.append(f"<{len(der)} bytes that do not parse>")
    return "[" + ", ".join(described) + "]"


def verify(body, content_type, uri=None, idx=None, iaca_pem=None, mdoc=None, expected_status=0, at=None):
    """Every check of the table over one list (and, with `mdoc`, the credential that points at it). Returns the Report.

    `at` is the evaluation time, `datetime.now(timezone.utc)` when absent: the Java harness evaluates at its own clock,
    so a sample recorded earlier may be past its `exp` on a later run (TSL 8.2: exp and ttl are authoritative)."""
    at = at or datetime.now(timezone.utc)
    report = Report()
    iaca = x509.load_pem_x509_certificate(_bytes(iaca_pem)) if iaca_pem is not None else None
    issuer_auth_chain = None
    if mdoc is not None:
        issuer_auth_chain, reference = read_mdoc(_bytes(mdoc), uri, idx, report)
        if reference is not None:
            uri = reference["uri"] if uri is None else uri
            idx = reference["idx"] if idx is None else idx
        # with an --mdoc the index comes from the credential; when it cannot be read it stays unset and
        # statusList.list is skipped rather than judged at a defaulted 0 (read_mdoc has already failed the run)
    else:
        for check in MDOC_CHECKS:
            report.skipped(check, "no --mdoc was given")
        if idx is None:
            idx = 0  # no --mdoc and no --idx: nothing supplied a reference, so index 0 is the one this run assumed
    verify_http(content_type, report)
    token, shape = read_token(body)
    if token is None:
        for code, message in shape:
            report.failed("statusList.envelope", code, message)
        for check in CHECKS:
            if check not in report.ran and check not in report.unchecked:
                report.skipped(check, "the token does not parse")
        return report
    verify_envelope(shape, report)
    if shape:
        # a body that is not a COSE_Sign1 of a Status List Token leaves nothing below it to check (the Java harness
        # reports the other token checks notRun for the same reason)
        for check in CHECKS:
            if check not in report.ran and check not in report.unchecked:
                report.skipped(check, "the envelope is defective")
        return report
    verify_typ(token, report)
    verify_x5chain(token, report)
    verify_signature(token, report)
    verify_chain(token, iaca, at, report)
    verify_issuance_chain(token, issuer_auth_chain, report, mdoc is not None)
    verify_claims(token, uri, at, report)
    verify_list(token, uri, idx, expected_status, report)
    verify_signer_purpose(token, issuer_auth_chain, report, mdoc is not None)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(prog="verify_status_list.py",
                                     description="Verify a Status List Token in CWT form (draft-ietf-oauth-status-list-21 "
                                                 "section 5.2, ISO/IEC 18013-5 second edition 12.3.6.3) against the "
                                                 "credential that points at it.")
    parser.add_argument("--list", type=argparse.FileType("rb"), required=True,
                        help="the list body exactly as the endpoint served it (a sample's .statuslist.cwt)")
    parser.add_argument("--content-type", help="the Content-Type it was served with (a sample's .statuslist.ct)")
    parser.add_argument("--uri", help="the status_list.uri the credential carries (checked against --mdoc when both)")
    parser.add_argument("--idx", type=int, help="the status_list.idx the credential carries")
    parser.add_argument("--iaca", type=argparse.FileType("rb"),
                        help="the IACA the mdoc trusts (PEM): without it statusList.chain is noAnchorSupplied")
    parser.add_argument("--mdoc", type=argparse.FileType("rb"),
                        help="the credential the list belongs to (a sample's .mdoc): gives the IssuerAuth x5chain and "
                             "the MSO's status.status_list")
    parser.add_argument("--expect-status", type=int, choices=(0, 1), default=0,
                        help="the status the list must report at idx: 0 VALID (default) or 1 INVALID for a revoked "
                             "sample (ISO2 12.3.6.1)")
    parser.add_argument("--at", help="the evaluation time as ISO 8601 or epoch seconds (default: now)")
    args = parser.parse_args(argv)
    at = None
    if args.at:
        try:
            at = datetime.fromtimestamp(float(args.at), timezone.utc)
        except ValueError:
            at = datetime.fromisoformat(args.at.replace("Z", "+00:00"))
            at = at if at.tzinfo else at.replace(tzinfo=timezone.utc)
    report = verify(args.list.read(), args.content_type, args.uri, args.idx, args.iaca, args.mdoc,
                    args.expect_status, at)
    failed = 0
    for check in CHECKS:
        problems = report.problems[check]
        if problems:
            failed += len(problems)
            for code, message in problems:
                print(f"FAIL {check}:{code}: {message}")
        elif check in report.ran:
            print(f"PASS {check}" + (f": {report.notes[check]}" if report.notes.get(check) else ""))
        else:
            print(f"SKIP {check}" + (f": {report.unchecked[check]}" if report.unchecked.get(check) else ""))
    print(f"{len(CHECKS)} checks, {failed} problem(s)")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
