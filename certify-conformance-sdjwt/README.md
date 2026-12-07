# certify-conformance-sdjwt

The cross-module SD-JWT VC conformance run of **N-02a**
([`docs/design/21-national-id-and-trust-samples.md`](../../docs/design/21-national-id-and-trust-samples.md), gap **G50**).
It knows nothing about how a credential is written: it reads the `dc+sd-jwt` and `vc+sd-jwt` samples the service's tests
record and verifies each one with [`certify-testkit-sdjwt`](../certify-testkit-sdjwt/README.md) — Multipaz for the compact
serialization, the issuer JWS and the disclosure processing (`SdJwt.verify` given the `x5c` leaf key), the KB-JWT's
signature under the holder key `cnf` binds (`JsonWebSignature.verify`; every product sample binds a `did:jwk`
`cnf.kid` today, so Multipaz's `SdJwtKb.verify`, which needs `cnf.jwk`, runs on the testkit's fixtures only until
N-03), JDK PKIX for the chain to the anchor and the leaf's profile.

**Test-only.** Never published (`maven.deploy.skip`, `skipPublishing`), and it must never appear on the runtime
classpath of `certify-service`.

## Samples it verifies

| Sample (`<module>/<TestClass>-<surface>`) | Written by |
| --- | --- |
| `certify-service/IssuanceGoldenTest-legacy` | `POST /issuance/credential`, keymanager signing, `typ dc+sd-jwt` |
| `certify-service/IssuanceGoldenTest-oid4vci` | `POST /oid4vci/credential`, keymanager signing, `typ dc+sd-jwt` |
| `certify-service/IssuanceGoldenCoreTest-legacy`, `-oid4vci` | the same two paths with the compatibility path served by the core (`IssuanceGoldenCoreTest` inherits the golden tests) |
| `certify-service/D13GoldenReplayTest-d13` | the draft-13 surface: `typ vc+sd-jwt`, 0.14.0 wire compatibility (decision log 2026-09-19) |
| `certify-service/PkiSdJwtIssuanceTest-x509file` | the `x509-file` dev CA: an anchor-free `x5c` to a configured CA the sample hands over as `.anchor.pem` |

Each sample is `<name>.sdjwt` (the compact serialization exactly as received) plus `<name>.holder.jwk` (the holder
**public** key the issuance proof carried), `<name>.kb.sdjwt` (the holder's presentation: the credential with every
disclosure and a `kb+jwt` the producing test signed in memory with the holder key it generated, whose private half is
never written) with `<name>.kb.json` (the `nonce` and `aud` it answers), `<name>.clock` (the instant the producer
received the credential: the sample is verified at that time), `<name>.typ` (the `typ` that surface declares),
`<name>.gaps` and, when the deployment has a trust anchor, `<name>.anchor.pem`. A `.kb.sdjwt` ends in `.sdjwt` but is
never read as a sample of its own.

Declared gaps, per the N-02a specification:

| Sample | Declared gaps | Why |
| --- | --- | --- |
| the five keymanager samples (`IssuanceGoldenTest-*`, `IssuanceGoldenCoreTest-*`, `D13GoldenReplayTest-d13`) | `x5c.anchor:noAnchorSupplied`, `x5c.leafProfile:isCa`, `x5c.leafProfile:keyCertSign`, `x5c.san:noSan`, `cnf:kidOnly`, `sdjwt.kb:noCnfJwk` | the `x5c` is the master-signed leaf alone and no trust anchor exists to hand over (G13); that leaf is itself a CA (CA:TRUE pathlen 1, keyCertSign); it names the deployment only in its subject CN, which never covers `iss`; the formatter binds the holder as `cnf.kid` (F3), so the presentation cannot be verified the standard way |
| `PkiSdJwtIssuanceTest-x509file` | `x5c.san:noSan`, `cnf:kidOnly`, `sdjwt.kb:noCnfJwk`, `sdjwt.multipaz:validateSkipped` | the chain to the dev CA passes with the sample's anchor and the leaf is an end entity; the dev signer carries no SAN until N-03/N-04 issue a SAN-bearing one; the holder binding is the same `cnf.kid`; the leaf encodes cA FALSE as an empty basicConstraints SEQUENCE, which Multipaz 0.102.0 cannot read, so `validateVc`'s second opinion does not run |

N-03 and N-04 close them and delete the lines; a closed gap that stays declared fails the gate. Every sample's
`cnf.kid` is a `did:jwk` and its `cnf` has no `jwk` member, so the presentation's signature is checked under the key the
kid encodes; a `cnf` from which no holder key can be resolved reports `sdjwt.kb:signatureUnchecked`, and a `cnf.jwk` that
is no JWK reports `cnf:jwkMalformed` (its kid is never consulted). Neither, nor `sdjwt.kb:noPresentation`,
`sdjwt.kb:notPresentation`, a signature that does not verify (`sdjwt.signature:invalid`, `sdjwt.kb:signatureInvalid`),
a presentation of other bytes (`sdjwt.kb:notThisCredential`, `sdjwt.kb:sdHashMismatch`), a credential bound to another
key (`cnf:notTheHolderKey`), a `cnf` that represents more than one key (`cnf:keysDisagree`, `cnf:multipleMethods`),
a private key (`cnf:privateKey`), an `x5c` certificate the next one did not issue (`x5c.anchor:issuerNameMismatch`,
`x5c.anchor:issuerSignatureInvalid`), an `_sd_alg` below the top level (`sdjwt.disclosures:nestedSdAlg`), a disclosed
clear claim (`sdjwt.disclosures:notDisclosable`, reported beside its clear copy too, review round 6, and at every
reference to its digest, review round 7), an `iss` the
leaf does not bind (`x5c.san:issMismatch`), a `crit` header the verifier cannot process (`sdjwt.signature:crit`,
`sdjwt.kb:crit`, RFC 7515 4.1.11) or a JWS part that is no unpadded base64url (`sdjwt.signature:notBase64url`,
`sdjwt.kb:notBase64url`, RFC 7515 5.2; both review round 9), a JWS header or payload that is no strict UTF-8 JSON
object (`sdjwt.signature:notJson`, `sdjwt.kb:notJson`, RFC 7515 5.2 step 3 and RFC 7519 7.2 step 10), a Disclosure that
is no array of a string salt, a string claim name and a value (`sdjwt.disclosures:notDisclosure`,
`sdjwt.disclosures:saltNotString`, `sdjwt.disclosures:nameNotString`, RFC 9901 7.1 step 3.c.ii.1) or an `aud` that does
not name the verifier (`sdjwt.validity:audMismatch`, RFC 7519 4.1.3; all review round 10), may be declared by any
sidecar: these are the twenty-seven codes of `IndependentSdJwtVerifier.NEVER_DECLARABLE`. The keymanager samples' `x5c.anchor:noAnchorSupplied` stands for the trust
decision alone: without an anchor the verifier still runs JDK PKIX over every `x5c` certificate, the topmost under a
provisional anchor (review round 6), and those samples' single leaf passes it, so their declared gaps are unchanged. The
`flipped-signature` mutation still reports `sdjwt.signature:invalid`: it is held to that `.expect` code, never declared.
The mutations are held to their `.expect` code only: each carries no presentation, so it also reports the never-declarable
`sdjwt.kb:noPresentation`, which its copied `.gaps` could never accept.

## Run it after the tests that write the samples

The parent POM lists this module after `certify-service`, so a reactor build runs the producing tests first:

```bash
mvn -B -ntp -pl certify-service,certify-testkit-sdjwt,certify-conformance-sdjwt -am test \
    -Dtest='IssuanceGolden*,D13GoldenReplayTest,PkiSdJwtIssuanceTest,SdJwt*ConformanceTest,SdJwtMutationsTest' \
    -Dsurefire.failIfNoSpecifiedTests=false
```

Surefire passes the reactor's start (`maven.build.timestamp`) as `sdjwt.samples.buildStart`. A sample older than that was
not written by this build: with `CI` set it fails the run, locally it is reported and skipped. So
`mvn -pl certify-conformance-sdjwt test` on its own verifies nothing (a skipped test with a message), and with `CI` set it
fails.

## What it asserts

- every current sample, verified as received, reports exactly the problem codes its `.gaps` sidecar declares: a reported
  `<check>:<code>` the sidecar does not list fails, a listed one no longer reported fails with "gap no longer present,
  remove ... from <sample>.gaps", and a skipped check fails. Every check runs on every sample, at the sample's `.clock`
  and with its presentation, and the report must carry all sixteen in order;
- with `CI` set: exactly the samples in `EXPECTED_SAMPLES`, all written after the build started;
- `SdJwtMutationsTest` writes eight mutations of recorded samples to `target/sdjwt-mutations/`, each with the `.expect`
  file that names the problem it must fail on, and proves each one fails there. Because the issuer's private keys are not
  available here, a mutation that changes the header or the payload also breaks the signature; the expected code is still
  asserted, and a mutation exists only to prove a check can fail. A mutation carries no presentation (the holder signed
  the bytes it presented, which a mutation changes), so `sdjwt.kb:noPresentation` is reported beside the expected code.
  The Python verifier of N-02b reads the same directory, with the base sample's `.holder.jwk`, `.clock`, `.typ`, `.gaps`
  and `.anchor.pem` copied beside each mutation; every file of a mutation is deleted before it is written again, so a
  rerun writes the same set and the same bytes.

| Mutation | Fails on |
| --- | --- |
| `flipped-signature` (one bit of the issuer signature) | `sdjwt.signature:invalid` |
| `dropped-sd-digest` (one `_sd` entry removed) | `sdjwt.disclosures:orphan` |
| `extra-disclosure` (a disclosure no `_sd` addresses) | `sdjwt.disclosures:orphan` |
| `typ-vc-sd-jwt-on-oid4vci` | `sdjwt.header.typ:wrong` |
| `alg-none` | `sdjwt.header.alg:notAllowed` |
| `self-signed-leaf` (the anchor in the leaf position) | `x5c.noSelfSigned:selfSigned:0` |
| `anchor-in-x5c` (the anchor after the leaf) | `x5c.noSelfSigned:selfSigned:1` |
| `unrelated-issuer-in-x5c` (a keymanager sample, no anchor: its leaf followed by the x509-file leaf, which did not issue it; review round 5) | `x5c.anchor:issuerNameMismatch` |
