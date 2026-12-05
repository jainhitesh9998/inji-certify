# certify-conformance-sdjwt

The cross-module SD-JWT VC conformance run of **N-02a**
([`docs/design/21-national-id-and-trust-samples.md`](../../docs/design/21-national-id-and-trust-samples.md), gap **G50**).
It knows nothing about how a credential is written: it reads the `dc+sd-jwt` and `vc+sd-jwt` samples the service's tests
record and verifies each one with [`certify-testkit-sdjwt`](../certify-testkit-sdjwt/README.md) — Multipaz for the compact
serialization, the disclosure digests, the issuer JWS and the key-binding JWT, JDK PKIX for the chain to the anchor.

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

Each sample is `<name>.sdjwt` (the compact serialization exactly as received) plus `<name>.holder.jwk` (the holder key the
issuance proof carried), `<name>.typ` (the `typ` that surface declares), `<name>.gaps` and, when the deployment has a
trust anchor, `<name>.anchor.pem`.

Declared gaps, per the N-02a specification:

| Sample | Declared gaps | Why |
| --- | --- | --- |
| the four keymanager samples | `x5c.anchor:noAnchorSupplied`, `x5c.san:issMismatch`, `cnf:notJwk` | the `x5c` is the master-signed leaf alone and no trust anchor exists to hand over (G13); its subject names the deployment's common name instead of a SAN; the formatter binds the holder as `cnf.kid` (F17) |
| `PkiSdJwtIssuanceTest-x509file` | `cnf:notJwk` | the chain to the dev CA passes with the sample's anchor; the holder binding is the same `cnf.kid` |

N-03 closes all three and deletes the lines.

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
  remove ... from <sample>.gaps", and a skipped check fails. Every check runs on every sample, and the report must carry
  all fourteen in order;
- with `CI` set: exactly the samples in `EXPECTED_SAMPLES`, all written after the build started;
- `SdJwtMutationsTest` writes seven mutations of recorded samples to `target/sdjwt-mutations/`, each with the `.expect`
  file that names the problem it must fail on, and proves each one fails there. Because the issuer's private keys are not
  available here, a mutation that changes the header or the payload also breaks the signature; the expected code is still
  asserted, and a mutation exists only to prove a check can fail. The Python verifier of N-02b reads the same directory,
  with the base sample's `.holder.jwk`, `.typ` and `.gaps` copied beside each mutation.

| Mutation | Fails on |
| --- | --- |
| `flipped-signature` (one bit of the issuer signature) | `sdjwt.signature:invalid` |
| `dropped-sd-digest` (one `_sd` entry removed) | `sdjwt.disclosures:orphan` |
| `extra-disclosure` (a disclosure no `_sd` addresses) | `sdjwt.disclosures:orphan` |
| `typ-vc-sd-jwt-on-oid4vci` | `sdjwt.header.typ:wrong` |
| `alg-none` | `sdjwt.header.alg:notAllowed` |
| `self-signed-leaf` (the anchor in the leaf position) | `x5c.noSelfSigned:selfSigned:0` |
| `anchor-in-x5c` (the anchor after the leaf) | `x5c.noSelfSigned:selfSigned:1` |
