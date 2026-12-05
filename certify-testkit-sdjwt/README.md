# certify-testkit-sdjwt

The independent SD-JWT VC verifier the `dc+sd-jwt` / `vc+sd-jwt` tests lean on (work package **N-02a** in
[`docs/design/21-national-id-and-trust-samples.md`](../../docs/design/21-national-id-and-trust-samples.md), gap **G50**).
Certify's formatter tests can only prove the writer agrees with itself; this module proves the bytes are readable by
software Certify does not maintain.

**Test-only.** Nothing in production depends on it and it is never published (`maven.deploy.skip`,
`central-publishing-maven-plugin` `skipPublishing`). `certify-conformance-sdjwt` consumes it with `<scope>test</scope>`,
so its Kotlin dependencies cannot reach a deployed artifact — and `docs/design/tools/check-runtime-classpath.sh` fails
the build if `certify-service`'s runtime classpath ever moves.

## What verifies what

| Stack | Used for |
| --- | --- |
| [OpenWallet Foundation Multipaz](https://github.com/openwallet-foundation/multipaz) `org.multipaz:multipaz-jvm` **0.102.0** (pinned) | `SdJwt.fromCompactSerialization`, the disclosure digests (`Disclosure.calculateDigest`), the issuer JWS (`JsonWebSignature.verify`), the presented KB-JWT (`SdJwtKb.verify`), the `x5c` model and `Crypto.digest` |
| JDK PKIX + `java.security.cert` | the chain to the supplied anchor, the SANs, the compact-JSON reading of the header and payload |
| `certify-testkit-mdoc` | `VerificationReport` and `AcceptedGaps`: one report shape and one `.gaps` sidecar format for both format gates, so a sample's sidecar is read by the same code whichever format wrote it |

**What may not be an oracle.** Authlete `sd-jwt` *builds* the issuer's SD-JWTs (finding F17), so it can never verify them,
and Nimbus is the issuer's own JWS library. Multipaz is the only SD-JWT implementation on this classpath. Nimbus appears
only on the *holder* side of the KB-JWT round trip (`IndependentSdJwtVerifier.present`), where a test signs a wallet
presentation — never on the verifying side.

`IndependentSdJwtVerifier.verify(String credential, JWK holder, Optional<X509Certificate> anchor, Instant at, Options)`
takes the credential as a wallet received it (`<jws>~<disclosure>...~`, or a presentation whose last segment is a
KB-JWT) and returns a `VerificationReport` of named checks, each `PASS`, `FAIL` or `SKIPPED`. A failed check carries
**every** problem it found, each under a stable problem code (`List<VerificationReport.Problem>`);
`IndependentSdJwtVerifier.PROBLEM_CODES` is the whole table, and a code ending in `:*` takes a parameter
(`selfSigned:0`, `pkix:INVALID_SIGNATURE`). A check reports `error` when it throws unexpectedly and `notRun` when the
text cannot be split into an issuer JWS and disclosures; neither can be an accepted gap.

A defect never cascades: any rule can fail on its own, and each one keeps its own code. Reading the header and the
payload off the wire is base64url and JSON only, so a header a test mutates (`alg: none`, a dropped `typ`) still lets
every other check run and report what it finds.

| Check | Rule | Problem codes |
| --- | --- | --- |
| `sdjwt.compact` | the compact serialization: a JWS first, a trailing `~`, no empty segment; then Multipaz `SdJwt.fromCompactSerialization` reads the same bytes | `notCompact`, `noTrailingTilde`, `emptyDisclosure` |
| `sdjwt.header.typ` | the `typ` the surface declares: `dc+sd-jwt`, or `vc+sd-jwt` on the draft-13 compatibility surface (`Options.expectedTyp`). A `vc+sd-jwt` typ on `/oid4vci` is the 0.14.0 alias leaking through | `missing`, `wrong` |
| `sdjwt.header.alg` | asymmetric only (HAIP, SD-JWT VC): `ES256`, `ES384`, `ES512`, `EdDSA`; `none` and the HMAC family are refused | `missing`, `notAllowed` |
| `sdjwt.x5c` | `x5c` present, an array of DER certificates, leaf first (the signature and chain checks hold the order) | `missing`, `notArray`, `empty`, `unreadable` |
| `x5c.noSelfSigned` | no self-signed certificate in `x5c` (HAIP: the trust anchor stays out of the credential) | `selfSigned:<i>` |
| `sdjwt.signature` | the issuer JWS verifies with the `x5c` leaf, through Multipaz's JWS implementation | `noCertificate`, `invalid` |
| `x5c.anchor` | each certificate issued by the next, the last by the supplied anchor, all valid at `at`, then JDK PKIX; an anchor-free `x5c` needs the anchor supplied out of band, so a gate run without one fails rather than skipping | `noAnchorSupplied`, `onlyAnchor`, `notIssuedBy:<i>`, `notAnchored`, `notValidAt:<i>`, `pkix:<reason>` |
| `x5c.san` | `iss` against the names the leaf carries: a URI SAN equal to `iss`, or its host equal to a dNSName SAN. A leaf with no URI/dNSName SAN claims a host through a subject CN that is a DNS name (keymanager's `www.example.com` convention); a CN such as `Inji Certify sdjwt-es256` names no host, so nothing contradicts `iss` | `noIss`, `issMismatch` |
| `sdjwt.disclosures` | every disclosure hashes, under `_sd_alg` (`sha-256` default, `sha-384`, `sha-512`), into exactly one `_sd` digest; a disclosure no `_sd` array carries is an orphan and a digest that appears twice addresses two things | `unknownSdAlg`, `nonString`, `notDisclosure`, `orphan`, `duplicateDigest` |
| `sdjwt.vct` | `vct` present and a non-empty string | `missing`, `notText` |
| `cnf` | `cnf.jwk` present (RFC 7800, HAIP), not private, and the holder key the issuance proof carried; a `cnf` that names only a `kid`/DID is `notJwk`, which is the gap every sample declares today (N-03 fixes the formatter) | `missing`, `notObject`, `notJwk`, `privateKey`, `notTheHolderKey` |
| `sdjwt.validity` | `iat` not more than 60 s in the future when present, `exp` after `iat` when both are present | `iatNotNumber`, `iatFuture`, `expNotNumber`, `expBeforeIat` |
| `sdjwt.status` | `status.status_list {idx: non-negative integer, uri: https}` when a status entry is present (draft-ietf-oauth-status-list 6.2) | `notObject`, `noStatusList`, `idxNotInteger`, `idxNegative`, `uriMissing`, `uriNotHttps` |
| `sdjwt.kb` | the KB-JWT round trip: `typ kb+jwt`, an allowed `alg`, numeric `iat`, this session's `aud` and `nonce`, `sd_hash` over the presentation as sent, and the signature by the holder key; when `cnf.jwk` names the signing key, Multipaz's own `SdJwtKb.verify` is the second opinion and refuses a wrong nonce, audience or `sd_hash` | `notPresentation`, `missing`, `typ`, `alg`, `sdHashMismatch`, `nonceMismatch`, `audMismatch`, `iatMissing`, `iatFuture`, `signatureInvalid`, `multipaz` |

## The `.gaps` sidecar

`AcceptedGaps.parse(text, source, IndependentSdJwtVerifier.PROBLEM_CODES)` reads the same
`<check>:<code> # <reason>` lines the mDoc gate uses, validated against this gate's registry. One line names one problem
of one check, a bare check name and a line without a reason are refused, and a reported problem whose code is not
declared fails exactly like a declared code the check no longer reports ("gap no longer present, remove it"). The sample
types (`SdJwtSamples`), the files and the sidecars are documented there and in
[`certify-conformance-sdjwt`](../certify-conformance-sdjwt/README.md).

## What it does not do yet

National-ID typing is N-09 (the JSON Schema, `vct#integrity`, the Claim 169 round trip), and the issuer fixes the
declared gaps name are N-03's: `cnf.jwk` instead of `cnf.kid`, an issuer CA whose leaf carries a URI SAN equal to `iss`
and a dNSName SAN of its host. G50 is marked fixed in `20-mdl-issuer.md` once N-02b (the Python verifier) also lands.

## Tests

| Test | What it holds |
| --- | --- |
| `SdJwtVerifierRulesTest` | each rule with a credential that passes it and the mutations that fail on their own code, over a fixture the test signs itself (issuer CA, leaf with SANs, holder key, one disclosure) — including the checks the product's samples never fail |
| `ProblemCodeRegistryTest` | the registry is the N-02a check list, in report order; the codes the specification names (`x5c.anchor:noAnchorSupplied`, `x5c.san:issMismatch`, `cnf:notJwk`, …) are all there; the two gates' check names are disjoint |
| `certify-conformance-sdjwt` | every sample the product writes, held to exactly its `.gaps`, plus the negative mutations |
