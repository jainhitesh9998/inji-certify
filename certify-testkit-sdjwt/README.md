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
| [OpenWallet Foundation Multipaz](https://github.com/openwallet-foundation/multipaz) `org.multipaz:multipaz-jvm` **0.102.0** (pinned) | `SdJwt.fromCompactSerialization` on the bytes as received, `SdJwt.verify` (the processed payload: the oracle for disclosure processing), `SdJwt.validateVc` (a second opinion whose findings are mapped onto the checks below), the disclosure digests (`Disclosure.calculateDigest`), the issuer JWS and the KB-JWT signature (`JsonWebSignature.verify`), the holder's presentation (`SdJwtKb.verify` against `cnf.jwk`), `Crypto.digest` for `sd_hash` |
| JDK PKIX + `java.security.cert` | the chain to the supplied anchor, the SANs, the leaf's basicConstraints and keyUsage (authoritative for `x5c.leafProfile`), the compact-JSON reading of the header and payload |
| `certify-testkit-mdoc` | `VerificationReport` and `AcceptedGaps`: one report shape and one `.gaps` sidecar format for both format gates, so a sample's sidecar is read by the same code whichever format wrote it |

**What may not be an oracle.** Authlete `sd-jwt` *builds* the issuer's SD-JWTs (finding F17), so it can never verify them,
and Nimbus is the issuer's own JWS library. Multipaz is the only SD-JWT implementation on this classpath. Nimbus appears
only on the *holder* side, where a producing test (or this module's fixture) signs the wallet's presentation with the
holder key it generated — never on the verifying side, and the harness never signs a presentation itself.

`IndependentSdJwtVerifier.verify(String credential, JWK holder, Optional<X509Certificate> anchor,
Optional<KeyBinding> presentation, Instant at, Options)` takes the credential exactly as a wallet received it
(`<jws>~<disclosure>...~`), the holder's presentation of it (`KeyBinding`: the credential with every disclosure plus a
`kb+jwt`, and the `nonce` and `aud` it answers) and the verification time, and returns a `VerificationReport` of named
checks, each `PASS`, `FAIL` or `SKIPPED`. A failed check carries
**every** problem it found, each under a stable problem code (`List<VerificationReport.Problem>`);
`IndependentSdJwtVerifier.PROBLEM_CODES` is the whole table, and a code ending in `:*` takes a parameter
(`selfSigned:0`, `pkix:INVALID_SIGNATURE`). A check reports `error` when it throws unexpectedly and `notRun` when the
text cannot be split into an issuer JWS and disclosures; neither can be an accepted gap.

A defect never cascades: any rule can fail on its own, and each one keeps its own code. Reading the header and the
payload off the wire is base64url and JSON only, so a header a test mutates (`alg: none`, a dropped `typ`) still lets
every other check run and report what it finds.

| Check | Rule | Problem codes |
| --- | --- | --- |
| `sdjwt.compact` | the compact serialization: no surrounding whitespace, a JWS first, a trailing `~`, no empty segment; Multipaz `SdJwt.fromCompactSerialization` is handed the bytes as received | `notCompact`, `noTrailingTilde`, `emptyDisclosure`, `whitespace` |
| `sdjwt.header.typ` | the `typ` the surface declares: `dc+sd-jwt`, or `vc+sd-jwt` on the draft-13 compatibility surface (`Options.expectedTyp`). A `vc+sd-jwt` typ on `/oid4vci` is the 0.14.0 alias leaking through | `missing`, `wrong` |
| `sdjwt.header.alg` | asymmetric only (HAIP, SD-JWT VC): `ES256`, `ES384`, `ES512`, `EdDSA`; `none` and the HMAC family are refused | `missing`, `notAllowed` |
| `sdjwt.x5c` | `x5c` present, an array of DER certificates, leaf first (the signature and chain checks hold the order) | `missing`, `notArray`, `empty`, `unreadable` |
| `x5c.noSelfSigned` | no self-signed certificate in `x5c` (HAIP: the trust anchor stays out of the credential) | `selfSigned:<i>` |
| `x5c.leafProfile` | the signing leaf is an end entity: no basicConstraints `cA` TRUE (RFC 5280 4.2.1.9), no `keyCertSign`, and `digitalSignature` when keyUsage is present (4.2.1.3). The JDK reading decides; Multipaz `validateVc`'s findings are added as a second opinion, which is skipped with its reason when Multipaz 0.102.0 cannot read an empty basicConstraints SEQUENCE (the DER encoding of cA FALSE the `x509-file` signer writes) | `isCa`, `keyCertSign`, `noDigitalSignature` |
| `sdjwt.signature` | the issuer JWS verifies with the `x5c` leaf, through Multipaz's JWS implementation | `noCertificate`, `invalid` |
| `x5c.anchor` | no `x5c` certificate equal to the supplied anchor, self-signed or not (HAIP); each certificate issued by the next, the last by the anchor, all valid at `at`, then JDK PKIX; an anchor-free `x5c` needs the anchor supplied out of band, so a gate run without one fails rather than skipping | `noAnchorSupplied`, `anchorInX5c`, `onlyAnchor`, `notIssuedBy:<i>`, `notAnchored`, `notValidAt:<i>`, `pkix:<reason>` |
| `x5c.san` | `iss` against the leaf's SANs, never its subject CN (SD-JWT VC). A leaf with no URI or dNSName SAN covers no `iss` (`noSan`); with a URI SAN present `iss` must equal one exactly; a dNSName SAN matches the host of an https `iss` only when the leaf carries no URI SAN | `noIss`, `noSan`, `issMismatch` |
| `sdjwt.disclosures` | Multipaz `SdJwt.verify` must process the disclosures (`rejected` otherwise; its output is the processed payload). The RFC 9901 7.1 rules, walked through `_sd`, `...` and every disclosed value, one code each: `_sd` an array of strings, `...` a string, each digest once across the payload and the disclosures, each disclosure sent once and referenced, array-element disclosures only in `...` and property disclosures only in `_sd`, no disclosure named `_sd` or `...`, no disclosed name already in the clear, SD-JWT VC's clear claims (`iss`, `nbf`, `exp`, `cnf`, `vct`, `status`) never disclosed. `_sd_alg` must be a string naming `sha-256` (the default when absent), `sha-384` or `sha-512`; nothing falls back to sha-256, and with an unusable `_sd_alg` no digest-dependent result (Multipaz's included) is counted. Multipaz's salt rule (at least 128 bits) is `weakSalt` | `sdAlgNotString`, `unknownSdAlg`, `notDisclosure`, `sdNotArray`, `nonString`, `duplicateDigest`, `duplicateDisclosure`, `orphan`, `arrayDisclosureInSd`, `objectDisclosureInArray`, `illegalName`, `claimExists`, `notDisclosable`, `weakSalt`, `rejected` |
| `sdjwt.vct` | `vct` present and a non-empty string | `missing`, `notText` |
| `cnf` | `cnf.jwk` present (RFC 7800, HAIP), not private, and the holder key the issuance proof carried; a `cnf` that names only a `kid`/DID is `notJwk`, which every sample declares today (F3; N-03 fixes the formatter) | `missing`, `notObject`, `notJwk`, `privateKey`, `notTheHolderKey` |
| `sdjwt.validity` | at the verification time: `iat` and `nbf` not more than 60 s ahead, `exp` not reached, `exp` after `iat` and `nbf`; Multipaz's issuance-within-certificate finding is `outsideCertValidity` | `iatNotNumber`, `iatFuture`, `nbfNotNumber`, `nbfFuture`, `expNotNumber`, `expired`, `expBeforeIat`, `expBeforeNbf`, `outsideCertValidity` |
| `sdjwt.status` | `status.status_list {idx: non-negative integer, uri: https}` when a status entry is present (draft-ietf-oauth-status-list 6.2) | `notObject`, `noStatusList`, `idxNotInteger`, `idxNegative`, `uriMissing`, `uriNotHttps`, `unreadable` |
| `sdjwt.kb` | the holder's presentation, signed by the producer with the holder key: its issuer part is this credential with every disclosure, `typ kb+jwt`, an allowed `alg`, `iat` within `Options.kbMaxAge` (default 5 minutes) before the verification time and not more than 60 s after it, `aud` this verifier's (a string, or an array that contains it), this session's `nonce`, `sd_hash` under `_sd_alg`, and the signature under `cnf.jwk`; Multipaz `SdJwtKb.verify` must accept it against `cnf.jwk` (not run for an array `aud`, which 0.102.0 cannot read). A credential with no `cnf.jwk` is `noCnfJwk`, never a pass (the signature is still checked under a `did:jwk` in `cnf.kid`); no presentation is `noPresentation` | `noPresentation`, `notPresentation`, `notThisCredential`, `noCnfJwk`, `typ`, `alg`, `iatMissing`, `iatFuture`, `iatTooOld`, `audMismatch`, `nonceMismatch`, `sdHashMismatch`, `unknownSdAlg`, `signatureInvalid`, `multipaz` |
| `sdjwt.multipaz` | every Multipaz `validateVc` finding is mapped by its 0.102.0 message onto the check whose rule it is (`IndependentSdJwtVerifier.MULTIPAZ_FINDINGS`), or deliberately not counted with the reason (a digest with no disclosure is a decoy, RFC 9901 4.2.5; no rule orders `nbf` after `iat` or ends a credential with its signer certificate); a finding no rule maps fails here, so a Multipaz upgrade that rewords one is noticed | `unmapped` |

## The `.gaps` sidecar

`AcceptedGaps.parse(text, source, IndependentSdJwtVerifier.PROBLEM_CODES)` reads the same
`<check>:<code> # <reason>` lines the mDoc gate uses, validated against this gate's registry. One line names one problem
of one check, a bare check name and a line without a reason are refused, and a reported problem whose code is not
declared fails exactly like a declared code the check no longer reports ("gap no longer present, remove it"). The sample
types (`SdJwtSamples`), the files and the sidecars are documented there and in
[`certify-conformance-sdjwt`](../certify-conformance-sdjwt/README.md).

## What it does not do yet

National-ID typing is N-09 (the JSON Schema, `vct#integrity`, the Claim 169 round trip), and the issuer fixes the
declared gaps name are N-03's and N-04's: `cnf.jwk` instead of `cnf.kid` (which also lets `sdjwt.kb` pass through
Multipaz), an end-entity SD-JWT signer instead of keymanager's CA:TRUE certificate, and a leaf that carries a URI SAN
equal to `iss`. G50 is marked fixed in `20-mdl-issuer.md` once N-02b (the Python verifier) also lands.

## Tests

| Test | What it holds |
| --- | --- |
| `SdJwtVerifierRulesTest` | each rule with a credential that passes it and the mutations that fail on their own code, over a fixture the test signs itself (issuer CA, an end-entity leaf with SANs, holder key, disclosures, and the holder's presentation) — including the checks the product's samples never fail, a presentation signed by another key, every RFC 9901 7.1 rule, and array-element plus recursive disclosures that verify clean |
| `ProblemCodeRegistryTest` | the registry is the N-02a check list, in report order; the codes the specification names (`x5c.anchor:noAnchorSupplied`, `x5c.san:noSan`, `cnf:notJwk`, `sdjwt.kb:noCnfJwk`, …) are all there; the two gates' check names are disjoint; an extra registry that names an mDoc check is refused, and the public `AcceptedGaps.Gap` constructor still holds a gap to the mDoc registries |
| `SdJwtSamplesTest` | a sample reads back byte for byte with its presentation and `.clock`; a `.kb.sdjwt` is not a sample of its own; a private `.holder.jwk` is refused (I3); `.clock` and the presentation's `.kb.json` are required |
| `certify-conformance-sdjwt` | every sample the product writes, held to exactly its `.gaps`, plus the negative mutations |
