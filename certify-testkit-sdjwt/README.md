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
| [OpenWallet Foundation Multipaz](https://github.com/openwallet-foundation/multipaz) `org.multipaz:multipaz-jvm` **0.102.0** (pinned) | `SdJwt.fromCompactSerialization` on the bytes as received; `SdJwt.verify` **given the `x5c` leaf key**, which verifies the issuer JWS and then processes the disclosures in one call (its output is the oracle for the processed payload; when it refuses the signature, the processing alone is re-run without a key so the defect is reported once, under `sdjwt.signature`); `SdJwt.validateVc` (a second opinion whose findings are mapped onto the checks below); the disclosure digests (`Disclosure.calculateDigest`); `JsonWebSignature.verify` for the issuer JWS on its own and for the KB-JWT under the holder key `cnf` binds (`cnf.jwk`, or the key a `did:jwk` `cnf.kid` encodes); `SdJwtKb.verify` for the whole presentation (KB-JWT under `cnf.jwk`, `sd_hash`, `nonce`, `aud`, `iat`, the disclosures, and the issuer JWS under the leaf key once `sdjwt.signature` verified it), **only when the credential carries `cnf.jwk`**: today that is this module's fixtures, because every product sample binds `cnf.kid` until N-03; `Crypto.digest` for `sd_hash` |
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
text cannot be split into an issuer JWS and disclosures; neither can be an accepted gap, and neither can the
never-declarable problems (`IndependentSdJwtVerifier.NEVER_DECLARABLE`): `sdjwt.kb:signatureUnchecked`,
`sdjwt.kb:noPresentation` and `sdjwt.kb:notPresentation` (the KB-JWT was never checked), `cnf:jwkMalformed` (a `cnf.jwk`
that binds no key); `sdjwt.signature:invalid`, `sdjwt.kb:signatureInvalid`, `sdjwt.kb:notThisCredential`,
`sdjwt.kb:sdHashMismatch` and `cnf:notTheHolderKey` (a signature that does not verify, a presentation of other bytes, a
credential bound to another key: decision log 2026-12-07, review round 4); `cnf:keysDisagree` and `cnf:multipleMethods`
(a `cnf` that represents more than one key, RFC 7800 3.1); and `cnf:privateKey` (a sample that would publish a private
key, I3). They are registered, so the verifier reports them, but the gap registry refuses any `.gaps` line that names
one.

The rules are those of **draft-ietf-oauth-sd-jwt-vc-28** (2.2.2.3 for the registered claims, 2.5 for the issuer key).
HAIP 1.0 pins **-13** (its 9.4), whose 3.2.2.2 and 3.5 state the same rules here apart from `aka_vcts`, which -13 does
not have. Neither revision has a SAN-matching rule (only -08's 3.5 did: an https `iss` matches a URI SAN *or* its domain
a dNSName SAN), so `x5c.san` is this gate's recipient policy, not a quoted MUST: the owner's decision D-N15, which is
-08's rule (decision log 2026-12-07, review round 3).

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
| `sdjwt.signature` | the issuer JWS verifies with the `x5c` leaf key: Multipaz `JsonWebSignature.verify` on the JWS alone, and Multipaz `SdJwt.verify` given the leaf key, which checks the signature before it processes the disclosures; either refusal is `invalid`, which no `.gaps` line may declare | `noCertificate`, `invalid` |
| `x5c.anchor` | no `x5c` certificate equal to the supplied anchor, self-signed or not (HAIP); each certificate issued by the next, the last by the anchor, all valid at `at`, then JDK PKIX; an anchor-free `x5c` needs the anchor supplied out of band, so a gate run without one fails rather than skipping | `noAnchorSupplied`, `anchorInX5c`, `onlyAnchor`, `notIssuedBy:<i>`, `notAnchored`, `notValidAt:<i>`, `pkix:<reason>` |
| `x5c.san` | `iss` is OPTIONAL (SD-JWT VC -28 2.2.2.3) and with `x5c` the issuer is the leaf's subject (2.5), so an absent `iss` passes unless `Options.withIssRequired()` (then `noIss`; Multipaz's "missing 'iss'" finding is counted only then). A present `iss` is held to this gate's policy, which -28 2.5 leaves to the recipient ("MAY reject" an `iss` not bound to the end-entity certificate): D-N15, bound through a SAN, never the subject CN. A leaf with no URI or dNSName SAN binds no `iss` (`noSan`); `iss` passes when a URI SAN equals it exactly **or** a dNSName SAN equals the host of an **https** `iss`, whatever the other SANs say; SANs that match neither way, and a present `iss` that is no string (`null` included), are `issMismatch`; a subjectAltName the JDK cannot parse is `unreadable`. A URI SAN is compared as RFC 5280 7.4 says (scheme and host without case, the rest, the path included, exactly); a dNSName with the host's labels without case, and the host's one trailing dot names the same fully qualified domain (RFC 3986 3.2.2), while a dNSName ending in a dot is outside the preferred name syntax (RFC 5280 4.2.1.6) and binds nothing. An http or https `iss` with userinfo is `issUserinfo` whatever the SANs say (RFC 9110 4.2.4: a recipient treats it as an error) | `noIss`, `noSan`, `issMismatch`, `issUserinfo`, `unreadable` |
| `sdjwt.disclosures` | Multipaz `SdJwt.verify` must process the disclosures (`rejected` otherwise; its output is the processed payload). The RFC 9901 7.1 rules, walked through `_sd`, `...` and every disclosed value, one code each: `_sd` an array of strings, `...` a string, each digest once across the payload and the disclosures, each disclosure sent once and referenced, array-element disclosures only in `...` and property disclosures only in `_sd`, no disclosure named `_sd` or `...`, no disclosed name already in the clear, SD-JWT VC -28 2.2.2.3's clear claims (`iss`, `nbf`, `exp`, `cnf`, `vct`, `vct#integrity`, `aka_vcts`, `status`) never disclosed, "including any of their subclaims": a disclosure anywhere under one (`status.status_list`, `cnf.jwk`, an `aka_vcts` element) is `notDisclosable` too, and so is any `_sd` member or `...` element under one, a decoy included (`sub` and `iat` may be disclosed). A top-level `aud` (RFC 9901 9.7) and an `_sd_alg` at any depth (4.1.1) are `notDisclosable` as well. Multipaz refuses a disclosure of `iss`, `exp`, `nbf`, `cnf`, `aud` or `_sd_alg` by name at every depth; its finding counts only when this walk refuses the same name, so a nested claim that only shares the name (`employment.status`, `address.cnf`) may be disclosed and the finding is listed as not counted, with the reason. `_sd_alg` must be a string naming `sha-256` (the default when absent), `sha-384` or `sha-512`; nothing falls back to sha-256, and with an unusable `_sd_alg` no digest-dependent result (Multipaz's included) is counted. Multipaz's salt rule (at least 128 bits) is `weakSalt` | `sdAlgNotString`, `unknownSdAlg`, `notDisclosure`, `sdNotArray`, `nonString`, `duplicateDigest`, `duplicateDisclosure`, `orphan`, `arrayDisclosureInSd`, `objectDisclosureInArray`, `illegalName`, `claimExists`, `notDisclosable`, `weakSalt`, `rejected` |
| `sdjwt.vct` | `vct` present and a non-empty string | `missing`, `notText` |
| `cnf` | `cnf.jwk` present (RFC 7800, HAIP 1.0 6.1), not private, and the holder key the issuance proof carried. A `cnf` that binds through a `kid` alone is `kidOnly`, which every sample declares today (F3; N-03 fixes the formatter). A `jwk` member decides alone: one that is present but no JWK (`null`, a string, `{"kty":"EC"}`) is `jwkMalformed`, binds no key, and the kid beside it is never consulted, so a broken `jwk` next to another holder's `did:jwk` cannot hand the key binding to that holder (review round 3). Only with no `jwk` member is a `did:jwk` kid decoded and held to the holder key; a kid that is no `did:jwk` (or one that does not decode), or a `cnf` with neither `jwk` nor `kid`, resolves no holder key: `holderKeyUnresolvable`. `cnf` represents one key (RFC 7800 3.1, review round 4): more than one of `jwk`, `jwe`, `jku`, `x5t#S256` and `osc` (the IANA JWT Confirmation Methods that carry a key; `x5u` is none) is `multipleMethods`; beside a `jwk`, a `did:jwk` kid is decoded and held to the holder-key checks (a private key in it is `privateKey`) and is `keysDisagree` unless it is the `jwk`'s key, and so is a `jkt` that is not the `jwk`'s RFC 7638 thumbprint; another kid only identifies the `jwk`. Only `kidOnly` and `holderKeyUnresolvable` are declarable | `missing`, `notObject`, `kidOnly`, `jwkMalformed`, `holderKeyUnresolvable`, `privateKey`, `notTheHolderKey`, `keysDisagree`, `multipleMethods` |
| `sdjwt.validity` | at the verification time: `iat` and `nbf` not more than 60 s ahead, `exp` not reached, `exp` after `iat` and `nbf`; Multipaz's issuance-within-certificate finding is `outsideCertValidity` | `iatNotNumber`, `iatFuture`, `nbfNotNumber`, `nbfFuture`, `expNotNumber`, `expired`, `expBeforeIat`, `expBeforeNbf`, `outsideCertValidity` |
| `sdjwt.status` | `status.status_list {idx: non-negative integer, uri: https}` when a status entry is present (draft-ietf-oauth-status-list 6.2) | `notObject`, `noStatusList`, `idxNotInteger`, `idxNegative`, `uriMissing`, `uriNotHttps`, `unreadable` |
| `sdjwt.kb` | the holder's presentation, signed by the producer with the holder key: its issuer part is this credential with every disclosure, `typ kb+jwt`, an allowed `alg`, `iat` within `Options.kbMaxAge` (default 5 minutes) before the verification time and not more than 60 s after it, `aud` this verifier's (a string, or an array that contains it), this session's `nonce`, `sd_hash` under `_sd_alg`, and the signature (Multipaz `JsonWebSignature.verify`) under the key `cnf` binds: `cnf.jwk`, or, only when `cnf` has no `jwk` member, the key a `did:jwk` `cnf.kid` encodes. With a readable `cnf.jwk`, Multipaz `SdJwtKb.verify` must also accept the presentation (not run for an array `aud`, which 0.102.0 cannot read). A credential with no readable `cnf.jwk` is `noCnfJwk`, never a pass; when no holder key can be resolved at all, the signature is unchecked and the check reports `signatureUnchecked`; no presentation is `noPresentation`, a last segment that is no JWS `notPresentation`. **No `.gaps` line may declare** any of those three, nor `signatureInvalid`, `notThisCredential` or `sdHashMismatch` | `noPresentation`, `notPresentation`, `notThisCredential`, `noCnfJwk`, `typ`, `alg`, `iatMissing`, `iatFuture`, `iatTooOld`, `audMismatch`, `nonceMismatch`, `sdHashMismatch`, `unknownSdAlg`, `signatureUnchecked`, `signatureInvalid`, `multipaz` |
| `sdjwt.multipaz` | every Multipaz `validateVc` finding is mapped by its 0.102.0 message onto the check whose rule it is (`IndependentSdJwtVerifier.MULTIPAZ_FINDINGS`), or deliberately not counted with the reason (a digest with no disclosure is a decoy, RFC 9901 4.2.5; no rule orders `nbf` after `iat` or ends a credential with its signer certificate); a finding no rule maps fails here, so a Multipaz upgrade that rewords one is noticed. When `validateVc` cannot run on a leaf whose empty basicConstraints SEQUENCE Multipaz 0.102.0 cannot read, the check reports the declarable `validateSkipped`, so the "no longer reported" rule removes the gap once it runs again | `unmapped`, `validateSkipped` |

## The `.gaps` sidecar

`IndependentSdJwtVerifier.parseGaps(text, source)` (`AcceptedGaps.parse` with `IndependentSdJwtVerifier.GAP_REGISTRY`)
reads the same `<check>:<code> # <reason>` lines the mDoc gate uses, validated against this gate's registry. The
registry (`AcceptedGaps.Registry`) carries `PROBLEM_CODES` and `NEVER_DECLARABLE` as one value, and owns these checks:
`AcceptedGaps` has no entry point that takes a bare code table, and `Registry.of` refuses a second registry over the same
checks with other codes or a smaller never-declarable set. One line names one problem of one check, a bare check name, a
line without a reason and a never-declarable code are refused, and a reported problem whose code is not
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
| `SdJwtVerifierRulesTest` | each rule with a credential that passes it and the mutations that fail on their own code, over a fixture the test signs itself (issuer CA, an end-entity leaf with SANs, holder key, disclosures, and the holder's presentation) — including the checks the product's samples never fail, a presentation signed by another key, a `cnf.kid` that is no `did:jwk` (unchecked, and not accepted under the keymanager gap set), a malformed `cnf.jwk` beside another holder's `did:jwk` (never falls back to the kid), a null `iss`, either SAN form binding `iss` (D-N15), a disclosure under a clear claim (`status.status_list`, `cnf.jwk`, an `aka_vcts` element), a flipped issuer signature that Multipaz `SdJwt.verify` refuses itself, every -28 2.2.2.3 clear claim, every RFC 9901 7.1 rule, an optional `iss`, and array-element plus recursive disclosures that verify clean |
| `ProblemCodeRegistryTest` | the registry is the N-02a check list, in report order; the codes the specification names (`x5c.anchor:noAnchorSupplied`, `x5c.san:noSan`, `cnf:kidOnly`, `sdjwt.kb:noCnfJwk`, …) are all there; each never-declarable code is reported but refused as a `.gaps` line however it is offered, a never-declarable entry must be a registered code, and the registry cannot be rebuilt without its never-declarable set; the two gates' check names are disjoint; an extra registry that names an mDoc check is refused, and the public `AcceptedGaps.Gap` constructor still holds a gap to the mDoc registries |
| `SdJwtSamplesTest` | a sample reads back byte for byte with its presentation and `.clock`; a `.kb.sdjwt` is not a sample of its own; a private `.holder.jwk` is refused (I3); `.clock` and the presentation's `.kb.json` are required |
| `certify-conformance-sdjwt` | every sample the product writes, held to exactly its `.gaps`, plus the negative mutations |
