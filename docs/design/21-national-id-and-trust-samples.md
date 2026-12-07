# 21. National ID (MOSIP Claim 169) in two encodings, biometric face data, and published trust samples

> Part of the Inji Certify extensibility design. Index: [README.md](./README.md). Programme document, 2026-12-05, written against `design/extensibility` `e8496df6` (M-11e merged; M-11f, P5-03b and P5-03c on branches awaiting review). Issuer work packages are `N-NN` and are branched `wp/n-NN-<slug>` from `design/extensibility`. Samples-repository packages are `S-NN` and live in the new Pages repository `jainhitesh9998/vc-trust-samples`. The decisions in section 3 were taken by the owner on 2026-12-05 and are recorded in [12-risks-and-decisions.md](./12-risks-and-decisions.md) (CLAUDE.md rule 8).
>
> On the name: it is numbered after [20-mdl-issuer.md](./20-mdl-issuer.md), which this programme extends (same issuer, PKI, gate and demo host). It covers the issuer features (a national ID on MOSIP Claim 169) and their publication (trust samples). Like doc 20, it is a programme document with its packages inline.

## Status (2026-12-05, integration branch `design/extensibility` at `e8496df6`)

- **Decisions taken.** The owner answered D-N1 to D-N34 on 2026-12-05: D-N1 (b), the MOSIP ID schema, with Claim 169 as the normative vocabulary and the MOSIP identity-schema shape as the source data; every other row as recommended in section 3 ("accept all"). All are in the decision log.
- **N-00 partly done.**
  - The live IACA CRL was renewed on 2026-12-05: cRLNumber 2, `thisUpdate` 2026-12-05T11:32:30Z, `nextUpdate` 2027-03-05T11:32:30Z, sha256 `ead6b33e3207b4235d7682df9d06b43b747d84bda955687254cff85f3c265fbb`. The issuer serves it at its CRL distribution point, and `openssl crl -CAfile` verifies it against the IACA.
  - Next CRL reminder: 2027-02-12 (21 days before `nextUpdate`; S-05 automates the warning).
  - Still pending: the M-11f merge and deploy, and the restored mDL `status` block.
  - The DNS record `pki.loremipsum.co.in CNAME jainhitesh9998.github.io` (DNS-only, not proxied) will be added by the owner before S-01.
- **Open gaps recorded in doc 20:** G50 (no independent SD-JWT VC verifier in the merge gate; N-02a, N-02b) and G51 (wrong biometric identifiers in `MdocElementTypes`; N-07).
- **Not started:** every other package in section 5.

## 0. Summary

**The ask (owner, verbatim intent).**

1. A proper mDL and a proper SD-JWT VC signed under X.509 (`x5c`), both issued by this issuer.
2. Everything a verifier needs hosted on GitHub Pages (account `jainhitesh9998`).
3. A synthetic face in ISO-standard form as the credentials' biometric part.
4. Real issuer features, not a one-off script.
5. A national-ID credential from a real scheme, issued as both SD-JWT VC and `mso_mdoc`.
6. Verification by independent third-party libraries.
7. A default verification system that scans a credential's QR code and verifies it.

**Design (detail in sections 2 to 4).**

- **Scheme (D-N1).**
  - The national ID uses the **MOSIP ID schema, with MOSIP Claim 169 as its normative attribute vocabulary**: Claim 169's attribute set, meanings and value codes, carried in both `mso_mdoc` and `dc+sd-jwt`.
  - Why Claim 169 rather than the MOSIP identity schema itself: each country configures its own identity schema, so there is no single one to cite. Claim 169 is MOSIP-published, IANA-registered (CWT claim 169, confirm) and already in Certify.
  - Holder data is kept in the shape a MOSIP ID data source returns: multilingual arrays, `YYYY/MM/DD`, gender codes. The templates map it to Claim 169, which shows the real integration path.
- **Names (D-N25 to D-N27).**
  - mdoc docType and namespace: `in.co.loremipsum.demo.nationalid.1`.
  - SD-JWT `vct`: `https://pki.loremipsum.co.in/vct/demo-national-id/v1.json`. It serves SD-JWT VC Type Metadata from Pages, alongside a JSON Schema and a CDDL schema.
  - Configuration ids: `in.co.loremipsum.demo.nationalid.1` (mdoc) and `in.co.loremipsum.demo.nationalid.1.dc_sd_jwt`.
  - Element and claim names are Claim 169's camelCase names, identical in both encodings.
  - Everything says TEST ONLY. Nothing claims to be MOSIP or a government.
- **Value encodings (D-N29).**
  - Dates are ISO `full-date`: tag 1004 in mdoc, `YYYY-MM-DD` in JSON.
  - `gender`, `maritalStatus`, `photoFormat` and the biometric `format`/`subFormat` use Claim 169's integer codes.
  - Country codes are ISO 3166-1 alpha-2. Languages are ISO 639-3.
  - The Claim 169 mapping (N-11a) converts to the specification's QR encodings where they differ.
  - No second ISO 18013-5 or EU PID namespace (D-N30).
- **Data model as a product feature (D-N24).**
  - A built-in, named profile `claim169-1` that a configuration opts into with `formatConfig.dataModel`, for both formats. When declared, it is checked strictly before signing.
  - The product never contains our demo docType or `vct`.
- **mDL PKI:** keep the live IACA and its issuer-hosted CRL distribution point; mirror them on Pages. The national-ID mdoc gets its own Document Signer, `nid-dsc`, under the same offline IACA.
- **SD-JWT PKI:** a new offline SD-JWT issuer CA and a signer certificate, `nid-sdjwt`.
  - The signer carries a dNSName SAN equal to the `iss` host and a URI SAN equal to `iss` (`https://credentials.loremipsum.co.in/v1/certify/oid4vci`).
  - The CA's CRL distribution point is on Pages under the custom domain `pki.loremipsum.co.in`, not a `github.io` URL.
- **Status lists:** stay on the issuer, which signs and refreshes them. Pages carries dated snapshots only.
- **Biometrics (D-N12).**
  - The portrait is a JPEG (ISO/IEC 10918-1) in every credential.
  - The mDL keeps a JPEG `portrait` plus `biometric_template_face`, the element ISO/IEC 18013-5 Table 5 defines, as an ISO/IEC 19794-5:2005 face record. It is built at issuance by a template helper and checked before signing.
  - The national ID carries **one JPEG face, as the Claim 169 `face` biometric entry** (format 0 Image, sub-format 1 JPEG): what MOSIP's own credentials and Certify's documented face QR carry. It carries no 19794-5 record and no CBEFF (section 2.6).
- **Typing oracles** (no Multipaz type exists for the national ID).
  - mdoc: the published CDDL, validated by a third-party CDDL validator.
  - SD-JWT: the published JSON Schema, validated by third-party JSON Schema validators (networknt, `jsonschema`, `ajv`).
  - Both: a Claim 169 round trip decoded by a MOSIP Claim 169 decoder that Certify does not ship (N-11a).
- **Claim 169 (D-N31).** N-11a, the mapping and its independent decode, is in phase 1. N-11b, the signed QR delivered by `certify-cli` with a Pages-hosted JWKS, is the optional phase 4 (D-N16 (b), D-N20 (a), D-N33).
- **QR verification:** a static verifier page on Pages scans a reference QR, then verifies the published credential in the browser with third-party JS libraries and live status. It also checks the SD-JWT payload against the Type Metadata and JSON Schema.

**Things to act on now.**

- **IACA CRL: renewed** (Status block). Next reminder 2027-02-12; S-05 automates it.
- **M-11f:** review, merge and deploy; restore the mDL `status` block (N-00).
- **DNS:** the owner adds `pki.loremipsum.co.in` before S-01.
- **SD-JWT VC has no independent verifier in the merge gate today.** No test-only module, no CI step. This is non-negotiable 2, recorded as G50. N-02a closes it before any SD-JWT change.

## 1. Findings from the code and the live host (grounding)

| # | Finding | Evidence | Consequence |
| --- | --- | --- | --- |
| F1 | The Credential Issuer Identifier is `https://credentials.loremipsum.co.in/v1/certify/oid4vci`, not the bare origin | `Oid4vciIssuer.derive` (identifier + servlet path + `/oid4vci`), D14, live metadata | SD-JWT `iss` is this URL. The signer certificate's URI SAN must equal it exactly; the dNSName SAN is `credentials.loremipsum.co.in` |
| F2 | Live IACA CRL as found on 2026-12-05: `lastUpdate` 2026-11-13, `nextUpdate` 2026-12-13, CRL number 1. IACA `C=IN, ST=Karnataka, O=Lorem Ipsum Demo`, pathLen 0, CRLDP `…/v1/certify/mdoc/iaca/lorem-ipsum-demo.crl`, valid to 2036-11-13 | `openssl crl`/`x509` on the live downloads | Renewed the same day by N-00 (Status block). Any CRL distribution point baked into a certificate lives as long as the certificate |
| F3 | `SdJwtFormatter.build` writes `cnf: {"kid": <holder DID>}`, no `iat`/`exp`, no `_sd_alg` (SHA-256 by default) | `SdJwtFormatter.java:85-87`; golden `oid4vci-1.0/oid4vci/dc+sd-jwt-payload.json` | Independent SD-JWT libraries verify a KB-JWT against `cnf.jwk`; a DID in `cnf.kid` needs DID resolution. Fix as opt-in (N-03) |
| F4 | SD-JWT `x5c` comes from `JwsHeaderPolicy.sdJwtVc()` (FULL), overridden by `signing.x5c`. `CertificateChainPolicy` checks validity and links only | `SdJwtFormatter.java:122-130` | No SAN-versus-`iss` check, no self-signed-leaf refusal, no trust-anchor or CRL check for SD-JWT (06a listed `SdJwtX5cPolicy`; never built). N-03 |
| F5 | There is no independent SD-JWT verification in the test suite or CI. `PkiSdJwtIssuanceTest` checks with nimbus only; `rebuild-ci.yml` runs only `verify_mdoc.py` | grep over tests and CI | G50, N-02a, N-02b |
| F6 | The JWT status list is signed by one global `certify.status.token-status-list.key-ref` (keymanager's EC key when unset). Only `mso_mdoc` lists are bound to their signer (M-11e) | `TokenStatusListProperties`, `TokenStatusListProvider.java:72,109` | A national-ID SD-JWT's list would chain to keymanager's root, not to the SD-JWT CA. Interim: `key-ref` set to the SD-JWT signer (D-N7); product fix N-06 |
| F7 | Element typing is built in only for `org.iso.18013.5.1`. Other namespaces fall back to the date heuristic. `MdocDataModelValidator` runs only for `org.iso.18013.5.1.mDL` | `MdocElementTypes.java:51-56,147-153`; `MdocDataModelValidator.java:81` | A national-ID mdoc today falls back to the date heuristic and is not validated. N-08a |
| F8 | The biometric identifiers in `MdocElementTypes` are `biometric_template_{face,finger,iris,signature,retina}`. Multipaz 0.102.0 `DrivingLicense` (Table 5) has `face`, `finger`, `iris`, `signature_sign`, and no `retina` | `MdocElementTypes.java:192-194`; Multipaz jar strings | Two wrong identifiers (G51), fixed in N-07. Input typing only, no golden uses them |
| F9 | The code says only "biometric templates travel as bstr (18013-5 7.2.3)". Nothing in the repository says which biometric standard 7.2.3 names | `MdocElementTypes.java:192` | N-01 must read the purchased text before the encoder is written (section 2.6) |
| F10 | The file data source delivers a binary field as **base64url without padding** (D10) | `FileCredentialDataSource`, D10 | The national-ID face `data` in SD-JWT JSON is standard base64 (`contentEncoding: base64`), not a data URL, so a template helper (`$_bio.base64`) is needed (N-07) |
| F11 | Demo portraits are 160x200 baseline JFIF, about 2.5 KB, drawn procedurally | `generate_mdl_portraits.java:37-39`, `file portrait-1.jpg` | A 240x320 face is a data change on the live demo (D-N13) |
| F12 | Velocity helpers are put into the context in two places: `VelocityRenderer` (the new path) and the legacy `VelocityTemplatingEngineImpl` | `VelocityRenderer.java:33-34`; `VelocityTemplatingEngineImpl.java:221-223,272` | A new helper goes into `VelocityRenderer` only, so the legacy bytes cannot move |
| F13 | Claim 169 exists on the template path. `Claim169QrListener` maps with PixelPass, signs with keymanager `signQRData` (kid, no `x5chain`, decision 2026-09-19) and hands `claim_169_values` to the template | `oid4vci/Claim169QrListener.java` | Claim 169 is now the national ID's attribute vocabulary, not just a QR. A Claim 169 QR under our PKI is a change on the new surface (N-11b); the legacy path stays untouched |
| F14 | Multipaz 0.102.0 ships no document type for a MOSIP-schema credential: its `EUPersonalID` covers the EU PID only | D-N1; `javap` on `multipaz-doctypes-jvm-0.102.0.jar` | Multipaz decodes and verifies the national ID but cannot type it. N-08b and N-09 use the CDDL, the JSON Schema and the Claim 169 round trip instead |
| F15 | The issuer already sends `Access-Control-Allow-Origin: *` on the IACA downloads and the status-list path | live `curl -I` with `Origin` | A browser verifier on Pages can fetch the live CRL and status lists |
| F16 | GitHub Pages serves files with types from its MIME table and allows no custom headers | GitHub Pages behaviour | It cannot serve `application/statuslist+jwt` or `+cwt`, which TSL §8.2 requires. A `.crl` is likely served as `application/pkix-crl`; S-01 confirms with `curl -I` |
| F17 | Authlete `com.authlete:sd-jwt` 1.5 builds the issuer's SD-JWT. Authlete `cbor` is test scope only (`certify-signing/pom.xml`). Inji Verify's library (`verify-core`) is embedded in the issuer runtime for presentation during issuance | poms, `certify-default.properties:280` | Authlete SD-JWT must not be an SD-JWT oracle. Inji Verify is "not maintained by Certify" but is "used by the issuer" (section 7) |
| F18 | PixelPass 0.8.0 encodes Claim 169 as integer keys plus value code tables (detail below). It has **no keys 19 to 23**, **no face-template code**, and its two image-format tables label JPEG 2000 differently (`JPEG2` and `JPEG2000`) | `javap -c io.mosip.pixelpass.shared.ConstantsKt` in `pixelpass-jar` 0.8.0; the issuer pins it at `certify-service/pom.xml:315-319` | The integer keys and codes are confirmed. The camelCase JSON names are not (confirm). PixelPass 0.8.0 cannot map keys 19 to 23, so N-11a needs its own mapper. A 19794-5 or CBEFF face record has no Claim 169 code |
| F19 | The recorded claim-169 CWT is tag 61 around tag 18. Its claims are `[1, 4, 5, 6, 169]` (iss, exp, nbf, iat, 169) and its protected header is `[1, 4]` (alg, kid) | `goldens/legacy-develop/issuance/claim169-cwt-summary.json` | This is the layout N-11b reproduces |
| F20 | MOSIP's own national-ID VC (detail below) carries multilingual arrays, a `YYYY/MM/DD` date and a JPEG face, never CBEFF | the three test sources listed below | This is the source shape for D-N28. The templates map it to Claim 169 |
| F21 | Certify's documented Claim 169 face QR uses `"Face": {"Data": "${face}", "Data format": "Image", "Data sub format": "JPEG"}` (key 62, format 0, sub-format 1). Its examples pass `Date Of Birth: "1990-01-01"` through unchanged | [Claim_169_QR_Code_Support.md](../technical_docs/Claim_169_QR_Code_Support.md) §5, §9; `Claim169QrListener.beforeRender` (`getMappedData` with `CLAIM_169_KEY_MAPPER`/`VALUE_MAPPER`) | MOSIP practice puts the JPEG face in key 62 (D-N12). Whether the legacy pass-through date matches the specification's date format is something N-01 records (confirm). The legacy path stays untouched (rule 1) |
| F22 | MOSIP `vc-verifier` 1.9.0 `CwtVerifier` (detail below) requires tag 61 and an `iss` claim, and fetches keys from `<iss>/.well-known/jwks.json` | `javap -v` on `vcverifier-jar-1.9.0.jar` | A Claim 169 QR verifiable by Inji Verify needs an https `iss` with a JWKS at that path (D-N33). Today's keymanager-signed QR (F19) carries `iss` and `kid` |
| F23 | `kernel-biometrics-api` 1.3.0 (`CbeffValidator`, `CbeffUtil`, `BiometricType`) is a **compile dependency of certify-service**. `mosip-cbeff.xsd` is the ISO/IEC 19785-3 ed-2 BIR schema, and only mimoto uses it (`mimoto-default.properties:158`). Neither names a face data-block standard | `certify-service/pom.xml:321-325`; `docker-compose/docker-compose-injistack/config/mosip-cbeff.xsd` | MOSIP's CBEFF code is inside the issuer runtime, so it cannot be an independent oracle. "MOSIP uses ISO/IEC 19794-5:2011 inside CBEFF" comes from MOSIP's biometric specification, not from this checkout (confirm) |
| F24 | The file data source serves only top-level `binary-fields` as base64url without padding | `FileCredentialDataSource` javadoc (D10) | The holder file's `encodedPhoto` is a top-level binary field. Templates build the nested `face` entry |

**F18 detail: what PixelPass 0.8.0 maps.**

- **Keys:**
  - 1 ID, 2 Version, 3 Language
  - 4 Full Name, 5 First Name, 6 Middle Name, 7 Last Name
  - 8 Date of Birth, 9 Gender, 10 Address
  - 11 Email ID, 12 Phone Number, 13 Nationality, 14 Marital Status, 15 Guardian
  - 16 Binary Image, 17 Binary Image Format, 18 Best Quality Fingers
  - 50 to 65 biometrics; 62 is Face
- **Biometric entry sub-keys:** 0 Data, 1 Data format, 2 Data sub format, 3 Data issuer.
- **Value codes:**
  - Gender: Male 1, Female 2, Others 3.
  - Marital Status: Unmarried 1, Married 2, Divorced 3.
  - Binary Image Format: JPEG 1, JPEG2 2, AVIF 3, WEBP 4.
  - Data format: Image 0, Template 1, Sound 2, Bio Hash 3.
  - Image sub-format: PNG 0, JPEG 1, JPEG2000 2, AVIF 3, WEBP 4, TIFF 5, WSQ 6.
  - Template sub-format: ANSI 378 0, ISO 19794-2 1, NIST 2.
  - Sound sub-format: WAV 0, MP3 1.
- **Key matching** is case-insensitive (`MapperUtilKt` lower-cases keys).

**F20 detail: what MOSIP's national-ID VC looks like.**

- **Credential:** `MOSIPVerifiableCredential`, display name "MOSIP National ID".
- **Subject fields:**
  - multilingual `[{value, language}]` arrays: `fullName`, `gender`, `province`, `region`, `city`;
  - plain values: `dateOfBirth` (from eSignet `birthdate`), `phone`, `email`, `postalCode`;
  - `UIN` or `VID`, chosen by the value's length;
  - images: `face` and `compressedFace`;
  - QR codes: `claim169.{identityQRCode, faceQRCode, ...}`.
- **Mock identity record** fields: `individualId`, `givenName`, `familyName`, `fullName`, `gender` (`"female"`), `dateOfBirth` (`"1999/10/21"`), `streetAddress`, `locality`, `region`, `postalCode`, `country`, and `encodedPhoto` (a `data:image/jpeg;base64` URL). Languages are ISO 639-3 (`eng`, `fra`, `ara`).
- **Sandbox schema values:** `fullName`, `firstName`, `dateOfBirth=1996/01/01`, `gender=MLE`, `addressLine1`/`2`/`3`, `region`, `province`, `city`, `zone`, `postalCode`, `phone`, `email`, `residenceStatus=NFR`, `UIN`, `IDSchemaVersion`.
- **Sources:**
  - `api-test/src/main/resources/injicertify/VCIMosipID/AddCredentialConfigMosipId/AddCredentialConfigurationForMosipid.hbs` and `AddCredentialConfiguration.yml`
  - `docs/postman_collections/authorization_code_flow/data_provider_plugin/inji-certify-with-mock-identity.postman_collection.json`, lines 269 and 942 (the `MockVerifiableCredential` template, base64-decoded)
  - `api-test/src/main/resources/config/valueMapping.properties` and `api-test/src/main/resources/config/Authorization/requestIdentity.json`

**F22 detail: how `vc-verifier` 1.9.0 checks a CWT.**

- It requires tag 61 ("Invalid CWT: missing required CBOR tag 61").
- It requires an `iss` claim ("Missing issuer (iss) claim") using the http, https or did scheme.
- For https it fetches keys from `<iss without a trailing slash>/.well-known/jwks.json` and picks the protected-header `kid`.
- It verifies with Authlete `COSEVerifier`.

## 2. Standards and exact clauses

Clauses marked **(confirm)** were not readable from this checkout. N-01 reads and pins them before any code depends on them.

### 2.1 mdoc and the mDL

- ISO/IEC 18013-5:2021:
  - 7.2.1 Table 5: `portrait` bstr (JPEG or JPEG 2000; this issuer issues JPEG only, decision 2026-11-13); `portrait_capture_date` tdate; `biometric_template_xx` bstr with xx in {face, finger, signature_sign, iris} (per Multipaz `DrivingLicense`).
  - 7.2.2 and 7.2.3 portrait and biometric-template requirements **(confirm the referenced standard and any CBEFF wrapper)**.
  - 9.1.2.4 MSO and `x5chain`; 9.1.2.5 digests.
  - Annex B (2021 tables, D11): IACA and Document Signer profiles.
- ISO/IEC 18013-5 second edition (DIS), 12.3.6.3: the status list for mdoc is a CWT (already M-11).
- RFC 9360 (`x5chain`, label 33); RFC 9052 (COSE_Sign1); HAIP 1.0 Final (24 December 2025): no trust anchor in `x5chain` or `x5c`.

### 2.2 SD-JWT VC

- **SD-JWT VC draft.** The codebase pins no draft (none cited in `docs/design`). The output matches draft -06 or later: `typ dc+sd-jwt`, `vct`, `cnf`, `iss`. N-01 pins the current `draft-ietf-oauth-sd-jwt-vc` revision.
- **`iss` and `x5c`.** -08 3.5 (December 2024) says: a recipient that supports X.509 certificates, when `iss` is an HTTPS URI, MUST validate the `x5c` chain and "ensure that the iss value matches a uniformResourceIdentifier SAN entry of the end-entity certificate or that the domain name in the iss value matches the dNSName SAN entry of the end-entity certificate"; there is no DNS-URI (RFC 4501) condition in it.
  - Later revisions drop the SAN rule: -28 2.5 makes the end-entity certificate's subject the issuer, leaves `iss` unauthenticated by `x5c`, and lets a recipient reject an `iss` its policy does not bind to the certificate (N-01 pins the revision; the N-02a gate enforces -28, decision log 2026-12-07).
  - The design satisfies every reading: a URI SAN equal to `iss` and a dNSName SAN equal to its host (D-N15); the gate accepts either (R3).
- **Type Metadata** (same draft) **(confirm per pinned revision)**:
  - `vct` URL retrieval (direct, or a `.well-known/vct` path);
  - `vct#integrity` (an SRI value over the Type Metadata document);
  - whether `schema_uri` and its integrity value survive (later revisions may have removed embedded schemas);
  - the `claims` entries (`path`, `sd`, `mandatory`, `display`).
- **SD-JWT core** (draft-ietf-oauth-selective-disclosure-jwt, now an RFC **(confirm number)**): disclosures, `_sd`, `_sd_alg`. The KB-JWT carries `typ kb+jwt`, `iat`, `aud`, `nonce` and `sd_hash`.
- **RFC 7800 `cnf`.** SD-JWT VC recommends a JWK in `cnf`. HAIP 1.0's SD-JWT VC profile **(confirm clause: `cnf.jwk`, `x5c` present, no anchor)**.
- OpenID4VCI 1.0 Final, Appendix A.3 (`dc+sd-jwt`) and A.2 (`mso_mdoc`).

### 2.3 National ID attribute set (profile `claim169-1`)

N-01 confirms this section against the pinned Claim 169 specification and the IANA entry, and records every difference.

**Why not the EU PID Rulebook.** The EU PID Rulebook (ARF Annex 3.01) was the other candidate: it defines both encodings (mdoc `eu.europa.ec.eudi.pid.1`, SD-JWT VC `urn:eudi:pid:1`) and Multipaz 0.102.0 types it as `EUPersonalID`. The owner chose the MOSIP ID schema (D-N1) because the issuer is a MOSIP product, MOSIP countries are its deployments, and Claim 169 is the identity vocabulary MOSIP publishes and Certify already carries (F13, F21). The cost is that no ready-made typing oracle exists, so this programme publishes its own CDDL and JSON Schema and cross-checks them with a MOSIP decoder (R18, R20), and that wallets may not render a custom docType or `vct` (R17). No PID namespace is added beside ours (D-N30).

#### 2.3.1 Naming

| Item | Value | Why |
| --- | --- | --- |
| mdoc docType | `in.co.loremipsum.demo.nationalid.1` | Reverse DNS of a domain we control (`loremipsum.co.in`), `demo` in the name, version suffix as in `org.iso.18013.5.1`. Contains neither "mosip" nor "gov" |
| mdoc namespace | `in.co.loremipsum.demo.nationalid.1` (one namespace) | Same string as the docType, the convention ISO and EU docTypes follow. Document metadata (`issuingAuthority`) sits in the same namespace and is marked "not Claim 169" in the profile |
| SD-JWT `vct` | `https://pki.loremipsum.co.in/vct/demo-national-id/v1.json` | An https `vct` lets wallets and the Pages verifier fetch Type Metadata. Pages serves `.json` as `application/json` (S-01 checks with `curl -I`); a path without an extension would come back as `application/octet-stream`. The custom domain keeps the URL stable (D-N6 logic). The document is immutable: a change means a new `v2.json` and a new `vct` |
| JSON Schema / CDDL | `…/vct/demo-national-id/v1.schema.json`, `…/v1.cddl` | Published next to the Type Metadata. The schema is referenced from the Type Metadata only if the pinned SD-JWT VC revision still defines `schema_uri` (confirm) |
| Configuration ids | `in.co.loremipsum.demo.nationalid.1` (mso_mdoc); `in.co.loremipsum.demo.nationalid.1.dc_sd_jwt` (dc+sd-jwt). Scopes equal the ids | mDL precedent: `config/mdl/mdl-configuration.json` uses `id = scope = doctype`. Valid RFC 6749 scope tokens (no `+`, no space) |
| Element and claim names | Claim 169's camelCase names, identical in both encodings | One table, one schema source, a lossless Claim 169 mapping, and names MOSIP-ecosystem verifiers recognise (MOSIP's VC already uses `fullName`, `dateOfBirth`, `gender`, `phone`, `email`, `face`). The exact spellings come from the owner's list of the Claim 169 data model and are **(confirm)**; PixelPass 0.8.0 only confirms the integer keys and English labels (F18) |
| Display | "Demo National ID (TEST ONLY)"; description "Test credential using MOSIP Claim 169 attribute names. Not issued by MOSIP or any government." | D-N3 |

#### 2.3.2 Value conventions (D-N29)

- **Dates.** `dateOfBirth` is an ISO `full-date`:
  - mdoc: `#6.1004(tstr)`, typed `FULL_DATE`;
  - SD-JWT: a JSON string with schema `format: date`.
  - Source data in MOSIP's `YYYY/MM/DD` is normalised in the template and checked by the formatter.
  - The N-11a Claim 169 mapping writes the specification's QR date format (stated as `YYYYMMDD`, confirm).
- **Codes.** Claim 169 integer codes are used as-is (F18):
  - `gender`: 1 Male, 2 Female, 3 Others. The element is deliberately not named `sex`, which in ISO 18013-5 means ISO/IEC 5218 codes with different values.
  - `maritalStatus`: 1 Unmarried, 2 Married, 3 Divorced.
  - `photoFormat`: 1 JPEG, 2 JPEG 2000, 3 AVIF, 4 WEBP. This issuer accepts 1 only (the 2026-11-13 JPEG-only decision, extended).
  - Biometric `format`: 0 Image; `subFormat`: 1 JPEG.
- **Countries:** ISO 3166-1 alpha-2 (`IN`) for `nationality` and `countryOfIssuance`. Confirm that Claim 169 allows alpha-2; if it mandates alpha-3, use `IND` in both encodings.
- **Languages:** ISO 639-3 (`eng`, `kan`), as MOSIP data already uses (F20). Confirm that Claim 169 uses 639-3.
- **Address:** one `tstr`, lines separated by `\n` (Claim 169, confirm). The template joins MOSIP's `addressLine1`/`2`/`3`, `city`, `province`, `region` and `postalCode`, in that order, skipping empty parts.
- **Multilingual values:** primary-language values go in the base fields, with the language in `language`. One secondary full name goes in `secondaryFullName` plus `secondaryLanguage`, as Claim 169 does. MOSIP's `[{language, value}]` arrays are never carried as-is.

#### 2.3.3 The attribute table

- **"SD" is the SD-JWT disclosure policy:** "always" means a separate disclosure; "never" means a plain claim.
- **In the mdoc, every element is its own IssuerSignedItem**, so every element is selectively disclosable by construction.
- **"Demo"** says whether the three fictional demo holders carry the attribute.

| Claim 169 key, PixelPass label | Meaning | MOSIP ID source (F20) | Element / claim name (confirm spelling) | mdoc CBOR type | SD-JWT JSON type | Mandatory | SD | Demo |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 "ID" | Unique identity number | `UIN` / `VID` / `individualId` | `id` | tstr | string | yes | always | yes: `TEST-NID-0001`… (never a valid UIN or Aadhaar shape) |
| 2 "Version" | Version of the ID data (confirm meaning) | `IDSchemaVersion` (confirm equivalence) | `version` | tstr | string | no | never | yes `"1.0"` |
| 3 "Language" | Language of the primary text fields | language tag of the MOSIP value arrays | `language` | tstr, ISO 639-3 | string `^[a-z]{3}$` | yes | never | `eng` |
| 4 "Full Name" | Full name | `fullName[language=primary]` | `fullName` | tstr | string | yes | always | yes |
| 5 "First Name" | Given name | `firstName` / `givenName` | `firstName` | tstr | string | no | always | yes |
| 6 "Middle Name" | Middle name | (not in the sandbox data, confirm) | `middleName` | tstr | string | no | always | no |
| 7 "Last Name" | Family name | `familyName` / `lastName` | `lastName` | tstr | string | no | always | yes |
| 8 "Date of Birth" | Date of birth | `dateOfBirth` `YYYY/MM/DD` | `dateOfBirth` | full-date (tag 1004) | string, `format: date` | yes | always | yes |
| 9 "Gender" | Gender | `gender` (`MLE`/`FLE`/`OTH` codes or `[{language,value}]`; `FLE`/`OTH` confirm) | `gender` | uint ∈ {1,2,3} | integer, enum [1,2,3] | no | always | yes |
| 10 "Address" | Postal address | `addressLine1..3`, `city`, `province`, `region`, `postalCode` | `address` | tstr (`\n` lines) | string | no | always | yes |
| 11 "Email ID" | Email | `email` | `email` | tstr | string | no | always | yes (`@example.org`) |
| 12 "Phone Number" | Phone | `phone` | `phone` | tstr, E.164 (confirm) | string `^\+[1-9][0-9]{6,14}$` | no | always | yes (reserved test range, confirm) |
| 13 "Nationality" | Nationality | (country-configured) | `nationality` | tstr alpha-2 | string `^[A-Z]{2}$` | no | always | yes `IN` |
| 14 "Marital Status" | Marital status | (country-configured) | `maritalStatus` | uint ∈ {1,2,3} | integer enum | no | always | no (gate sample only) |
| 15 "Guardian" | Guardian name or id (confirm) | (country-configured) | `guardian` | tstr | string | no | always | no |
| 16 "Binary Image" | Photo | `encodedPhoto` | `photo` | bstr (JPEG) | string, `contentEncoding: base64`, `contentMediaType: image/jpeg` | no | always | **no** (D-N12: the face travels in `face`) |
| 17 "Binary Image Format" | Photo format | none | `photoFormat` | uint, = 1 | integer const 1 | required when `photo` is present | always | no |
| 19 (not in PixelPass 0.8.0) | Full name, secondary language | `fullName[language=secondary]` | `secondaryFullName` | tstr | string | no | always | one holder (`kan`) |
| 20 (not in PixelPass 0.8.0) | Secondary language | the secondary language tag | `secondaryLanguage` | tstr, ISO 639-3 | string | required when key 19 is present | never | with key 19 |
| 21 | Location code (Open Location Code, confirm) | none | `locationCode` | tstr | string | no | always | no |
| 22 | Legal status (confirm meaning) | `residenceStatus` (confirm equivalence) | `legalStatus` | tstr | string | no | always | only if N-01 confirms the meaning |
| 23 | Country of issuance | deployment constant | `countryOfIssuance` | tstr alpha-2, **equal to the DSC subject `C`** | string `^[A-Z]{2}$` | yes | never | `IN` |
| 62 "Face" (sub-keys 0 Data, 1 Data format, 2 Data sub format, 3 Data issuer) | Face biometric | `encodedPhoto` / `face` / `picture` | `face` = array of `{data, format, subFormat, issuer?}` | array (1..n) of map {`"data"`: bstr, `"format"`: uint, `"subFormat"`: uint, `"issuer"`?: tstr} | array of objects {`data`: base64 string, `format`: 0, `subFormat`: 1, `issuer`?: string} | yes | always (one disclosure for the whole array) | yes: one entry, format 0, sub-format 1, a 240x320 synthetic JPEG |
| (not Claim 169) | Issuing authority | none | `issuingAuthority` | tstr containing "TEST ONLY" | string | yes | never | "Lorem Ipsum Demo National ID Authority (TEST ONLY)" |

**Excluded from v1:**

- Key 18 (best-quality fingers) and keys 50 to 61 and 63 to 65 (fingers, iris, palms, voice): this programme issues no such biometrics.
- Document issue and expiry dates: Claim 169 defines none, a MOSIP UIN does not expire, and credential validity is the envelope's (mdoc `validityInfo`; SD-JWT `iat`/`exp`).
- Age attestations: not in Claim 169.

**SD-JWT envelope claims, all plain:** `iss`, `vct`, `vct#integrity` (SRI of the Type Metadata, computed by N-09; confirm the claim name in the pinned revision), `cnf` (`jwk`, D-N14), `iat`, `exp` (validity P30D), and `status`.

**Type Metadata (`v1.json`)** carries:

- `vct`, `name` and `description` (TEST ONLY), and `display` (en, simple rendering);
- `claims`: one entry per row above with `path`, `display.label`, `sd` (`always` or `never`) and `mandatory`;
- `schema_uri` and its integrity value, only if the pinned revision keeps them.

All field names follow the pinned revision (confirm). The source of truth is the issuer repository (D-N34). Pages publishes byte-identical copies.

### 2.4 Status lists (draft-ietf-oauth-status-list-21)

As M-11 recorded ([M-11 plan](./wp/M-11-status-list-under-iaca.md)):

- §5.1 JWT `typ statuslist+jwt`; §5.2 CWT.
- §8.2 the Status Provider MUST use the content type `application/statuslist+jwt` or `+cwt`.
- §8.3 `sub` equals the referenced `uri`, and `exp` is checked.
- §10 EKU `id-kp-oauthStatusSigning` = `1.3.6.1.5.5.7.3.45`.
- §11.3 the same key or `x5chain` as the referenced token may sign the list.

### 2.5 X.509

- RFC 5280: 4.2.1.6 SAN; 4.2.1.13 CRL distribution points (several names in one DistributionPoint are alternative locations of the same CRL); section 5 CRL (cRLNumber monotonic, `nextUpdate`); 6.3.
- RFC 2585 (`application/pkix-crl`).

### 2.6 Biometrics and images

**The mDL face record (ISO/IEC 19794-5:2005).**

- ISO/IEC 19794-5:2005 (with Amd 1:2007 and Amd 2:2009), Face Image Data. Expected layout **(confirm the clause numbers)**:
  - General header, 14 bytes: format identifier `FAC\0`, version `010\0`, record length (4 bytes), number of face images (2 bytes).
  - Per face, Facial Information, 20 bytes: data length, feature-point count, gender, eye colour, hair colour, property mask, expression, pose angles and their uncertainty.
  - 8 bytes per feature point.
  - Image Information, 12 bytes: face image type, image data type (0 JPEG), width, height, colour space, source type, device type, quality.
  - Then the image bytes. A header of 46 bytes with no feature points.
- **Face image type: use full frontal (1), not token (2).** Token frontal asserts the geometric normalisation of the standard's token-image clause (eye positions at fixed coordinates). A procedurally drawn face is token only if the generator guarantees that geometry (D-N13).
- ISO/IEC 19794-5:2011 (version `030\0`) is the edition MOSIP's biometric specifications use inside CBEFF (ISO/IEC 19785-3; `docker-compose/docker-compose-injistack/config/mosip-cbeff.xsd`; confirm, F23). ISO/IEC 39794-5:2019 is the successor, which ICAO 9303 is moving DG2 to **(confirm ICAO dates)**.
- ISO/IEC 10918-1 (JPEG), JFIF (ISO/IEC 10918-5).

**The national-ID face (D-N12).** The options compared:

- **(a)** A JPEG face only.
- **(b)** An ISO/IEC 19794-5:2005 face record in an element of our namespace.
- **(c)** A CBEFF-wrapped ISO/IEC 19794-5:2011 record, as MOSIP stores faces internally.

**Decision: (a).** Carry one JPEG (ISO/IEC 10918-1, JFIF, 240x320 synthetic, D-N13) as Claim 169's `face` entry `{data: <JPEG>, format: 0 (Image), subFormat: 1 (JPEG)}`. Do not populate `photo`. The mDL is unchanged: it keeps the JPEG `portrait` plus the 19794-5:2005 `biometric_template_face` built by `$_bio.faceRecord` (D-N10, D-N11, N-07).

| Criterion | (a) JPEG in `face` | (b) 19794-5:2005 record | (c) CBEFF plus 19794-5:2011 |
| --- | --- | --- | --- |
| Expressible in the vocabulary | Yes. Image (0) / JPEG (1) are Claim 169 codes (F18), and Certify's documented face QR uses exactly this (F21) | No code. Claim 169's template sub-formats are fingerprint-only (ANSI 378, ISO 19794-2, NIST). It would need a vendor sub-format (range confirm) that no verifier reads | No code for CBEFF or for a face template |
| What MOSIP itself exports | Matches. MOSIP VCs and QRs carry a JPEG (`encodedPhoto` data URL, `"Face": "$picture"`, F20/F21). CBEFF stays inside MOSIP's ID repository and authentication (confirm in MOSIP's biometric specification) | No | Matches MOSIP's internal storage, not its credentials |
| Independent decoder | Pillow (harness, smoke), the browser image decoder (Pages), and the Claim 169 decoder for the codes (N-11a). The issuer's ImageIO check is ours | JMRTD (`FaceInfo`, test scope), as for the mDL | None independent: MOSIP's CBEFF code (`kernel-biometrics-api`) is on the issuer's runtime classpath (F23). JMRTD reads ICAO's binary CBEFF in DG2, not MOSIP's XML BIR; its 2011-edition (`030`) support is (confirm) |
| Size | about 8 to 12 KB once | about 46 bytes more, plus a second copy if `photo` is also carried | XML plus base64 inflates it by about 1.4x, plus the second copy |
| Requirement 3 ("ISO-standard face as the biometric part") | ISO/IEC 10918-1 face image in the biometric slot the vocabulary defines | Stronger form, wrong slot | Stronger form, unverifiable |

**Why the national ID differs from the mDL on purpose:**

- For the mDL, ISO/IEC 18013-5 Table 5 defines `biometric_template_face`, so the 19794-5 record goes where the standard defines it.
- For the national ID, Claim 169 defines a face entry with image codes, so the JPEG goes there.
- `certify-biometrics` keeps the edition behind an enum. If a MOSIP deployment later needs (c), add `Edition.ISO_19794_5_2011` and a CBEFF wrapper (deferred, section 11).

**Validation (N-08a, N-09).**

- Each `face` entry must have format 0 and sub-format 1.
- `data` must pass `portraitIsAJpeg`: SOI/EOI present, at most 1 MiB and 4096x4096, decodes with no warning.
- Any other format or sub-format is refused as `claim169.face:unsupportedFormat`.
- In SD-JWT, `data` must be standard base64 (RFC 4648 §4). base64url is refused because JSON Schema `contentEncoding: base64` means standard base64.

### 2.7 QR and Claim 169

- ISO/IEC 18004:2015 capacities, version 40: byte mode L 2953 / M 2331 / Q 1663 / H 1273 bytes; alphanumeric L 4296 characters.
- **MOSIP Claim 169** (CWT claim 169, RFC 8392; zlib, RFC 1950; Base45, RFC 9285) is the national ID's attribute vocabulary as well as its QR format. N-01 pins, all **(confirm)**:
  - the specification version (one that defines keys 19 to 23);
  - the IANA CWT Claims registry entry;
  - the date, phone, nationality and address formats;
  - the face key and format codes and the vendor sub-format range.
- **Confirmed locally (F18):** the integer keys 1 to 18 and 50 to 65, the code tables, and that there is no face-template code.
- OpenID4VP 1.0 Final (9 July 2025): response modes; Appendix A (DC API); B.2.6.1 and B.2.6.2 handovers.

### 2.8 Schemas

- JSON Schema 2020-12 (`format: date`, `contentEncoding`, `contentMediaType`).
- CDDL: RFC 8610, plus RFC 8943 (tag 1004, `full-date`).
- RFC 2397 (data URL), used only for the MOSIP source field `encodedPhoto` (F20), never in a credential.

## 3. Decisions (owner, 2026-12-05)

Each row lists the options and the decision the owner took on 2026-12-05 (D-N1 as (b), refined; every other row as recommended). Rows marked * block the first package that needs them. The decision log in [12-risks-and-decisions.md](./12-risks-and-decisions.md) holds the same rows.

| # | Question | Options | Decision |
| --- | --- | --- | --- |
| D-N1* | National-ID schema | (a) EU PID Rulebook, both encodings; (b) MOSIP ID schema; (c) (a) plus a Claim 169 QR mapping | **(b)**, refined: Claim 169 is the normative attribute vocabulary and code set, and the MOSIP identity-schema shape is the source data mapped by templates (D-N28). The MOSIP identity schema is configured per country, so it is cited only as the source shape (F20). Why not PID: section 2.3 |
| D-N2* | Claim 169 version and attribute subset | (a) only what PixelPass 0.8.0 knows (keys 1 to 18, 62); (b) keys 1 to 17, 19 to 23 and 62 from the latest published specification; (c) every key, including other biometrics | **(b)**, pinned by N-01. Key 18 and the other biometrics are excluded because this programme issues no fingerprint, iris or voice data. (a) loses `countryOfIssuance` and the secondary-language name |
| D-N3 | Issuer identity in the national ID | (a) `countryOfIssuance` `IN`, `issuingAuthority` "Lorem Ipsum Demo National ID Authority (TEST ONLY)", ids `TEST-NID-…`; (b) a user-assigned code such as `XX` | **(a).** It matches the IACA and DSC `C=IN` (the DSC country check, N-08a). (b) needs a second IACA (rejected by D-N4 and D-N9). Never use "MOSIP", "Government", "UIDAI" or "Aadhaar" in any issuer, display or authority string. The description may say "uses MOSIP Claim 169 attribute names" |
| D-N4* | Who signs the national-ID mdoc | (a) a new DSC `nid-dsc@2026-12` (CN "Lorem Ipsum Demo National ID DSC (TEST ONLY)") under the existing offline IACA; (b) reuse `mdl-dsc`; (c) a second IACA | **(a).** One ceremony, independent rotation, and its own CWT status lists (M-11e). EKU `1.0.18013.5.1.2`, as for the mDL. Whether ecosystems use the mDL DS EKU for other mdoc docTypes is (confirm) |
| D-N5* | SD-JWT PKI | (a) a new offline SD-JWT issuer CA (generic RFC 5280 profile) plus a signer; (b) the IACA issues the SD-JWT signer; (c) x509-file dev CA | **(a)**. (b) mixes purposes under an Annex B root that wallets pin for mdoc only, and `certify-pki` validates only Annex B. (c) is not a production trust anchor |
| D-N6* | SD-JWT CA CRL distribution point (baked in for the CA's life, about 10 years) | (a) Pages under a custom domain, e.g. `https://pki.loremipsum.co.in/sd-jwt-issuer/<id>.crl`; (b) the issuer, generalising M-08 to `/v1/certify/pki/<purpose>/<id>.crl`; (c) both URIs in one DistributionPoint | **(a)**, with the issuer mirroring the CRL (N-05). The CRL is signed offline either way, so the issuer adds no freshness; Pages is more available than the Mac mini behind a tunnel. **Never a `github.io` URL**: a repository rename or move breaks every certificate. (c) is valid RFC 5280, but OpenSSL's download uses the first URI only, so (c) only helps if Pages is first |
| D-N7 | Signer of the SD-JWT status list | (a) now: `certify.status.token-status-list.key-ref=x509-file:nid-sdjwt`, then N-06 binds JWT lists to the signer of the credential that references them; (b) a dedicated status signer with EKU `.45` under the SD-JWT CA; (c) leave keymanager's key | **(a)**. On this deployment no other JWT-list user exists: the mDL uses CWT lists and Farmer uses Bitstring. TSL §11.3 allows the same key. (b) also needs N-04a's status-signer profile and verifier trust configuration. (c) does not chain |
| D-N8 | Where status lists live | (a) issuer-served, Pages keeps dated snapshots; (b) Pages only | **(a)**. A static host cannot flip a revocation bit without a re-signed republish, which needs the signer key. It cannot send the content type TSL §8.2 requires (F16). And a snapshot's `exp` makes it invalid within hours |
| D-N9* | The live mDL PKI and Pages | (a) mirror the IACA, DSC and CRL on Pages and keep the issuer CRL distribution point; (b) re-issue the IACA with a Pages distribution point; (c) a separate sample PKI for Pages | **(a)**. (b) breaks every configured trust (EUDI `issuer_chain`, Paradym Trusted Entities, the published sha256) and forces reissue of all mDLs. (c) publishes samples that are not what wallets hold |
| D-N10* | 19794-5 edition (mDL record) | (a) 19794-5:2005 (`010`); (b) 19794-5:2011 (`030`, MOSIP CBEFF); (c) 39794-5:2019 | **(a)**: what ICAO DG2 has carried for two decades and what JMRTD (the independent decoder) reads. The codec keeps the edition behind an enum, so (b) can follow |
| D-N11* | Where the mDL face record is made | (a) a template helper at issuance (`$_bio.faceRecord(...)`, new path only); (b) the data source supplies a pre-built file; (c) the formatter derives it from `portrait` | **(a)**. Templates are the mapping layer (decision 2026-09-18); it works for every data source and format; a real registry that supplies CBEFF can convert there too. The formatter still validates the result (N-07) |
| D-N12 | Biometric in the national ID | (a) JPEG only, in Claim 169 `face` (format 0, sub-format 1); (b) a 19794-5:2005 record in our namespace; (c) CBEFF plus 19794-5:2011 | **(a)** (section 2.6). The mDL keeps 19794-5:2005 |
| D-N13 | Synthetic faces | 240x320 baseline JPEG, procedural (never a real person, never downloaded), a small "SPECIMEN" mark outside the face area, deterministic per seed; regenerate the mDL portraits too | **Yes to all.** Regenerating the mDL portraits is a demo-data change (issued mDLs keep theirs). Face image type full frontal unless the generator guarantees token geometry. The national-ID holders get faces from the same generator with new seeds |
| D-N14* | SD-JWT `cnf` | (a) `cnf.jwk` opt-in per configuration (`formatConfig.holderBinding: "cnf-jwk"`), default unchanged; (b) switch the `/oid4vci` default | **(a)**. Rule 1; existing configurations keep `cnf.kid` |
| D-N15* | SD-JWT `iss` and SAN rule | enforce (refuse before signing) or warn | **Enforce once an `sd-jwt-issuer` trust anchor is configured** (the D16 pattern): URI SAN equal to `iss` or dNSName equal to its host; leaf not self-signed; no anchor in `x5c`; chain to the anchor; CRL not stale or revoking. Without anchors, nothing changes |
| D-N16* | Requirement 7 (QR) | (a) Pages verifier plus reference QR; (b) plus Claim 169 QR; (c) plus a DC API experiment on the Pages verifier; (d) self-hosted Inji Verify interop | **(a) now, (b) as phase 4 (N-11b, S-06), (c) and (d) deferred** (section 6) |
| D-N17 | QR decoding library | (a) native `BarcodeDetector` plus the `barcode-detector` polyfill (zxing-wasm, maintained); (b) jsQR 1.4.0 (no release since 2021, the P5-03g choice); (c) html5-qrcode (no release since 2023) | **(a)**, and recommend P5-03g adopt the same, so one library is pinned and vendored |
| D-N18* | Samples repository and domain | repo `jainhitesh9998/vc-trust-samples`, Pages from `main`; custom domain `pki.loremipsum.co.in` (Cloudflare CNAME, DNS-only) | **Yes.** A new public repository. Creating it is a push outside the fork; the owner gave the go-ahead with this decision |
| D-N19 | Automation in the samples repo | a scheduled workflow commits status snapshots and results with `GITHUB_TOKEN` (`contents: write`); no secrets | **Yes.** It touches only public data. Anything that opens a key runs on the Mac mini only |
| D-N20 | Claim 169 QR delivery (only with D-N16 (b)) | (a) `certify-cli claim169 issue` (product CLI over `certify-signing` and the x509 key); (b) a new issuer endpoint; (c) embedded in the SD-JWT | **(a)**. (c) defeats selective disclosure: a full identity QR inside an SD credential discloses everything. (b) adds a surface. Sign with `kid` = certificate thumbprint, without `x5chain` (size, section 6), and with the `iss` of D-N33 |
| D-N21 | JMRTD (LGPL-3.0) as a test-scope 19794-5 oracle | yes, in a test-only module (never shipped), or no | **Yes**: the M-01 pattern (`maven.deploy.skip`, `check-runtime-classpath.sh` unchanged) |
| D-N22* | SD-JWT gate libraries | (a) Multipaz `SdJwt`/`SdJwtKb` 0.102.0 (already pinned) plus OWF `sd-jwt` (Python) in CI; (b) add EUDI `eudi-lib-jvm-sdjwt-kt` | **(a)**; (b) only if (a) cannot express a check |
| D-N23 | SD-JWT signer EKU | none, or a private OID | **None** (RFC 5280: no EKU means no restriction); HAIP names none **(confirm)**. Profile: KU `digitalSignature` critical; validity at most 457 days |
| D-N24* | How the national-ID data model is enforced | (a) built in, keyed by our docType or `vct`; (b) a built-in named profile `claim169-1` that a configuration opts into with `formatConfig.dataModel` (mdoc: plus `namespace`), strict when declared; (c) configuration `elementTypes` (D6) only | **(b).** (a) puts a demo deployment's name into the product. (c) has no mandatory-set, code or face checks. With (b), any MOSIP country can issue its own docType and `vct` on the same profile. An `elementTypes` override may not change a profile type (as D6). Opt-in, so no existing deployment changes; one `Releases.md` feature line |
| D-N25* | Names | docType and namespace `in.co.loremipsum.demo.nationalid.1`; (a) Claim 169 camelCase names in both encodings; (b) snake_case (ISO and OIDC style) | **(a)** (section 2.3.1). One table and a lossless Claim 169 mapping; MOSIP verifiers recognise the names. Spellings are (confirm) in N-01 |
| D-N26* | SD-JWT `vct` | (a) https on Pages, `https://pki.loremipsum.co.in/vct/demo-national-id/v1.json`, with Type Metadata, JSON Schema, CDDL and `vct#integrity`; (b) a URN, e.g. `urn:in.co.loremipsum:demo:national-id:1`; (c) https on the issuer host | **(a).** It resolves without an issuer endpoint, survives the Mac mini being down, and its content type is right. (b) cannot be resolved. (c) adds a public surface. If the pinned revision still uses a `.well-known/vct` path, publish a byte-identical copy there too (`.nojekyll`) (confirm) |
| D-N27 | Configuration ids | (a) `in.co.loremipsum.demo.nationalid.1` and `in.co.loremipsum.demo.nationalid.1.dc_sd_jwt`; (b) descriptive ids (`demo-national-id-mdoc` and `-sd-jwt`) | **(a).** It follows the mDL precedent (id = scope = docType) and the ids are valid scope tokens |
| D-N28 | Shape of the demo holder data | (a) the MOSIP identity shape (multilingual arrays, `YYYY/MM/DD`, `MLE` codes, `addressLine*`, `UIN`, `encodedPhoto`), mapped by templates; (b) already in Claim 169 shape | **(a).** Templates are the mapping layer (decision 2026-09-18). It shows what a MOSIP country's data source returns becoming Claim 169, and the formatter refuses bad mappings |
| D-N29* | Value encodings | dates full-date or Claim 169's QR date format; Claim 169 integer codes or text; alpha-2 or alpha-3 | **ISO full-date in both credentials; Claim 169 integer codes; alpha-2; ISO 639-3** (section 2.3.2). Conversions to the QR's own formats happen only in N-11a |
| D-N30 | Also map to `org.iso.18013.5.1` or EU PID names | (a) no; (b) a second namespace with identical-meaning elements | **(a).** Verifiers request elements per docType, so a PID namespace inside our docType is never matched by a PID request. It duplicates values and the face (about 10 KB) and gives two sources of truth, and `gender` (Claim 169) and `sex` (ISO/IEC 5218) codes disagree. A later ISO/IEC 23220 photo-ID mapping is a separate docType, if ever |
| D-N31* | When Claim 169 work happens | (a) all in phase 4; (b) split: N-11a (mapping plus independent decode, phase 1) and N-11b (signed QR, CLI, JWKS, S-06, phase 4 optional) | **(b).** N-11a is the vocabulary's only third-party semantic oracle and pins value encodings before N-08a and N-09 freeze them. It is pure code with no PKI. N-11b keeps D-N16 (b) and D-N20 (a) |
| D-N32* | Which Claim 169 decoder is the oracle | MOSIP's Claim 169 reference implementation (language, package and licence confirm); `@mosip/pixelpass` (JS); our own reader written from the specification | **The MOSIP-published decoder N-01 identifies, provided it does not wrap `pixelpass-jar`.** PixelPass 0.8.0 JVM is in the issuer's runtime (F18, F23), so it may only be a consistency check. Whether `@mosip/pixelpass` shares code with the Kotlin jar is (confirm). Our own reader is the fallback, labelled "not third-party" |
| D-N33 | Claim 169 QR `iss` and key discovery (N-11b; amends D-N20) | (a) `iss` `https://pki.loremipsum.co.in/nid`, with JWKS at `/nid/.well-known/jwks.json` on Pages (public JWK, `kid` = SHA-256 thumbprint, `x5c` = [signer]); (b) `kid` only, no `iss` | **(a).** MOSIP `vc-verifier` 1.9.0 (Inji Verify) refuses a CWT without `iss` and resolves https keys at exactly that path (F22). The QR still carries no `x5chain` (size) |
| D-N34 | Source of truth for Type Metadata, JSON Schema and CDDL | (a) issuer repository (product profile schemas under `docs/design/schemas/claim169-1/`; deployment Type Metadata under `config/nid/vct/`), published byte-identical by S-02; (b) authored in the samples repository | **(a).** The gate tests use the same bytes Pages serves, sha256-checked. The issuer computes `vct#integrity` from its own copy |

## 4. Architecture

### 4.1 What belongs where

| Piece | Lives in | Why |
| --- | --- | --- |
| Claim 169 vocabulary and mapper (`certify-claim169`), the `claim169-1` data-model profile in both formatters, the product CDDL and JSON Schema, SD-JWT spec profile (`cnf.jwk`, `iat`/`exp`, `vct#integrity`, X.509 policy), 19794-5 codec and template helper, SD-JWT CA profile, status binding, trust anchors and publication, national-ID configurations, templates, Type Metadata and data, synthetic-face generator, smoke checks, independent-verifier gates | issuer repo (`jainhitesh9998/inji-certify`, `design/extensibility`) | Requirement 4: product features with tests, the gate, typed configuration, goldens untouched. D-N34: the schemas and Type Metadata are authored here |
| Offline PKI ceremonies (CA create, signer and DSC issue, CRL renewal) | the Mac mini, via `certify-cli` from the issuer repo; keys in `~/.certify-mdl/offline` (never mounted) and `~/.certify-mdl/deploy/issuer.p12` | Key custody; nothing that opens a private key runs in the samples repo or in GitHub |
| Publication (fetch, decode, trust list, Type Metadata and schema copies, snapshots, reference QRs, Claim 169 JWKS), verification harness, static verifier page, freshness workflow | samples repo (`jainhitesh9998/vc-trust-samples`, Pages) | Consumers of the issuer, not part of it; the harness uses libraries the issuer repo does not use |

### 4.2 Trust topology

```
OFFLINE (Mac mini, ~/.certify-mdl/offline; keys never mounted, never published)

  IACA "Lorem Ipsum Demo IACA"  C=IN ST=Karnataka  P-256  2026-11-13..2036-11-13  pathLen 0
  | CRLDP https://credentials.loremipsum.co.in/v1/certify/mdoc/iaca/lorem-ipsum-demo.crl   (unchanged, D-N9)
  |-- signs --> IACA CRL (90-day nextUpdate; cRLNumber 2 until 2027-03-05) -> issuer serves (M-08); Pages mirrors byte-identical
  |-- signs --> DSC mdl-dsc@2026-11  EKU 1.0.18013.5.1.2  (issuer.p12)
  |               |-- signs --> mDL MSO  (x5chain = [mdl-dsc])
  |               `-- signs --> mDL CWT status lists  (M-11e: same x5chain)
  `-- signs --> DSC nid-dsc@2026-12  "Lorem Ipsum Demo National ID DSC (TEST ONLY)"  EKU 1.0.18013.5.1.2  (new, D-N4; issuer.p12)
                  |-- signs --> national-ID mdoc MSO  docType in.co.loremipsum.demo.nationalid.1  (x5chain = [nid-dsc])
                  `-- signs --> national-ID CWT status lists

  SD-JWT Issuer CA "Lorem Ipsum Demo SD-JWT Issuer CA (TEST ONLY)"  C=IN  P-256  10 y  pathLen 0   (new, D-N5)
  | CRLDP https://pki.loremipsum.co.in/sd-jwt-issuer/<id>.crl   (Pages, custom domain, D-N6)
  |-- signs --> SD-JWT CA CRL (90-day)  -> Pages; issuer mirrors (N-05)
  `-- signs --> SD-JWT signer nid-sdjwt@2026-12  KU digitalSignature  <=457 d   (issuer.p12)
                  SAN dNSName credentials.loremipsum.co.in
                  SAN URI     https://credentials.loremipsum.co.in/v1/certify/oid4vci
                  |-- signs --> national-ID SD-JWT VC  (typ dc+sd-jwt, iss = the URI SAN, x5c = [signer],
                  |               vct https://pki.loremipsum.co.in/vct/demo-national-id/v1.json)
                  |-- signs --> national-ID SD-JWT JWT status lists  (key-ref now, N-06 binding later; x5c = [signer])
                  `-- signs --> Claim 169 QR CWT (optional, N-11b; iss https://pki.loremipsum.co.in/nid, kid only)

ONLINE  issuer https://credentials.loremipsum.co.in (compose certify-mdl, profile mdl-operator)
  serves: credentials (/oid4vci), status lists (/credentials/token-status-list/<id>, CORS *),
          IACA list + pem/der/crl (/mdoc/iaca), SD-JWT CA mirror (/pki/sd-jwt-issuer, N-05)
PAGES   https://pki.loremipsum.co.in  (repo vc-trust-samples; DNS CNAME jainhitesh9998.github.io, DNS-only)
  serves: trust-list.json, every certificate (public), SD-JWT CA CRL (authoritative) + IACA CRL (mirror),
          vct/demo-national-id/v1.{json,schema.json,cddl}, nid/.well-known/jwks.json (after N-11b),
          dated status snapshots, sample credentials and decoded forms, faces and the mDL 19794-5 record,
          verifier page, results
FarmerCredential (ldp_vc, keymanager, Bitstring) is untouched.
```

### 4.3 Who signs what, and where each object lives

| Object | Signed by | Authoritative location | Mirror |
| --- | --- | --- | --- |
| IACA certificate | self | issuer `/mdoc/iaca/lorem-ipsum-demo.pem` | Pages `trust/iaca/` |
| IACA CRL | IACA (offline) | issuer (its CRL distribution point) | Pages (sha256 equal to the local file) |
| mDL and national-ID DSCs (`mdl-dsc`, `nid-dsc`) | IACA | inside each MSO `x5chain` | Pages `trust/dsc/` |
| SD-JWT issuer CA | self | Pages `trust/sd-jwt-issuer/` | issuer `/pki/sd-jwt-issuer/` (N-05) |
| SD-JWT CA CRL | SD-JWT CA (offline) | Pages (its CRL distribution point) | issuer (N-05) |
| SD-JWT signer certificate (`nid-sdjwt`) | SD-JWT CA | inside every SD-JWT `x5c` | Pages `trust/sd-jwt-signer/` |
| mDoc CWT status lists | the DSC that signed the credential | issuer | Pages `status/snapshots/<date>/` (labelled with `exp`) |
| SD-JWT JWT status list | SD-JWT signer | issuer | Pages snapshots |
| Type Metadata, JSON Schema, CDDL | none (integrity by `vct#integrity` and sha256) | issuer repository (D-N34) | Pages `vct/demo-national-id/` (byte-identical) |
| Claim 169 QR JWKS (N-11b) | none (public JWK with `x5c` = [signer]) | Pages `nid/.well-known/jwks.json` | none |
| Holder keys (harness) | none | `~/.vc-trust-samples/holders/` (outside every repo) | public JWK only, on Pages |

## 5. Work packages

### 5.1 Programme invariants (every package)

- **I1** Goldens (`legacy-develop`, `legacy-0.14.0`, `oid4vci-1.0`) and signature vectors unchanged; new behaviour is opt-in by configuration or property (rule 1).
- **I2** The M-01/M-11b gate samples keep exactly their declared gaps; new samples declare none unless the package says so.
- **I3** No private key, PKCS#12, password or holder secret is ever written into a repository or onto Pages.
- **I4** The legacy `VelocityTemplatingEngineImpl`, `utils.MDocProcessor` and `Claim169QrListener` paths are untouched.
- **I5** Typed `@ConfigurationProperties` only; no new `@Value`, no security URL list entries; publication uses its own filter chains, like M-08 (rule 9).
- **I6** `check-runtime-classpath.sh`: only the declared additions (`certify-biometrics`, `certify-claim169`).
- **I7** `PkiArchitectureTest` and the BouncyCastle 1.69 linkage check hold for `certify-pki`.
- **I8** `check-public-guard.sh` and `check-public-overlay.sh` green; every new public nginx location has a guard case.
- **I9** Existing JWT and CWT status-list bytes are unchanged under default properties (the M-11d I4 matrix).
- **I10** Size under about 800 changed lines, excluding vendored and recorded fixtures.
- **I11** No configuration without `formatConfig.dataModel` changes its bytes; the product never contains the demo docType or `vct` (D-N24).

### 5.2 Phase 0: now

**N-00 Operations: IACA CRL renewal, M-11f, decisions** (no code; runbook text about 80 lines in `docker-compose/docker-compose-injistack/config/mdl/README.md`)

- **Done 2026-12-05**, on the Mac mini:
  - `certify-cli pki crl issue --iaca <offline iaca.p12> --next-update-days 90 --out <MDL_PKI_DIR>/iaca.crl`.
  - The issuer picked it up on its refresh tick; the replacement moved forward (cRLNumber 2), as M-08 requires.
  - `curl` of the live distribution point: `thisUpdate` 2026-12-05T11:32:30Z, `nextUpdate` 2027-03-05T11:32:30Z, sha256 `ead6b33e3207b4235d7682df9d06b43b747d84bda955687254cff85f3c265fbb`; `openssl crl -CAfile iaca.pem` verifies.
- **Done 2026-12-05:** D-N1 to D-N34 recorded in the decision log.
- **Pending:**
  - Review, merge and deploy M-11f. Restore the mDL `status` block (M-11 runbook 7.A); `smoke.py --mdl --expect-status present` passes.
  - The owner adds the DNS record `pki.loremipsum.co.in CNAME jainhitesh9998.github.io` (DNS-only).
  - The runbook text for the CRL renewal in `config/mdl/README.md`.
- Acceptance: the live CRL `nextUpdate` is more than 60 days away (met: 2027-03-05); smoke 31/31 plus the status checks; a calendar reminder 21 days before each `nextUpdate` (next: 2027-02-12; S-05 automates the warning).

### 5.3 Phase 1: pins, vocabulary and gates

**N-01 Spec pins and attribute tables** (docs, about 400 lines)

- **Depends on:** D-N1, D-N2, D-N25, D-N29 (all decided).
- **Files:**
  - this document (sections 2.3, 2.6 and 2.7 finalised);
  - `12-risks-and-decisions.md`;
  - `20-mdl-issuer.md` (G50, G51 rows, already added with this plan);
  - new `docs/design/schemas/claim169-1/` holding `claim169-1.cddl` and `claim169-1.schema.json` (JSON Schema 2020-12). These are written from the specification text, never generated from Java.
- **Pins** (each quoted, with its retrieval URL, date and the sha256 of the retrieved copy):
  - The **MOSIP Claim 169 specification**, the version that defines keys 19 to 23 (confirm the number). For each key: name, JSON name spelling, type, format (date, phone, nationality code system, address separator), mandatory flags, and the biometric code tables including the vendor sub-format range.
  - The **IANA CWT Claims registry** entry 169 (name, change controller, reference) (confirm).
  - **PixelPass 0.8.0 as a cross-check:** the F18 table, with each difference from the specification named (keys 19 to 23 missing; `JPEG2` versus `JPEG2000`).
  - The **MOSIP identity schema** used as the source shape: the sandbox `IDSchemaVersion` and its field list (F20), giving a mapping table MOSIP field → Claim 169 key. MOSIP gender codes (`MLE` confirmed; `FLE`, `OTH` confirm). `residenceStatus` ↔ `legalStatus` and `IDSchemaVersion` ↔ `version` (confirm or drop).
  - The **MOSIP biometric data specification** (face: ISO/IEC 19794-5:2011 inside CBEFF, confirm), as rationale for D-N12 only.
  - The **Claim 169 decoder** for D-N32: package, language, licence, and whether it wraps `pixelpass-jar`.
  - **SD-JWT VC draft revision** and its Type Metadata clauses (section 2.2), and the SD-JWT core RFC number.
  - **JSON Schema 2020-12** and **CDDL** (section 2.8).
  - The HAIP SD-JWT clause, ISO/IEC 18013-5 7.2.2 and 7.2.3, the ICAO 39794 transition dates, and EUDI practice for the DS EKU on non-mDL docTypes (D-N4).
- **Observation to record (no change; legacy surface, rule 1):** Certify's documented Claim 169 examples pass `1990-01-01` unchanged (F21). Whether that matches the specification's date format.
- **Acceptance:**
  - Every row of 2.3.3 cites its specification clause.
  - Every **(confirm)** in this document is resolved or turned into a named risk.
  - The CDDL and the JSON Schema each validate one hand-written positive and one negative example per rule, using the third-party validators N-08b and N-09 pin.

**N-11a Claim 169 vocabulary module and independent round trip** (about 750 lines)

- **Depends on:** N-01, D-N31, D-N32.
- **Files:**
  - New pure module `certify-claim169` (no Spring, Web, JPA or Velocity):
    - `Claim169Attributes`: the 2.3.3 table, with name, key, kind and code sets;
    - `Claim169Profile` (`claim169-1`): the mandatory set and the SD policy;
    - `Claim169Mapper`: profile attributes → CBOR map with integer keys per the pinned specification. Dates are converted to the specification's QR format; `face` becomes key 62 `[{0: bstr, 1: 0, 2: 1}]`. Includes the inverse mapping.
  - `certify-service/runtime-classpath.txt` (a declared addition, I6).
  - Parent `pom.xml`.
  - CI: a `verify_claim169.py` step (or a Node step, depending on what D-N32 picks), with the decoder at an exact pin.
- **Tests:**
  - Mapper round trip.
  - **The independent decoder decodes our encoded map**, and each attribute equals the input after the specification's conversions.
  - Our decoder reads the independent library's encoding of the same record.
  - PixelPass 0.8.0 `decodeMappedData` agrees for keys 1 to 18 and 62 (a consistency check only, not counted as independent).
- **Negative tests:** `gender` 4; `maritalStatus` 0; a `face` with format 1 (Template); `photoFormat` 2 under the JPEG-only rule; `dateOfBirth` `1990/01/01`; `secondaryFullName` without `secondaryLanguage`; an unknown attribute name.
- **Invariants:** I1, I4, I6.

**N-02a Independent SD-JWT VC verifier (JVM gate; G50)** (about 600 lines)

- **Depends on:** none (M-01 infrastructure).
- **Files:**
  - New test-only `certify-testkit-sdjwt`, with `IndependentSdJwtVerifier`, a facade over Multipaz `org.multipaz.sdjwt.SdJwt`/`SdJwtKb` 0.102.0. It reuses `AcceptedGaps`/`VerificationReport` from `certify-testkit-mdoc`.
  - New `certify-conformance-sdjwt`.
  - Sample writers in `PkiSdJwtIssuanceTest`, `IssuanceGoldenTest` (`dc+sd-jwt`) and `D13GoldenReplayTest` (`vc+sd-jwt`).
  - Parent `pom.xml` modules.
- **Checks** (each with stable problem codes):
  - Compact syntax and trailing `~`, read by Multipaz from the bytes as received (surrounding whitespace is `sdjwt.compact:whitespace`); header `typ dc+sd-jwt` (SD-JWT VC -13 3.2.1 and -28 2.2.1: "The typ value MUST use dc+sd-jwt"; the OpenID4VCI draft-13 compatibility surface declares `vc+sd-jwt`, the typ SD-JWT VC drafts used until November 2024, which -13 RECOMMENDs accepting for a transitional period; the OpenID4VCI draft number is not the SD-JWT VC one, review round 8); `alg` in the allow-list. Every disclosure is unpadded base64url (RFC 9901 4: "DISCLOSURE = BASE64URL", "BASE64URL = 1*(ALPHA / DIGIT / "-" / "_")"); a padded one is `sdjwt.compact:notBase64url`, declarable, because it is hashed as sent (4.2.3) and so is another Disclosure, not a JWS that cannot be validated (review round 9).
  - The issuer JWS and the KB-JWT under RFC 7515's own rules (review round 9): a header `crit` makes the JWS invalid (`sdjwt.signature:crit`, `sdjwt.kb:crit`). This verifier understands no extension, so a well-formed `crit` lists one it does not (4.1.11: "If any of the listed extension Header Parameters are not understood and supported by the recipient, then the JWS is invalid"), and a malformed one (not an array, the empty list, a non-string, a name RFC 7515 defines, a duplicate, a name absent from the header) breaks a producer MUST, for which the verifier takes 4.1.11's "Recipients MAY consider the JWS to be invalid if the critical list contains any Header Parameter names defined by this specification or [JWA] for use with JWS or if any other constraints on its use are violated". A header, payload or signature part that is no unpadded base64url is `sdjwt.signature:notBase64url` or `sdjwt.kb:notBase64url` (RFC 7515 2: base64url "with all trailing '=' characters omitted"; 5.2 decodes each part "following the restriction that no line breaks, whitespace, or other additional characters have been used", and "If any of the listed steps fails, then the signature or MAC cannot be validated"; RFC 9901 4: "JWT = BASE64URL "." BASE64URL "." BASE64URL"). Multipaz 0.102.0 ignores `crit` and decodes padded base64url, so both passed before.
  - The issuer JWS's and the KB-JWT's header and payload as strict JSON objects (review round 10, the owner's decision of 2026-12-07: "spec compliance is important"). RFC 7515 5.2 step 3: "Verify that the resulting octet sequence is a UTF-8-encoded representation of a completely valid JSON object conforming to RFC 7159 [RFC7159]; let the JWS Protected Header be this JSON object"; RFC 7519 7.2 step 10 says the same of the JWT Claims Set; RFC 8259 8.1: "JSON text exchanged between systems that are not part of a closed ecosystem MUST be encoded using UTF-8". Each part is decoded as strict UTF-8 and read by the verifier's own RFC 8259 reader, before anything else (Multipaz included) reads it, and must be one JSON object with no repeated member name (RFC 7515 4 and RFC 7519 4 let a parser "either reject" duplicate names or keep the last; this one rejects, as org.json did): an unquoted token, single quotes, a leading zero, a trailing comma, a comment, a byte that is no UTF-8, or a JSON array, string, number, boolean or null is `sdjwt.signature:notJson` or `sdjwt.kb:notJson`, never declarable. An issuer part stops the verification there: RFC 7515 5.2, "If any of the listed steps fails, then the signature or MAC cannot be validated", RFC 7519 7.2, "the JWT MUST be rejected", and RFC 9901 7.1, "processing MUST be aborted", so `sdjwt.signature` reports why (beside `notBase64url` when a part is also padded) and every other check is `notRun`. A KB-JWT part fails `sdjwt.kb` alone (RFC 9901 7.3 step 5.c and 5.h). org.json, which read them before, decodes UTF-8 with replacement and takes an unquoted token or a leading zero as a string, so `"foo":bar`, `"foo":01` and a 0xFF byte passed in all four parts on `16fb6d89`; single quotes failed there, under the wrong codes. Numbers are read exactly whatever their exponent (a `JsonNumber` where BigDecimal's 32-bit scale ends), so `1e999999999999` is an integer and `1e-999999999999` is not (org.json kept the first as a string and made the second the double 0.0).
  - `x5c` present, leaf first, no self-signed certificate (RFC 5280 3.2: self-issued and verifying under its own key; a self-issued key-rollover certificate another key signed passes, review round 6), signature by the leaf; chain to the supplied anchor (`x5c.anchor:noAnchorSupplied`), and no x5c certificate equal to the anchor, self-signed or not (`x5c.anchor:anchorInX5c`).
  - The chain's own rules run with or without an anchor (review round 5; RFC 7515 4.1.6 has each `x5c` certificate certify the one before it, and RFC 5280 6.1 holds each pair to rules that need no anchor): every certificate valid at the verification time (`x5c.anchor:notValidAt:<i>`, 6.1.3 (a)(2)); certificate i names certificate i+1's subject as its issuer (`x5c.anchor:issuerNameMismatch`, (a)(4)) and verifies under its key (`x5c.anchor:issuerSignatureInvalid`, (a)(1)); every certificate after the leaf is a CA (`x5c.anchor:issuerNotCa`: basicConstraints cA TRUE, 6.1.4 (k); keyCertSign when keyUsage is present, (n)) whose pathLenConstraint admits the non-self-issued intermediates below it (`x5c.anchor:pathLenExceeded`, (l), (m)). Only the trust decision (the anchor's position, the last certificate issued by the anchor, the anchor's validity, JDK PKIX) needs the anchor, and `noAnchorSupplied` stands for that decision alone. Review round 6: without an anchor, JDK PKIX still processes every `x5c` certificate, the topmost included, under a provisional anchor (it is given the topmost certificate's own TBSCertificate, byte for byte, signed by a provisional key whose public half, under that certificate's issuer name, is the anchor), so the topmost certificate's critical extensions (6.1.4 (o)) and name constraints over the certificates below it (6.1.3 (b), (c)) are processed and a failure is reported under the anchored run's `x5c.anchor:pkix:<reason>` code; only the topmost certificate's signature under its real issuer is left to `noAnchorSupplied`. Three known differences, each stricter without the anchor (review rounds 7 and 9): a topmost certificate signed in a family the verifier has no provisional key for (DSA; ECDSA, RSA PKCS #1 v1.5 and PSS, Ed25519 and Ed448 are re-signed, an RSA one by a provisional key of the issuer's modulus length since review round 8: RFC 8017 8.1.1 makes the signature "an octet string of length k, where k is the length in octets of the RSA modulus n", and a PSS salt that fits the issuer's modulus, 9.1.1 step 3, did not fit the fixed 2048-bit key) fails the check with `error`, which no `.gaps` line may declare; an RSA signatureValue above 8192 bits makes no provisional key and fails the check with `error` too (review round 9: its length comes from a signature nothing has authenticated yet, and the JDK took about two minutes for the 16384-bit key a 2048-byte signatureValue asked for, then passed); and a self-signed root inside `x5c` with an unknown critical extension is `x5c.anchor:pkix:UNRECOGNIZED_CRIT_EXT` without an anchor but, anchored at that root (the TrustAnchor, whose extensions PKIX never processes), only `x5c.anchor:anchorInX5c` and `x5c.noSelfSigned:selfSigned`. A wrong supplied anchor reports `x5c.anchor:notAnchored` and `x5c.anchor:pkix:INVALID_SIGNATURE`, both declarable: that failure is the trust decision itself, accepted as declarable by review round 6, and N-02b reports it the same way; `notIssuedBy:<i>` is gone, split into the name and signature codes. Every sample's `x5c` holds one certificate today, so no sample's gap set changes.
  - The signing leaf is an end entity (`x5c.leafProfile:isCa`, `:keyCertSign`, `:noDigitalSignature`; RFC 5280 4.2.1.9 and 4.2.1.3), read by the JDK; Multipaz `validateVc` gives a second opinion. When Multipaz 0.102.0 cannot read an empty basicConstraints SEQUENCE the second opinion does not run and the gate reports the declarable `sdjwt.multipaz:validateSkipped`, never a silent pass.
  - The rules are draft-ietf-oauth-sd-jwt-vc-28's; HAIP 1.0 (9.4) pins -13, which says the same for these checks apart from `aka_vcts`.
  - SAN versus `iss`, as the gate's recipient policy under -28 2.5, which is D-N15's rule and -08 3.5's (decision log 2026-12-07, review round 3; no revision since -08 has a SAN rule): an absent `iss` passes, because it is OPTIONAL (-28 2.2.2.3) and with `x5c` the issuer is the leaf's subject (`x5c.san:noIss` only when the verifier's options require `iss`); a present `iss` is never compared with the subject CN; a leaf with no URI or dNSName SAN binds no `iss` (`x5c.san:noSan`); a present `iss` passes when a URI SAN equals it exactly **or**, for an https `iss`, a dNSName SAN equals its host, whatever the other SANs say; a leaf whose SANs match neither way, and a present `iss` that is no string (`null` included), is `x5c.san:issMismatch`; a SAN the JDK cannot parse is `x5c.san:unreadable`. Review round 4: a URI SAN is compared as RFC 5280 7.4 says (scheme and host without case, as RFC 3986 6.2.2.1 also says; the rest, the path included, exactly); a dNSName with the host's labels without case; the host's one trailing dot names the same fully qualified domain (RFC 3986 3.2.2), while a dNSName ending in a dot is outside the preferred name syntax (RFC 5280 4.2.1.6) and binds nothing; an http or https `iss` with userinfo is `x5c.san:issUserinfo`, whatever the SANs say (RFC 9110 4.2.4: a recipient treats it as an error).
  - Disclosures processed by Multipaz `SdJwt.verify` given the `x5c` leaf key (the issuer signature and the processing in one call; the oracle for the processed payload), plus the RFC 9901 7.1 rules walked recursively through `_sd`, `...` and disclosed values, one code each, and a disclosure's name is held to the name rules whatever else is wrong with it (review round 6: a clear claim disclosed beside its clear copy is `claimExists` and `notDisclosable`, an `_sd_alg` property disclosure referenced from `...` is `objectDisclosureInArray` and `notDisclosable`) and at every reference to its digest, whichever the walk meets first (review round 7: `iss` referenced from a nested `_sd` or `...` and again from the top-level `_sd` is `duplicateDigest` and `notDisclosable`; a repeated reference adds no shape code of its own): `sdNotArray`, `nonString`, `duplicateDigest`, `duplicateDisclosure`, `orphan`, `arrayDisclosureInSd`, `objectDisclosureInArray`, `illegalName` (`_sd`, `...`; the empty string is a name, RFC 9901 4.2.1, so Multipaz's "Disclosure claim name cannot be empty" is a recorded deviation, not counted, review round 8), `misplacedEllipsis` (a `...` key anywhere but as the one key of an array element: at the top level, beside other keys, or in a claim's or a disclosed value; RFC 9901 4.1 item 7, "The payload MUST NOT contain the claims _sd or ... except for the purpose of conveying digests", and 4.2.4.2, "There MUST NOT be any other keys in the object"; declarable like the other 7.1 shape rules, review round 8), `claimExists`, `notDisclosable` (-28 2.2.2.3's clear claims "including any of their subclaims": `iss`, `nbf`, `exp`, `cnf`, `vct`, `vct#integrity`, `aka_vcts`, `status`, so a disclosure anywhere under one, such as `status.status_list` or `cnf.jwk`, is refused too, and so is any `_sd` or `...` digest under one, a decoy included; a top-level `aud`, RFC 9901 9.7, and a disclosure named `_sd_alg` at any depth, 4.1.1, as well). An `_sd_alg` member of any object below the top level (in the clear at any depth, in an array, under a clear claim, or in any disclosed value, referenced or not) is `nestedSdAlg` (RFC 9901 4.1.1: it "MUST NOT be used in any object nested within the payload"; review round 5), found whatever the top-level `_sd_alg` says. Multipaz refuses a disclosure by name at every depth; that finding counts only where the verifier's own walk refuses the same name, so a nested claim that only shares a name (`employment.status`) may be disclosed and the finding is listed as not counted (review round 4); `_sd_alg` a known hash name (`sdAlgNotString`, `unknownSdAlg`; nothing falls back to sha-256). Review round 9, because Multipaz 0.102.0 reads a disclosure leniently (kotlinx.serialization takes an unquoted token as a value, and a salt or name of any JSON type as text): each disclosure's bytes are UTF-8 (4.2.1: "base64url-encode the UTF-8 byte sequence of the JSON array") and an RFC 8259 JSON text, read by the verifier's own strict reader, or it is `notDisclosure` (7.1 step 3.c.ii.1: "If the contents of the respective Disclosure is not a JSON array of three elements (salt, claim name, claim value), the SD-JWT MUST be rejected"), and is still walked so its name rules hold; its salt is a JSON string (4.2.1: "A salt value. MUST be a string"; 4.2.2: "The salt value as described in Section 4.2.1"; `saltNotString`) and so is its claim name (4.2.1: "It MUST be a string"; `nameNotString`); no two disclosures share a salt (4.2.1: "The salt value MUST be unique for each claim that is to be selectively disclosed"; 9.3: "A new salt MUST be chosen for each claim independently of other salts" and "The Issuer MUST ensure that a new salt value is chosen for each claim, including when the same claim name occurs at different places in the structure of the SD-JWT"; `saltReused`; one disclosure sent twice stays `duplicateDisclosure`); every `_sd` entry and `...` value, decoys included, is the unpadded canonical base64url of exactly the `_sd_alg` output length (32, 48 or 64 bytes), or it is `notDigest` (4.2.3: "The bytes of the digest MUST then be base64url encoded"; 4.2.4.1: "The _sd key MUST refer to an array of strings, each string being a digest of a Disclosure or a decoy digest"; 4.2.5: "The bytes of the digest MUST then be base64url encoded as above. The same digest function as for the Disclosures MUST be used"). Review round 10: `notDisclosure`, `saltNotString` and `nameNotString` are never declarable, because 7.1 step 3.c.ii.1 has the verifier reject the SD-JWT ("the SD-JWT MUST be rejected"); `saltReused` and `notDigest` are issuer MUSTs that 7.1 alone does not catch (it ignores a digest with no disclosure, 3.c.i), so they stay declarable like `weakSalt`, as issuer hygiene, and so does `sdjwt.compact:notBase64url` (a padded disclosure is another Disclosure, hashed as sent).
  - `vct` present; `aka_vcts`, when present, "a non-empty array of case-sensitive strings" that "MUST NOT contain the value of the vct claim" (SD-JWT VC -28 2.2.2.2; `sdjwt.vct:akaVctsNotArray`, `:akaVctsEmpty`, `:akaVctsNotText`, `:akaVctsHasVct`, each its own problem, review round 8; whether a name is collision-resistant is not checked, for `vct` or these); `cnf.jwk` present: a `cnf` that binds through a `kid` alone is `cnf:kidOnly`, a `cnf.jwk` that is present but no JWK is `cnf:jwkMalformed` (no key is bound and the kid beside it is never consulted, review round 3), and a `cnf` from which no holder key resolves (a kid that is no `did:jwk`, or neither `jwk` nor `kid`) is `cnf:holderKeyUnresolvable`; a bound key that carries a private part is `cnf:privateKey`; `cnf` represents one key (RFC 7800 3.1, review round 4): more than one of `jwk`, `jwe`, `jku`, `x5t#S256` and `osc` (the IANA JWT Confirmation Methods that carry a key) is `cnf:multipleMethods`, and beside a `jwk` a `did:jwk` kid is decoded and held to the holder-key checks (its private key is `cnf:privateKey`) and is `cnf:keysDisagree` unless it is the `jwk`'s key, and so is a `did:key` kid (review round 6: base58btc multibase, multicodec P-256 `0x1200` with a compressed point or, review round 7, an uncompressed one, each coordinate below the field prime and the point on the curve, or Ed25519 `0xed`; one this verifier cannot decode is the declarable `cnf:didKeyUnresolvable`, never a pass; review round 7: its DID URL names the key only bare or with its own method-specific identifier as the fragment, `did:key:<mb>#<mb>`, so another fragment, a path or a query is `cnf:keysDisagree` whether the identifier decodes or not; without a `cnf.jwk` a `did:key` kid binds no key, `cnf:holderKeyUnresolvable`; review round 8: an empty identifier has no fragment of its own, so `did:key:#` is `cnf:keysDisagree`, and a multicodec varint that is not minimally encoded is `cnf:didKeyUnresolvable`, as the multiformats unsigned-varint specification says leading zeros "must be rejected when decoding"); a `did:jwk` DID URL names its key only bare or as `did:jwk:<value>#0` (the did:jwk method: "#0 is the only valid value"), so another fragment, a path or a query binds no key: `cnf:keysDisagree` beside a `jwk`, `cnf:holderKeyUnresolvable` without one (review round 8); keys are compared by RFC 7638 thumbprint over the required members, so a `kid`, `alg`, `use` or `key_ops` beside a key never makes it another key (review round 6); a `jkt` that is not the RFC 7638 thumbprint of the key `cnf` binds (`cnf.jwk`, or without one the `did:jwk` kid's) is `cnf:keysDisagree`, and so, without a `jwk`, is any of `jwe`, `jku`, `x5t#S256` and `osc` beside a `did:jwk` kid, whose key material cannot be shown to be the kid's offline (review round 5); `iat`, `nbf` and `exp` held at the verification time (`expired`, `nbfFuture`, `iatFuture`, ordering codes), read from the processed payload (RFC 9901 7.1 step 6: "using claims such as nbf, exp, and aud in the processed payload"), so a disclosed `iat`, which -28 2.2.2.3 allows, is held like a clear one, each a finite JSON number, fractional included (RFC 7519 2: "non-integer values can be represented"), compared exactly (review round 8), whatever its exponent (review round 10).
  - The issuer payload's `aud` (review round 10). RFC 7519 4.1.3: "Each principal intended to process the JWT MUST identify itself with a value in the audience claim. If the principal processing the claim does not identify itself with a value in the "aud" claim when this claim is present, then the JWT MUST be rejected. In the general case, the "aud" value is an array of case-sensitive strings, each containing a StringOrURI value. In the special case when the JWT has one audience, the "aud" value MAY be a single case-sensitive string containing a StringOrURI value"; RFC 9901 7.1 step 6 checks "nbf, exp, and aud in the processed payload, if present"; SD-JWT VC -28 2.2.2.3: "SD-JWT VCs MAY use any claim registered in the "JSON Web Token Claims" registry", and `aud` is not among its never-disclosed claims, so -28 does not forbid it. The verifier identifies itself by the audience it asked its presentation for (`KeyBinding.audience`, the KB-JWT's `aud`, RFC 9901 4.3), compared as a case-sensitive string with no canonicalization (RFC 7519 2, StringOrURI), in the processed payload (an array entry may be disclosable, 9.7; one withheld is no entry). Without a presentation the verifier has no audience, so a present `aud` fails. A value that is no StringOrURI or array of them (a number, `null`, a boolean, an object, a member that is no string, a string holding `:` that is no RFC 3986 URI) is `sdjwt.validity:audInvalid`, declarable like the other shape rules; a verifier not among the values is `sdjwt.validity:audMismatch`, never declarable, because RFC 7519 has the JWT rejected. No sample carries `aud`.
  - `status.status_list {idx:uint, uri}` (Token Status List -21 6.2). A present `status` that is no JSON object, `null` included, is `sdjwt.status:notObject` ("status: REQUIRED. The status (status) claim MUST specify a JSON Object that contains at least one reference to a status mechanism"); only an absent one is no status entry (review round 10: `null` was read as absent by the verifier's own check, and only Multipaz's finding failed it). The `idx` "MUST specify a non-negative Integer", read exactly as written (review round 9; it was read through `double`, so `3.0000000000000001` was 3 and `-18446744073709551616` wrapped): JSON has one number type (RFC 8259 6), so an integer is a number with a zero fractional part, as JSON Schema 2020-12 validation 6.1.1 reads `"integer"` ("matches any number with a zero fractional part"): `3`, `3.0` and `3e0` are the integer 3, `3.0000000000000001` and `-1e-400` are `sdjwt.status:idxNotInteger`, `-18446744073709551616` is `sdjwt.status:idxNegative`; of any exponent (review round 10: `1e999999999999` is an integer, `1e-999999999999` is `idxNotInteger`, `-1e999999999999` is `idxNegative`). The `uri` "MUST specify a String value" (absent is `sdjwt.status:uriMissing`, another JSON type `sdjwt.status:uriInvalid`, review round 9) and "MUST be a URI conforming to [RFC3986]": RFC 3986 Appendix A's `URI` rule, checked from the ABNF by the verifier's own parser rather than `java.net.URI` (an RFC 2396 parser, which refused an IPvFuture literal and read `a:b:c` as a registry name; review round 9): ASCII only; `scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`; an authority `[ userinfo "@" ] host [ ":" port ]` with `port = *DIGIT`, an IP-literal that is an IPv6address or `IPvFuture = "v" 1*HEXDIG "." 1*( unreserved / sub-delims / ":" )`, and a reg-name without `:` or `@`; path, query and fragment characters from their rules; valid percent-encodings; and for http(s) a host (RFC 9110 4.2.1, 4.2.2: a recipient "MUST reject it as invalid"), or it is `sdjwt.status:uriInvalid`; that the scheme is https, compared without case, is the gate's own rule, `sdjwt.status:uriNotHttps`, since -21 6.2 names no scheme. An http or https uri with a userinfo, an empty one included, is `sdjwt.status:uriUserinfo` (review round 10): RFC 9110 4.2.4, "A sender MUST NOT generate the userinfo subcomponent (and its "@" delimiter) when an "http" or "https" URI reference is generated within a message as a target URI or field value", and "Before making use of an "http" or "https" URI reference received from an untrusted source, a recipient SHOULD parse for userinfo and treat its presence as an error"; the gate takes the SHOULD, as `x5c.san:issUserinfo` does for `iss`. It is still RFC 3986 syntax (3.2.1), so not `uriInvalid`, and it is declarable.
  - The holder's presentation: the producer writes `<sample>.kb.sdjwt` (the credential with every disclosure plus a KB-JWT signed in memory with the holder key it generated) and `<sample>.kb.json` (`nonce`, `aud`); the holder private key is never written (I3). The verifier checks `typ kb+jwt`, `alg`, an `iat` window (default 5 minutes before the sample's `.clock`; a fractional NumericDate is read exactly, and both bounds are compared exactly to the nanosecond, in the verifier's check and in the callback Multipaz `SdJwtKb.verify` is given; the lower bound was floored to the second until review round 9), the KB-JWT's `crit`, base64url and JSON as for the issuer JWS (`sdjwt.kb:notJson`, review round 10), `aud` as a single string (RFC 9901 4.3: "The value MUST be a single string that identifies the intended receiver of the Key Binding JWT"; an array is `sdjwt.kb:audMismatch` whatever it lists, review round 8), `nonce` and `sd_hash`, and the signature (Multipaz `JsonWebSignature.verify`) under the key `cnf` binds: `cnf.jwk`, or, only when `cnf` has no `jwk` member at all, the key a `did:jwk` `cnf.kid` encodes. With `cnf.jwk`, Multipaz `SdJwtKb.verify` must also accept the whole presentation (it is not run for an `aud` that is no string, already `audMismatch`, nor for a KB-JWT `iat` not written as an integer, which Multipaz 0.102.0 cannot read, a recorded deviation); no product sample carries `cnf.jwk` until N-03, so today it runs on the testkit's fixtures only. Without `cnf.jwk` the check reports `sdjwt.kb:noCnfJwk`, never a pass; when no holder key can be resolved the signature is unchecked and the check reports `sdjwt.kb:signatureUnchecked`; without a presentation it reports `sdjwt.kb:noPresentation`, and for a last segment that is no JWS `sdjwt.kb:notPresentation`.
  - Never declarable (`IndependentSdJwtVerifier.NEVER_DECLARABLE`, carried with the codes as `GAP_REGISTRY`, so no entry point reads a sidecar without it): `sdjwt.kb:signatureUnchecked`, `sdjwt.kb:noPresentation` and `sdjwt.kb:notPresentation` (the KB-JWT was never checked), `cnf:jwkMalformed` (no key is bound); `sdjwt.signature:invalid`, `sdjwt.kb:signatureInvalid`, `sdjwt.kb:notThisCredential`, `sdjwt.kb:sdHashMismatch` and `cnf:notTheHolderKey` (forged bytes, or a presentation bound to another credential or key: decision log 2026-12-07, review round 4); `cnf:keysDisagree` and `cnf:multipleMethods` (more than one proof-of-possession key, RFC 7800 3.1); `cnf:privateKey` (the sample would publish a private key, I3); `x5c.anchor:issuerNameMismatch` and `x5c.anchor:issuerSignatureInvalid` (an `x5c` certificate the next did not issue: the chain is broken whatever anchor it is given); `sdjwt.disclosures:nestedSdAlg`, `sdjwt.disclosures:notDisclosable` and `x5c.san:issMismatch` (a credential that must not be issued: review round 5, decision log 2026-12-07); `sdjwt.signature:crit`, `sdjwt.kb:crit`, `sdjwt.signature:notBase64url` and `sdjwt.kb:notBase64url` (a JWS RFC 7515 makes invalid or unverifiable, 4.1.11 and 5.2: review round 9); and `sdjwt.signature:notJson` and `sdjwt.kb:notJson` (a header or payload that is no JSON object: RFC 7515 5.2 step 3, RFC 7519 7.2 step 10), `sdjwt.disclosures:notDisclosure`, `sdjwt.disclosures:saltNotString` and `sdjwt.disclosures:nameNotString` (a Disclosure that is no array of a string salt, a string name and a value: RFC 9901 7.1 step 3.c.ii.1, "the SD-JWT MUST be rejected"), and `sdjwt.validity:audMismatch` (RFC 7519 4.1.3, "the JWT MUST be rejected"): review round 10. The gap registry refuses each of the twenty-seven as a `.gaps` line (review rounds 2 to 5, 9 and 10); no sample declares any of them. A registry of these checks with a smaller set made before the verifier class initialises makes that class fail to load, so the ordering fails safe.
  - Each sample is verified at its own `.clock`, the instant its producer received it.
  - National-ID typing is not part of N-02a: N-09 adds the JSON Schema, `vct#integrity` and the Claim 169 round trip to this verifier.
- **Declared gaps today:**
  - Keymanager samples: `x5c.anchor:noAnchorSupplied`, `x5c.leafProfile:isCa` and `x5c.leafProfile:keyCertSign` (the signing certificate is CA:TRUE pathlen 1 with keyCertSign), `x5c.san:noSan` (the leaf names the deployment only in its CN), `cnf:kidOnly` and `sdjwt.kb:noCnfJwk` (F3).
  - The x509-file sample: `x5c.san:noSan` until N-03/N-04 issue a SAN-bearing signer, `cnf:kidOnly` and `sdjwt.kb:noCnfJwk` until N-03, and `sdjwt.multipaz:validateSkipped` while Multipaz cannot read its leaf's empty basicConstraints SEQUENCE.
  - The plan first named the keymanager SAN gap `x5c.san:issMismatch` (CN=www.example.com); review round 1 corrected it to `x5c.san:noSan`, because a CN is never compared with `iss` (decision log, 2026-12-07).
- **Negative tests:** mutated samples (a flipped signature byte, a dropped `_sd` digest, an extra disclosure, `typ vc+sd-jwt` on `/oid4vci`, a self-signed leaf, the anchor inside `x5c`) each fail on its code; fixtures the verifier's tests sign themselves fail on every other code, including a presentation signed by another key, one under a `cnf.kid` that is no `did:jwk`, and one signed by another holder whose `did:jwk` sits beside a malformed `cnf.jwk` (review round 3); a `cnf` with a second key beside `cnf.jwk` (another holder's or a private `did:jwk`, a foreign `jkt`, `jku`, `jwe`, `x5t#S256`, `osc`), a decoy digest under a clear claim, and an `iss` with userinfo or differing from a SAN only in case (review round 4); an unrelated certificate after the leaf with no anchor supplied (a mutation of a keymanager sample too, `unrelated-issuer-in-x5c`), each RFC 5280 6.1 chain rule without an anchor, a foreign `jkt` and each key method beside a `did:jwk` kid without a `jwk`, and an `_sd_alg` in every position below the top level (review round 5, GPT-6.1 Sol's three reproductions among them); every clear claim (and `aud`, `_sd_alg`) disclosed beside its clear copy, an intermediate whose name constraints exclude the leaf or with an unknown critical extension and a lone leaf with one, each without and with the anchor, a `cnf.jwk` carrying `kid`, `alg`, `use` or `key_ops` metadata, a self-issued rollover certificate under a pathLenConstraint 0 CA, and `did:key` kids that match, name another key, or do not decode (review round 6); a disclosure named `iss`, `cnf`, `vct` or `_sd_alg` referenced from a nested `_sd` or `...` and from the top-level `_sd`, in both orders, a `did:key` DID URL with another fragment, a path or a query, an uncompressed P-256 `did:key` (the holder's, another key's, off the curve, a coordinate not below the prime), and RSA (PKCS #1 v1.5 and PSS), Ed25519 and Ed448 topmost certificates without an anchor (review round 7); a KB-JWT `aud` array with and without the verifier, `did:jwk` DID URLs with another fragment, a path or a query, a misplaced `...` key, a disclosed `iat` that is no number or in the future, each `aka_vcts` rule, status uris that are no RFC 3986 URI or have no host, fractional NumericDates, RSA-4096 and RSA-3072 PSS topmost certificates with long salts without an anchor, an empty disclosure name, `did:key:#` and non-minimal multicodec varints (review round 8, GPT-6.1 Sol's reproductions and Opus's nits); status uris breaking each RFC 3986 rule beside the valid forms (IPvFuture, IPv6 with and without an embedded IPv4address, userinfo, an empty port), a uri of every other JSON type, `idx` values read exactly, `crit` in the issuer header and the KB-JWT (well-formed and broken each way), a disclosure with a non-string salt or name or whose bytes are no JSON or no UTF-8, padded issuer, KB-JWT and disclosure segments, malformed digests and decoys under each `_sd_alg`, reused salts, a KB-JWT `iat` at both exact bounds of a fractional window, an `exp` within the verification time's second, RSA signatureValues of 1025, 2048 and 70,000 bytes, and the strict RFC 8259 reader branch by branch (review round 9, GPT-6.1 Sol's seven majors and minor, Opus's minor and three nits); lenient JSON (an unquoted token, single quotes, a leading zero, a trailing comma, a comment, a repeated name, four kinds of invalid UTF-8) and non-object JSON in each of the issuer header, the issuer payload, the KB-JWT header and the KB-JWT payload, an issuer `aud` of every type naming this verifier or not (case, a trailing slash, a disclosed or withheld entry, no presentation), a `status` of `null` and each other non-object type, http(s) status uris with a userinfo, the KB-JWT window at its integer bounds in Multipaz's callback, the validity bounds exactly and in another notation, numbers of any exponent in `idx`, `iat`, `nbf` and `exp`, a `\u` escape the text ends inside, and the provisional RSA cap at exactly 1024 and 1025 bytes (review round 10).
- **Recorded by review round 9, done by review round 10:** the issuer JWS's and the KB-JWT's header and payload were read by org.json and kotlinx.serialization, both lenient (an unquoted token, and in org.json a hexadecimal float, is taken as a value), where RFC 7515 5.2 step 3 asks the header for "a completely valid JSON object conforming to RFC 7159" and RFC 7519 7.2 step 10 asks the same of the payload, the JWT Claims Set; round 10 reads all four with the strict reader under the never-declarable `notJson` (the owner's decision of 2026-12-07). A status uri with userinfo, which round 9 accepted (RFC 9110 4.2.4 is a SHOULD for recipients), is `uriUserinfo` since round 10, the gate taking the SHOULD.
- **Outside scope, recorded by review round 2:** the x509-file sample's payload carries `"address":{"city":"${city}"}`, an unresolved Velocity placeholder in the PKI test template (`PkiSdJwtIssuanceTest`). N-02a does not fix the template; N-09's JSON Schema gate must catch it (see N-09).
- **Size:** I10 exception: test-only gate, ~6.1k lines, one reviewable unit; coordinator decision 2026-12-07. The package is not split: it is test-only code for one gate, and splitting it would restart its review rounds. Measured against `design/extensibility`: 6,103 inserted lines at `a1b078a8` (review round 4), 6,540 after review round 5 (4,991 of them Java, all in test-only modules or `src/test`; 1,323 documentation). Review round 6 adds 702 Java lines (5,693 in all, still test-only): 6,160 lines inserted from the merge base `db5eda70` by `git diff --numstat`, the count that gives round 5's 4,991 Java lines. Review round 7 adds 406 Java lines and removes 30 (6,070 in all, still test-only): 6,541 lines inserted from `db5eda70` by the same count. Review round 8 adds 849 Java lines and removes 96 (6,823 in all, still test-only; 477 of the added lines are the rules test's): 7,298 lines inserted from `db5eda70` by the same count. Review round 9 adds 1,291 Java lines and removes 97 (8,017 in all, still test-only; 580 of the added lines are the tests', 711 the verifier's, of which about 360 are the RFC 3986 parser and the RFC 8259 reader): 8,504 lines inserted from `db5eda70` by the same count. Review round 10 adds 1,040 Java lines and removes 117 (8,940 in all, still test-only; 490 of the added lines are the tests', 550 the verifier's, of which about 250 are the strict JSON reading and `JsonNumber`): 9,449 lines inserted from `db5eda70` by the same count.
- **Acceptance:** CI runs the gate as a merge gate; a declared code that is no longer reported fails ("remove it"); G50 is marked fixed in doc 20 once N-02b also lands.

**N-02b Python SD-JWT verifier in CI** (about 450 lines)

- **Depends on:** N-02a.
- **Files:** `docs/design/tools/verify_sdjwt.py`, `test_verify_sdjwt.py`, `requirements-verify.txt` (+ OWF `sd-jwt` exact pin), `.github/workflows/rebuild-ci.yml`.
- **What it does:**
  - The same checks with OWF sd-jwt-python, plus pyca `cryptography` for the chain (`verify_directly_issued_by`), SANs and CRL.
  - Problem codes held equal to Java's by a `ProblemCodeRegistryTest` extension.
- **Negative tests:** the N-02a mutations under `target/sdjwt-mutations/` each fail on the code its `.expect` names.
- **Mirror N-02a review round 6:** process the `x5c` path without an anchor too, the topmost certificate's critical extensions and name constraints included, and report the codes the anchored run reports; report a wrong supplied anchor as the declarable `x5c.anchor:notAnchored` and `x5c.anchor:pkix:INVALID_SIGNATURE`; hold the name rules whatever else is wrong with a disclosure; compare keys by RFC 7638 thumbprint; call a certificate self-signed only when it also verifies under its own key; decode `did:key` kids beside a `cnf.jwk` (`cnf:didKeyUnresolvable` when it cannot).
- **Mirror N-02a review round 7:** hold the never-disclosable name rules at every reference to a digest, whichever the walk meets first, and report the repeated digest beside them; name a `did:key`'s key only by the bare DID or `did:key:<mb>#<mb>` (another fragment, a path or a query beside a `cnf.jwk` is `cnf:keysDisagree`); read the uncompressed P-256 point too, each coordinate below the field prime and the point on the curve.
- **Mirror N-02a review round 8:** refuse a KB-JWT `aud` that is no single string (`sdjwt.kb:audMismatch`); name a `did:jwk`'s key only bare or as `did:jwk:<value>#0`; refuse a misplaced `...` key (`sdjwt.disclosures:misplacedEllipsis`) and accept an empty disclosure name; read `iat`, `nbf` and `exp` from the processed payload, fractional values included; hold `aka_vcts` to -28 2.2.2.2 (`sdjwt.vct:akaVcts*`); parse the status uri as an RFC 3986 URI with a host (`sdjwt.status:uriInvalid`), its https scheme compared without case; refuse `did:key:#` and non-minimal multicodec varints.
- **Mirror N-02a review round 9:** read the status uri by RFC 3986 Appendix A's ABNF (an IPvFuture literal accepted; a non-digit port, a second `@`, a `[` in a query refused) and a non-string uri as `uriInvalid`; read `idx` exactly (an integer is a number with a zero fractional part); refuse any `crit` in the issuer or KB-JWT header and any padded or non-base64url JWS part (`crit`, `notBase64url`, never declarable) and a padded disclosure (`sdjwt.compact:notBase64url`); read each disclosure's bytes as strict UTF-8 RFC 8259 JSON with a string salt and name (`notDisclosure`, `saltNotString`, `nameNotString`); refuse reused salts (`saltReused`) and digests that are no canonical base64url of the hash length (`notDigest`); compare the KB-JWT window exactly; cap the provisional RSA key at 8192 bits.
- **Mirror N-02a review round 10:** read the issuer and KB-JWT header and payload as strict UTF-8 RFC 8259 JSON objects with no repeated member name before anything else reads them (`sdjwt.signature:notJson` stops the run, `sdjwt.kb:notJson`; both never declarable); hold a present issuer `aud` to the presentation's audience (`sdjwt.validity:audInvalid`, declarable; `:audMismatch`, never declarable); report a present non-object `status`, `null` included, as `notObject`; refuse userinfo in an http(s) status uri (`uriUserinfo`, declarable); read numbers exactly whatever their exponent; make `notDisclosure`, `saltNotString` and `nameNotString` never declarable.
- **Never-declarable codes (from N-02a review rounds 3 to 5, 9 and 10):** the Python registry carries `NEVER_DECLARABLE` with the codes (seventeen after round 5, twenty-one after round 9, twenty-seven after round 10) and refuses those lines in any `.gaps` it reads. Its sidecars need the same care as Java's: a mutation carries no presentation, so it reports `sdjwt.kb:noPresentation`, which its copied `.gaps` can never accept. Hold each mutation to its `.expect` code as `SdJwtMutationsTest` does, never to its `.gaps`; and never write a never-declarable line into a sidecar to make a mutation pass.

**N-07 ISO/IEC 19794-5 codec, template helper, mDL biometric validation; G51** (about 650 lines)

- **Depends on:** D-N10, D-N11, D-N21; N-01 (7.2.3 text).
- **Files:**
  - New module `certify-biometrics` (pure Java, no Spring, Web, JPA or Velocity): `FaceImageRecord` (encode/decode, `Edition.ISO_19794_5_2005`), `JpegInfo` (SOF0/SOF2 width and height, SOI/EOI), `Base64s` (base64url to standard base64).
  - `certify-template-velocity` `VelocityRenderer`: helper `_bio` with `faceRecord(b64)` (the mDL record) and `base64(b64)` (standard base64 for the national-ID SD-JWT `face[].data`, F10), registered with `putIfAbsent` like `_esc`.
  - `certify-format-mdoc` `MdocDataModelValidator`: when an mDL carries `biometric_template_face`, it must decode as a 19794-5 record whose single image is a JPEG that passes `portraitIsAJpeg`; otherwise `mdoc_data_model_invalid`.
  - `MdocElementTypes`: `biometric_template_signature` becomes `biometric_template_signature_sign`; `retina` is dropped (G51).
  - `certify-service/runtime-classpath.txt`.
- **Record values:** version `010\0`, 1 image, 0 feature points; gender, eye and hair colour 0 (unspecified); expression 0; pose 0; face image type 1 (full frontal); data type 0 (JPEG); width and height from the JPEG; colour space 1 (24-bit RGB); source type 0; device type 0; quality 0.
- **Tests:**
  - Round trip encoder to decoder; JMRTD `FaceInfo` (test scope, D-N21) decodes our record and returns the same JPEG and dimensions.
  - Our decoder reads a JMRTD-encoded record.
  - Length fields are consistent (record length equals the total bytes).
  - `_bio.base64` turns unpadded base64url into padded standard base64 and leaves standard base64 unchanged.
- **Negative tests** (each rejected with a named reason): wrong magic, version `030`, a truncated record, record length off by one, an image that is not a JPEG, a JPEG whose SOF disagrees with the declared width, two images, an EOI missing.
- **Invariants:** I4, I6 (declared addition).

**N-08a `claim169-1` profile in the mdoc formatter** (about 650 lines)

- **Depends on:** N-11a, N-01, D-N24, D-N25, D-N29.
- **Files:**
  - `MdocElementTypes`: profile tables by profile id; a new `Type.CLAIM169_BIOMETRICS` (an array of maps with text keys `data` bstr, `format` uint, `subFormat` uint, `issuer` tstr optional).
  - New `MdocDataModels` (registry: mDL by docType, as today; `claim169-1` by `formatConfig.dataModel` plus `formatConfig.namespace`).
  - New `Claim169MdocValidator`.
  - `MdocProcessor` (typed conversion of the new type; base64 or base64url `data` decoded to bstr).
  - `MdocFormatter.sign` (the `countryOfIssuance` = DSC `C` check, reusing the mDL `issuing_country` rule).
  - `MdocConstants` (`DATA_MODEL`, `NAMESPACE`).
- **Validation** (before signing; `mdoc_data_model_invalid`):
  - the mandatory set is present and non-empty;
  - every element is in the profile, or in another namespace (unknown names in the profile namespace are refused);
  - `dateOfBirth` is a full-date and not in the future;
  - the codes are in their sets;
  - language patterns; alpha-2 patterns;
  - the key 19/20 and `photo`/`photoFormat` co-requirements;
  - `face` has 1 to n entries, each format 0, sub-format 1, with a JPEG passing `portraitIsAJpeg`;
  - `issuingAuthority` is non-empty;
  - an `elementTypes` override that changes a profile type is refused (D6).
- **Negative tests:** each mandatory element missing; `gender` as a string; `dateOfBirth` with a time; a PNG in `face`; a `face` that is a single map rather than an array; `countryOfIssuance` `FR` under an `IN` DSC; an unknown element `fullname` (wrong case) in the profile namespace.
- **Invariants:**
  - I1: no golden declares `dataModel`.
  - I4.
  - I11: configurations without `dataModel` produce bytes equal to `e8496df6` (test).

**N-08b National-ID typing in the mdoc gate** (about 500 lines)

- **Depends on:** N-08a, N-11a.
- **Independent oracles:**
  1. **CDDL validator** (third party) over each IssuerSignedItem `elementValue` in the `in.co.loremipsum.demo.nationalid.1` namespace, against `claim169-1.cddl`. Candidates: Python `zcbor` (Apache-2.0) or the Rust `cddl` CLI (MIT). Pick the one whose tag-1004 and nested-map support N-01's examples prove, and pin it exactly (confirm).
  2. **Claim 169 round trip:** the decoded elements → `Claim169Mapper` → the independent decoder → values equal.
  3. **Multipaz 0.102.0** still decodes, verifies digests and the chain, and reports the namespace as untyped. That is expected and not a gap, because typing comes from (1).
- **Files:**
  - `IndependentMdocVerifier`: a new check `claim169.elementTypes`. It reads a JSON type table under `certify-testkit-mdoc` resources, kept equal to the CDDL by a drift test, and never reads `MdocElementTypes`.
  - `PROBLEM_CODES`.
  - `verify_mdoc.py`: `--cddl claim169-1.cddl --namespace …`.
  - `MdocIndependentVerificationTest`: a `-nid` sample signed under the x509-file dev IACA.
- **Acceptance:**
  - The `-nid` sample declares no gap in Multipaz, Authlete or pymdoccbor.
  - It passes CDDL and the round trip.
  - Each N-08a negative, re-signed as a mutation, fails on its stated code.

### 5.4 Phase 2: SD-JWT issuer features

**N-03 SD-JWT VC spec profile and X.509 policy** (about 600 lines)

- **Depends on:** N-02a, D-N14, D-N15.
- **Files:** `SdJwtFormatter`, a new `SdJwtIssuerCertificatePolicy` (in `certify-format-sd-jwt`), `SdJwtHolderKeys` (DID or JWK to a public JWK; `did:jwk` decode; `did:key` P-256/Ed25519 multibase, logic aligned with `MdocCoseKey`), `TrustAnchorRegistry` (`SD_JWT_ISSUER` purpose constant), `PublicKeyDescriptor`.
- **Behaviour** (opt-in by `formatConfig`; absent keys mean today's output):
  - `holderBinding: "cnf-jwk"` writes `cnf.jwk` without a private member.
  - `iat` = the signing instant truncated to seconds.
  - `validity` (ISO 8601 Duration) gives `exp` = `iat` + validity, capped at the signer's `notAfter` (the D7 pattern).
  - `_sd_alg: "sha-256"` is written explicitly when the profile is on.
- **Policy**, run before every SD-JWT signature once an `sd-jwt-issuer` anchor is configured: `X5C_MISSING`, `SIGNER_SELF_SIGNED`, `X5C_CARRIES_ANCHOR`, `SIGNER_NOT_YET_VALID`/`EXPIRED`, `NO_TRUSTED_CA`, `SAN_ISS_MISMATCH`, `SIGNER_REVOKED`, `CRL_STALE`; all `certificate_chain_invalid`. Without anchors: an INFO line at startup, nothing enforced.
- **Tests:** a national-ID-shaped sample passes the N-02 gate with no gap; each rule refused by a test; the golden replay is unchanged.
- **Negative tests:** an `iss` host differing from both SANs; a URI SAN with a trailing slash differing from `iss`; a leaf issued by another CA; a revoked serial; a CRL past the grace; `cnf-jwk` with a holder key that is not EC or OKP.

**N-04a `certify-pki`: issuer CA, SD-JWT signer and status signer profiles** (about 600 lines)

- **Depends on:** D-N5, D-N23. **Absorbs M-11g's `certify-pki` half** (the status-signer builder becomes a profile usable under any CA, including the IACA).
- **Files:** a new `IssuerCaProfiles` (`CaBuilder`, `SdJwtSignerBuilder`, `StatusSignerBuilder`), a new `IssuerCaValidator` (`ICA_*`, `SJS_*`, `SLS_*` named rules), `CrlBuilder.forCa` (`forIaca` delegates), `Serials` reused.
- **Profiles:**
  - **CA:** self-signed; C, O, CN; basicConstraints CA pathLen 0 critical; KU keyCertSign+cRLSign critical; SKI; CRL distribution point; at most 20 years; P-256/384/521.
  - **SD-JWT signer:** AKI = CA SKI; SKI; KU digitalSignature critical; no EKU; SAN dNSName+ and URI+ (at least one); CRL distribution point; at most 457 days; not a CA.
  - **Status signer:** as the SD-JWT signer plus EKU `1.3.6.1.5.5.7.3.45` critical (D-M11-9).
- **Tests:** validator positives plus one negative per rule; `openssl verify -x509_strict -crl_check` in CI; Multipaz chain validation (test scope).
- **Invariant:** I7.

**N-04b `certify-cli`: CA and signer commands** (about 700 lines)

- **Depends on:** N-04a.
- **Files:** new `CaCommand` and `SignerCommand` classes (`PkiCommand` is already 1,311 lines), registered under `pki`; `CrlState` generalised per CA; `certify-cli/README.md` (Recipe 6).
- **Commands:**
  - `pki ca create --profile sd-jwt-issuer -k ca.p12 --country IN --cn ... --crl-uri https://pki.loremipsum.co.in/sd-jwt-issuer/<id>.crl` (warns on a `github.io` host).
  - `pki signer issue --ca ca.p12 --profile sd-jwt|status (--csr|--generate -k issuer.p12 --alias nid-sdjwt@2026-12) --san-dns ... --san-uri ...`.
  - `pki crl issue --ca ca.p12 [--revoke] --next-update-days 90`.
  - `pki check --profile sd-jwt-issuer-ca|sd-jwt-signer|status-signer`.
  - Password handling, locks, canonical writes and "no CA key ever imported", all as M-07.
- **Negative tests:** `--san-uri` with a fragment, `http://`, an IP literal, a `--crl-uri` missing; `signer issue` with `--ca` pointing at an IACA under `--profile sd-jwt` (refused unless `--allow-iaca`, D-N5).

**N-05 SD-JWT trust anchors and publication mirror** (about 550 lines)

- **Depends on:** N-03, N-04a.
- **Files:** `trust/PkiProperties` (`certify.pki.trust-anchors.sd-jwt-issuer[]: {id, certificate, crl}`), `FileTrustAnchorRegistry` (purpose; `IssuerCaValidator` at startup; CRL refresh and forward-only rules shared with M-08), `IacaPublicationController` (generalised to `/pki/sd-jwt-issuer`, list plus `.pem`/`.der`/`.crl`, same filter chain style), `certify-nginx.conf` (a GET/HEAD-only location; `;` refused; CORS `*`), `check-public-guard.sh` cases, [14-configuration.md](./14-configuration.md).
- **Negative tests:** a CA violating `ICA_*` refuses startup; a duplicate id; a CRL from another CA; a backward cRLNumber is ERROR and the current CRL stays; POST is 403; `;` is 400/403.

**N-06 SD-JWT JWT status lists bound to the credential's signer** (about 650 lines)

- **Depends on:** N-03, N-05, M-11e; D-N7.
- **Files:** `TokenStatusListProperties` (`sd-jwt.signer: key-ref|credential-signer`, default `key-ref`), `TokenStatusListProvider` (an SD-JWT branch like the M-11e CWT branch), `TokenStatusListService` (`allocateJwt(purpose, signing)`; lists partitioned by signer certificate, re-signed by that signer with its `x5c`; storage as D-M11-4, no migration), `StatusListSignerPolicy` (the `sd-jwt-issuer` purpose), `StatusListPostgresTest`, gate sidecar `.statuslist.jwt` checked by the N-02 verifier (signature, `typ statuslist+jwt`, `sub` = uri, `exp`, bit, `x5c` equal to the credential's).
- **Negative tests:** a list signed by another signer is refused by the gate; a revoked signer quarantines the list (the M-11d batch semantics); the default mode's bytes are equal to `e8496df6` (I9).

### 5.5 Phase 2/3: national-ID profile, faces and deployment

**N-09 National-ID SD-JWT data model and Type Metadata** (about 600 lines)

- **Depends on:** N-02a, N-07 (`$_bio.base64`), N-11a, N-01, D-N26, D-N34.
- **Files:**
  - `certify-format-sd-jwt`:
    - new `SdJwtDataModels` (by `formatConfig.dataModel`);
    - new `Claim169SdJwtValidator`, which refuses with `sd_jwt_data_model_invalid` before signing;
    - `SdJwtFormatter`: optional `formatConfig.typeMetadata` (inlined like `template.content`). From it the formatter writes `vct#integrity` as a plain claim (SRI `sha256-<b64>`) and checks that its `vct` equals the configured `vct`.
  - The v2 preview surfaces the validator's result.
  - Product schemas: `docs/design/schemas/claim169-1/` (from N-01).
  - Deployment Type Metadata: `docker-compose/docker-compose-injistack/config/nid/vct/demo-national-id-v1.json` and `…-v1.schema.json`, the latter equal to the product schema plus envelope claims.
- **Rules:**
  - The same value rules as N-08a, applied to JSON types.
  - `face[*].data` is standard base64 decoding to a JPEG that passes the portrait rules.
  - **The SD policy is checked when the configuration is registered:**
    - every "always" attribute present must be an `sdClaim` path;
    - no "never" attribute may be one (`iss`, `vct`, `cnf`, `status`, `iat`, `exp`, `language`, `secondaryLanguage`, `version`, `countryOfIssuance`, `issuingAuthority`);
    - a mismatch refuses the configuration with a named problem.
- **Gate additions** (in N-02a's `IndependentSdJwtVerifier` and N-02b):
  - The processed payload (all disclosures applied) is validated against the JSON Schema by **networknt `json-schema-validator`** (JVM, test scope) and **`jsonschema`** (Python), both at exact pins.
  - The Claim 169 round trip (N-11a) runs on the payload.
  - `vct#integrity` equals the sha256 of the Type Metadata file.
  - An unresolved template placeholder fails the schema: the N-02a x509-file sample (`PkiSdJwtIssuanceTest-x509file`) carries `"address":{"city":"${city}"}` from the PKI test template, recorded by N-02a review round 2 and not fixed there; the schema run over that sample must fail on it until the template is fixed.
- **Negative tests:** base64url in `face[].data`; a PNG; `gender` `"2"` (a string); `dateOfBirth` `1990/01/01`; `fullName` configured as plain; `countryOfIssuance` configured as SD; a Type Metadata whose `vct` differs.
- **Invariants:** I1, I11.

**N-10a Synthetic faces and the mDL biometric template** (about 450 lines)

- **Depends on:** N-07; D-N13.
- **Files:** `docs/design/tools/generate_synthetic_faces.java` (replaces `generate_mdl_portraits.java`: 240x320 baseline JFIF, ICAO-like proportions, deterministic seed, "SPECIMEN" corner mark, target at most 12 KB), `config/mdl/portrait-{1,2,3}.jpg` (regenerated), `holders.json` (`portrait_capture_date`), `mdl.vm` (`portrait_capture_date`; `biometric_template_face` = `$_bio.faceRecord($portrait)`), `mdl-configuration.json` (claims and display), `smoke_mdl.py` (decodes the template with an independent Python 19794-5 reader written from the standard, not from the Java encoder).
- **Acceptance:** a fresh mDL passes the M-01 gate with no new gap; the Paradym and Talao imports are re-tested (size growth, R10).

**N-10b National-ID compose profile and smoke** (about 780 lines, mostly configuration)

- **Depends on:** N-03, N-05, N-08a, N-09, N-04b, M-11f deployed, and the ceremony below.
- **Files under `docker-compose/docker-compose-injistack/config/nid/`:**
  - `holders.json`: 3 fictional holders in **MOSIP identity shape** (D-N28):
    - `UIN` `TEST-NID-000N`;
    - `fullName` as `[{language: eng, value}]`, plus `kan` for one holder;
    - `firstName`, `lastName`;
    - `dateOfBirth` `YYYY/MM/DD`;
    - `gender` `MLE`/`FLE`;
    - `addressLine1` to `3`, `city`, `province`, `region`, `postalCode`;
    - `phone`, `email`;
    - `encodedPhoto` `face-N.jpg` (a binary field, D10; synthetic faces from N-10a's generator with new seeds).
  - `nid-mdoc.vm` and `nid-sdjwt.vm`. They map MOSIP to Claim 169: pick the primary and secondary language, replace `/` with `-`, turn the gender code into an integer through a Velocity map, join the address with `\n`, build `face = [{data, format: 0, subFormat: 1}]` (`$_bio.base64` for SD-JWT), and write every string through `$_esc.java`, as `mdl.vm` does.
  - `nid-mdoc-configuration.json`:
    - id `in.co.loremipsum.demo.nationalid.1`, `mso_mdoc`;
    - `dataModel: claim169-1`, `namespace`;
    - `cose_key` binding, ES256/EdDSA proofs;
    - signing `x509-file` alias `nid-dsc`, `without-anchor`;
    - `TokenStatusList`.
  - `nid-sdjwt-configuration.json`:
    - id `in.co.loremipsum.demo.nationalid.1.dc_sd_jwt`, `vct` = D-N26;
    - `dataModel: claim169-1`, `typeMetadata`, `sdClaim` per the SD column;
    - `holderBinding: cnf-jwk`, `jwk` binding, `x5c: without-anchor`, `validity` P30D;
    - signing alias `nid-sdjwt`;
    - `TokenStatusList`.
  - `vct/` (from N-09).
- **Other files:**
  - `seed.sh` (both configurations).
  - `certify-mdl.properties` and `certify-mdl-operator.properties`: aliases `nid-dsc` and `nid-sdjwt`, the `sd-jwt-issuer` anchor, `key-ref=x509-file:nid-sdjwt` (D-N7), data source `niddemo` with `binary-fields: encodedPhoto`.
  - `docker-compose.mdl.yaml` (mounts).
  - `config/mdl/README.md` (the ceremony runbook).
  - `docs/design/tools/smoke_nid.py`.
  - [VALIDATE.md](./VALIDATE.md) 6g.
- **Operator ceremony** (offline, Mac mini):
  1. `pki dsc issue --iaca ... --generate -k issuer.p12 --alias nid-dsc@2026-12`.
  2. `pki ca create --profile sd-jwt-issuer`.
  3. `pki signer issue --profile sd-jwt --generate -k issuer.p12 --alias nid-sdjwt@2026-12 --san-dns credentials.loremipsum.co.in --san-uri https://credentials.loremipsum.co.in/v1/certify/oid4vci`.
  4. `pki crl issue --ca …`.
  5. Copy the public CA and CRL to the samples tree.
- **`smoke_nid.py`:**
  - **mdoc:** pymdoccbor plus the chain to the IACA; CDDL validation; the Claim 169 round trip; `face` decoded by Pillow; the CWT status list (M-11f checks).
  - **SD-JWT:** sd-jwt-python signature, chain to the SD-JWT CA and SANs, disclosures; `jsonschema`; the Type Metadata fetched **from Pages**, with `vct#integrity` equal; a KB-JWT round trip; the JWT status list under the same CA.
  - **Across encodings:** for each holder, the mdoc and SD-JWT attribute values are equal after normalising bstr to base64 and tag 1004 to a string.
- **Acceptance:**
  - Both credentials are redeemed through the offer page.
  - Paradym and Talao: best effort for custom docTypes and `vct`s, results recorded (R17).
  - Smoke is green against the public host.
  - `check-public-*` green.

### 5.6 Phase 4: optional

**N-11b Claim 169 QR under our PKI** (about 600 lines; D-N16 (b), D-N20 (a), D-N33)

- **Depends on:** N-11a, N-07, N-10b.
- **Files:**
  - `certify-cli` `Claim169Command`. It reads data from the `niddemo` source by subject, maps it with `Claim169Mapper` (N-11a), not PixelPass's label mapper, and downscales the face to a 48x64 JPEG of at most 900 bytes (`certify-biometrics`).
  - Signing: CWT through `certify-signing` `CwtEnvelope` with `x509-file:nid-sdjwt` or a dedicated signer. Tag 61 around tag 18; `iss` `https://pki.loremipsum.co.in/nid`, `iat`/`nbf`/`exp`; `kid` = SHA-256 certificate thumbprint; no `x5chain`. Then zlib and Base45. It emits text and a PNG.
  - It also emits the public `jwks.json` for Pages.
  - README Recipe 7.
- **Tests:**
  - The independent decoder (D-N32) and MOSIP `vc-verifier` 1.9.0 `CwtVerifier` (test scope, using a local JWKS fixture) both verify the QR.
  - Size is at most 2,000 Base45 characters.
- **Negative tests:** an oversize face is refused; an unknown subject; a non-x509 key; a missing `iss`.

**N-12 Live interop runbook** (docs, about 250 lines)

- Runbook and wallet matrix in this document:
  - Paradym and Talao redeem both national-ID credentials (best effort for a custom docType and `vct`, R17).
  - The EUDI verifier with `issuer_chain` set to our IACA (mdoc) or SD-JWT CA verifies a presentation from Paradym.
  - After P5-03e, the demo wallet presents the mDL.
  - A self-hosted Inji Verify trial (D-N16 (d)), including the Claim 169 QR after N-11b.

### 5.7 Samples repository (`jainhitesh9998/vc-trust-samples`)

**S-01 Bootstrap and leak guard** (about 400 lines)

- **Depends on:** D-N18; the owner's DNS record (Status block).
- **Contents:**
  - `README` (TEST ONLY, what is published, what never is), `LICENSE`, Pages from `main`, `CNAME` `pki.loremipsum.co.in`.
  - `tools/leakscan.py`:
    - **Allow-list of paths and extensions** (`.pem` must parse as CERTIFICATE only, `.crl`, `.der` must parse as a certificate or CRL, `.json`, `.cddl`, `.jpg`, `.fac`, `.mdoc`, `.sdjwt`, `.cwt`, `.jwt`, `.png`, `.html`, `.js`, `.css`).
    - Deny regexes: `PRIVATE KEY`, `ENCRYPTED`, `"d"\s*:`, `"p"\s*:`, `"q"\s*:`, `PASSWORD`, `CERTIFY_.*PASSWORD`.
    - **PKCS#12 and PKCS#8 DER magic** (an ASN.1 SEQUENCE with version 3 at the head; a DER PrivateKeyInfo).
    - Any path under `~/.certify-mdl`, `~/.vc-trust-samples/holders` or a `*.p12`/`*.pfx`/`*.jks`/`*.key` name.
    - Run on the staged tree and on `git diff --cached`; abort non-zero on any match.
  - A pre-commit hook; a GitHub Action running `leakscan.py` plus a pinned `gitleaks` on every push and PR.
- **Acceptance:** test fixtures (a planted PEM key, a planted `.p12` renamed `.der`, a JWK with `d`) all abort; `curl -I` records the Pages content types for `.crl`, `.der`, `.pem`, `.jwt`, `.json` and `.cddl` (F16, D-N26).

**S-02 Publish** (about 750 lines)

- **Depends on:** S-01. The mDL part can ship now; the national-ID part waits for N-10b.
- `tools/fetch_credentials.py` acts as a wallet client:
  - offer (`/pre-authorized-data`, subjects `mdl-demo-1`… and `nid-demo-1`…, both national-ID configuration ids), token, nonce, proof JWT, credential;
  - P-256 holder keys created under `~/.vc-trust-samples/holders/` (0600, never in the repo); only the public JWK is written.
- `tools/publish.py`:
  - Mirrors the trust material, comparing the sha256 of each issuer download with the local public offline copy (abort on mismatch).
  - Publishes `vct/demo-national-id/v1.json`, `v1.schema.json` and `v1.cddl` **byte-identical** to the issuer repository (sha256 abort on mismatch). Adds `.nojekyll` if D-N26 needs a `.well-known/vct` copy.
  - Writes `trust-list.json` (`purpose, id, subject, sha256(DER), notBefore, notAfter, url, crl{url, sha256, nextUpdate}`), plus the `vct` and its integrity value.
  - Decodes credentials to JSON (CBOR diagnostic and JSON for mdoc; header, payload and disclosures for SD-JWT).
  - Builds an SD-JWT presentation disclosing `fullName` and `dateOfBirth`, plus the plain claims (`countryOfIssuance`, `issuingAuthority`, `language`) and a KB-JWT with `aud` = the Pages verifier URL and a published nonce, labelled "sample, replayable by design".
  - Writes `face-N.jpg` (national ID) next to `face-N.fac` and the decoded 19794-5 header JSON (mDL only), status snapshots under `status/snapshots/<date>/` with their `exp`, the **unsigned Claim 169 mapping JSON** of each national-ID sample (N-11a output, for display), and reference QR PNGs (section 6).
  - After N-11b: `nid/.well-known/jwks.json` and the reference Claim 169 QR PNGs.
  - Then runs `leakscan.py`, then `git commit` (push only after the owner confirms).

**S-03a Harness, Python** (about 700 lines) and **S-03b Harness, Node, plus the results table** (about 650 lines)

- **Depends on:** S-02.
- The matrix in section 7. Every library at an exact pin (lockfiles).
- `results/latest.json` (artifact, library@version, check, PASS/FAIL/SKIP, detail) is rendered into `index.html`; a SKIP never counts as a PASS.
- **Revocation test**, operator-run on the Mac mini because `/credentials/status` is local-only (D12):
  - Issue a throwaway mDL and a throwaway national-ID SD-JWT, revoke both through the admin API, wait for the batch job.
  - Every status library must report INVALID on both, and the published samples must stay VALID.
  - The throwaway credentials are never published.

**S-04 Static verifier page with QR scan** (about 800 lines, excluding the vendored bundle)

- **Depends on:** S-02, D-N16, D-N17.
- `verify/index.html` plus an esbuild bundle (vendored, SHA-256 pinned in a manifest, no CDN, strict CSP: `connect-src 'self' https://credentials.loremipsum.co.in`).
- **Libraries:** `@owf/mdoc`, `@sd-jwt/sd-jwt-vc` + `@sd-jwt/jwt-status-list`, `@owf/token-status-list`, `@peculiar/x509` + `pkijs` (chain and CRL), `pako`, `barcode-detector` (D-N17), and `ajv` + `ajv-formats` (in the vendored bundle manifest).
- **Inputs:** camera scan, paste, or file upload.
- **Trust:** `trust-list.json` from the same origin. Live status and the IACA CRL come from the issuer (CORS confirmed, F15); the SD-JWT CA CRL comes from Pages.
- **SD-JWT:**
  - Fetch the Type Metadata from the `vct` URL (same origin; the CSP is unchanged).
  - Verify `vct#integrity` with WebCrypto SHA-256.
  - Validate the processed payload with `ajv` against the schema.
  - Label claims from the Type Metadata `claims[].display`.
- **National-ID mdoc:**
  - Validate a JSON projection (bstr → base64, tag 1004 → date string) with the same `ajv` and a projection schema.
  - Check the CBOR tags explicitly in page code.
  - Labelled "projection check; the gate's CDDL check is authoritative".
- **Face:** check format 0 and sub-format 1, decode with `createImageBitmap`, display it.
- It shows each check with the library that made it.

**S-05 Freshness workflow** (about 250 lines)

- **Depends on:** S-03.
- A weekly scheduled Action:
  - Re-runs the harness against live status lists and CRLs.
  - Fails, and opens an issue, when any CRL is within 21 days of `nextUpdate` (the IACA CRL: 2027-02-12) or the trust list's sha256 no longer matches the issuer.
  - Checks the sha256 of the published Type Metadata, JSON Schema and CDDL against the issuer repository (R16).
  - Commits status snapshots and results (D-N19).

**S-06 Claim 169 in the verifier** (about 400 lines; after N-11b)

- The page detects a Base45 payload: inflate, tag 61 and COSE_Sign1, claim 169; the key resolved from `iss` at `nid/.well-known/jwks.json` (D-N33) and matched against `trust-list.json`; face shown.
- Cross-checked by the Claim 169 decoder of D-N32.

### 5.8 Order

```
Phase 0  N-00 (CRL done 2026-12-05; decisions recorded; M-11f merge+deploy; DNS)   P5-03b/c reviews continue
Phase 1  N-01 -> N-11a -> N-08a -> N-08b | N-02a -> N-02b | N-07 | S-01 -> S-02(mDL) -> S-03a/b(mDL) -> S-04(mDL)
Phase 2  N-03 (after N-02a) | N-04a -> N-04b | N-09 (after N-02a, N-07, N-11a) | N-10a (after N-07) -> redeploy mDL
Phase 3  N-05 -> N-06 ; ceremony (nid-dsc, SD-JWT CA, nid-sdjwt) ; N-10b -> deploy national ID
         S-02/S-03/S-04 (national ID) -> S-05
Phase 4  N-11b -> S-06 ; N-12 ; DC API experiment (section 6)
```

Notes on parallel work:

- None of these packages touches `static/offer/**`, so P5-03d-i proceeds in parallel.
- N-04a supersedes the `certify-pki` half of M-11g, which should not be built separately.
- A follow-on (not in this programme): P5-03's wallet accepting the national-ID mdoc, which reuses its mdoc reader unchanged.

## 6. QR flow design and size analysis

### 6.1 Sizes

**Capacities** (ISO/IEC 18004): version 40 byte mode holds 2,953 bytes at L and 2,331 at M. Phones read off a screen reliably only up to about version 25 (about 1 KB at M).

| Payload | Estimate | Fits in one QR? |
| --- | --- | --- |
| mDL IssuerSigned with a 240x320 JPEG portrait (about 8-12 KB), the same JPEG again in the 19794-5 template (+46 B header), MSO with about 16 digests (about 1 KB), DSC (about 600 B) | about 18-26 KB (today, 160x200 and no template: about 4-5 KB) | no |
| National-ID mdoc with face | about 10-14 KB | no |
| National-ID SD-JWT (issuer JWS with an `x5c` leaf about 1 KB base64 + payload about 1.2 KB) without the face, all disclosures | about 3.5-4 KB | no |
| The smallest SD-JWT presentation (3 disclosures + KB-JWT about 400 chars) | about 3.0-3.3 KB | no, not even at L. `x5c` is inside the signed header and cannot be dropped |
| Face disclosure alone (base64 twice, about 1.78 x image) | about 15-20 KB | no |
| Reference URL `https://pki.loremipsum.co.in/verify/#v1;c=nid-sdjwt-1;s=<22-char b64url sha256 prefix>` | about 90 chars | yes, version 5-6 at M |
| Claim 169 CWT (about 300 B demographics, about 900 B 48x64 JPEG face, about 120 B COSE and `kid`, about 35 B `iss`), zlib (JPEG incompressible), Base45 x1.5 | about 1.9-2.1 K alphanumeric | yes, about version 28-32 at M: fine from print, marginal from a screen. Adding `x5chain` (+about 900 chars) pushes it to version 38-40, hence `kid` only |

### 6.2 Flows

**Default (works end to end now with static hosting): reference QR plus Pages verifier (S-04).**

1. The QR carries the reference URL. The fragment is never sent to a server.
2. The page fetches the artifact from Pages and checks that its sha256 matches the QR. This binds the printed QR to exact bytes.
3. It verifies in the browser with third-party libraries: issuer signature, digests or disclosures, chain to `trust-list.json`, CRL, live status from the issuer, validity, the Type Metadata, `vct#integrity` and JSON Schema for the SD-JWT, the face, and the 19794-5 decode for the mDL.
4. A holder's own credential can be pasted or uploaded instead.

It proves issuer authenticity, integrity and current status. **It does not prove possession**: there is no device or KB signature over a fresh challenge. The published KB-JWT sample shows how key binding verifies, not that the presenter holds the key.

**Claim 169 (phase 4, N-11b/S-06).** The holder shows a self-contained signed identity QR. The Pages page, or a self-hosted Inji Verify, scans it and verifies it against the JWKS that `iss` names (`https://pki.loremipsum.co.in/nid/.well-known/jwks.json`, D-N33), whose key chains to the SD-JWT CA in `trust-list.json`. This is MOSIP's native answer to "scan the credential's QR". The QR discloses everything it carries, so it holds a minimal attribute set and a thumbnail, not the full national ID.

**OpenID4VP (presentation with holder binding)** needs a verifier with a backend:

- **A static page cannot receive `direct_post`.** `fragment` response mode only works same-device: it lands on the phone, not on the page showing the QR.
- **P5-03f's relay is a wallet-side relay**, not a verifier backend, and putting a verifier `response_uri` into Certify is outside an issuer's scope.
- **What works:**
  - The EUDI hosted verifier with `issuer_chain` set to our IACA or SD-JWT CA. Wallet: Paradym today (not verified in this repository; N-12 records it); the demo wallet after P5-03e.
  - Self-hosted Inji Verify with its service (D-N16 (d), unverified for mdoc and SD-JWT).
- **The W3C DC API is the one way a static page can be an OpenID4VP verifier.**
  - The page calls `navigator.credentials.get({digital: …})` with `openid4vp-v1-unsigned` and `response_mode: dc_api`, and receives the response in JavaScript.
  - Desktop Chrome shows its own cross-device QR to the phone.
  - It needs an Android wallet that registers our credentials with Credential Manager (Multipaz Wallet or CMWallet, unverified), and the page must verify the B.2.6.2 DC API handover.
  - Deferred as an experiment (D-N16 (c)). P5-03's non-goal (a page cannot *be* a DC API wallet) does not apply to a page *calling* it as a verifier.

**What works end to end today (2026-12-05).**

| Flow | Works |
| --- | --- |
| Wallet (Paradym, Talao) redeems the mDL | yes (without status until M-11f deploys) |
| Offline verification of an issued mDL with Multipaz, Authlete and pymdoccbor against the IACA | yes (CI and `smoke.py --mdl`) |
| A third-party SD-JWT verification gate | no (G50, N-02a/N-02b) |
| A national-ID credential in either encoding | no (N-08a, N-09, N-10b) |
| Type Metadata and schemas published on Pages | no (N-01, N-09, S-02) |
| A static page verifying a published mDL from a reference QR | not built (S-04); no blocker |
| Demo wallet presents to the EUDI, Multipaz or Paradym verifiers | no (P5-03d/e not started) |
| Claim 169 under our PKI | no (keymanager `kid` only on the legacy template path, F13) |

## 7. Verification matrix

**Artifacts:**

| Id | Artifact |
| --- | --- |
| A1 | mDL IssuerSigned |
| A2 | National-ID mdoc IssuerSigned (`in.co.loremipsum.demo.nationalid.1`) |
| A3 | National-ID SD-JWT VC as issued |
| A4 | National-ID SD-JWT presentation with KB-JWT |
| A5 | mDoc CWT status lists |
| A6 | SD-JWT JWT status list |
| A7 | Certificates and CRLs |
| A8 | ISO/IEC 19794-5:2005 face record (**mDL only**) |
| A9 | Claim 169: (a) unsigned mapping of A2/A3 (N-11a, gate); (b) signed QR (N-11b, optional) |
| A10 | Type Metadata, JSON Schema and CDDL as published |

Where each runs: **G** = issuer merge gate (CI); **H** = samples harness; **P** = Pages verifier page.

| Library (exact pin at implementation) | A1 | A2 | A3 | A4 | A5 | A6 | A7 | A8 | A9 | A10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Multipaz 0.102.0 (JVM) | G: MSO parse, digests, deviceKey, validity, chain to IACA, `DrivingLicense` types | G: same; **no typing** (no Multipaz type for this docType) | G: `SdJwt.verify`; no typing | G: `SdJwtKb.verify` round trip | G: `CompressedStatusList.fromCwt`, bit, x5chain equal (M-11b) | - | G: chain | - | - | - |
| Authlete `cbor` (JVM, test scope) | G: COSE_Sign1 | G | - | - | G | - | - | - | - | - |
| pymdoccbor 1.4.0 + pycose | G, H: signature, digests, chain | G, H | - | - | G: `verify_status_list.py` (M-11f) | - | - | - | - | - |
| `@owf/mdoc` + `@owf/token-status-list` (Paradym's versions) | G (M-11f probe), H, P: `verifyIssuerSigned`, status | G, H, P | - | - | G, H, P | H, P | - | - | - | - |
| `@auth0/mdl` | H: IssuerSigned via its DeviceResponse API **(confirm the IssuerSigned-only entry point)** | H | - | - | - | - | - | - | - | - |
| CDDL validator (`zcbor` or `cddl`, N-08b) | - | **G, H**: element values against `claim169-1.cddl` | - | - | - | - | - | - | - | G: the CDDL parses; positive and negative examples |
| OWF `sd-jwt` (Python) | - | - | G (N-02b), H: JWS by the `x5c` leaf, disclosures, `vct`, `cnf.jwk` | H: KB-JWT `typ`, `aud`, `nonce`, `iat`, `sd_hash` | - | - | - | - | - | - |
| `@sd-jwt/sd-jwt-vc` + `@sd-jwt/jwt-status-list` | - | - | H, P | H, P | - | H, P: signature, `sub` = uri, `exp`, bit | - | - | - | - |
| networknt `json-schema-validator` (JVM, test scope) | - | - | **G** | - | - | - | - | - | - | G: the schema compiles |
| Python `jsonschema` | - | - | **G** (N-02b), H | H | - | - | - | - | - | H |
| `ajv` + `ajv-formats` | - | P (projection) | **H, P** | H, P | - | - | - | - | - | H, P: Type Metadata shape, `vct#integrity` |
| Claim 169 decoder (D-N32) | - | **G** (round trip) | **G** (round trip) | - | - | - | - | - | G, H, P | - |
| PixelPass 0.8.0 (MOSIP; in the issuer runtime) | - | - | - | - | - | - | - | - | G: consistency for keys 1 to 18 and 62 only, **not counted as independent** | - |
| MOSIP `vc-verifier` 1.9.0 / Inji Verify (MOSIP family, R14) | - | - | - | - | - | - | - | - | (b): G (N-11b test scope), H | - |
| pyca `cryptography` 50 | - | - | G, H: SAN dNSName and URI versus `iss`, chain to the CA | - | - | G, H: list `x5c` chains to the same CA | G, H: profiles, AKI/SKI, CRL signature, `nextUpdate`, serial not revoked | - | - | - |
| OpenSSL 3 | G: DSC `-x509_strict -crl_check` | G | G: signer chain | - | G: list leaf | G | G, H: every certificate and CRL | - | - | - |
| `@peculiar/x509` + `pkijs` | P | P | P | P | P | P | P | - | - | - |
| Pillow (JPEG decode) / browser decode | - | G (smoke), H / P: `face[].data` | G (smoke), H / P: `face[].data` | - | - | - | - | - | H: QR thumbnail | - |
| JMRTD (JVM, test scope, D-N21) | - | - | - | - | - | - | - | G: `FaceInfo` decode, image equal, dimensions | - | - |
| Python 19794-5 reader (ours, from the standard) | - | - | - | - | - | - | - | G (smoke), H: header fields, record length | - | - |
| Cross-encoding equality (harness, ours) | - | H: A2 = A3 per holder | H | - | - | - | - | - | - | - |

**Checks common to every credential:**

- validity window at the check time;
- docType or `vct` as configured;
- no anchor in `x5c`/`x5chain`;
- serial positive and at most 20 octets;
- a TEST ONLY marker in `issuing_authority` (mDL) or `issuingAuthority` (national ID);
- the status entry's index lies inside the list (TSL §8.3 step 6);
- `countryOfIssuance` equals the DSC subject `C` (national-ID mdoc);
- `vct#integrity` matches the published Type Metadata (national-ID SD-JWT).

The revocation test is in S-03.

## 8. Risks

| # | Risk | Mitigation |
| --- | --- | --- |
| R1 | The IACA CRL lapses and mDL signing fails closed about 24 h after `nextUpdate` (`CRL_STALE`). **Closed for now:** renewed 2026-12-05, cRLNumber 2, `nextUpdate` 2027-03-05 | 90-day re-issue cadence; reminder 2027-02-12; S-05 alarm at 21 days |
| R2 | Claim 169 names, codes or formats drift between specification versions and libraries (PixelPass already lags at keys 19 to 23) | N-01 pins the version and sha256; profile id `claim169-1` is versioned; a specification change means `claim169-2` plus a new docType and `vct`, never an in-place edit |
| R3 | SD-JWT VC draft churn on `iss`/`x5c` rules | both SAN forms in the certificate; the policy accepts either |
| R4 | The demo national ID is mistaken for a real Indian ID, or for something MOSIP issued | TEST ONLY in `issuingAuthority`, display name and Type Metadata; `TEST-NID-` ids that cannot be valid UINs or Aadhaar numbers; fictional holders and synthetic faces; Pages banner; no MOSIP or government names in issuer strings |
| R5 | Published KB-JWT presentations are replayable | labelled samples; `aud` is the Pages verifier only; the nonce is published |
| R6 | Private-key leak through publication | allow-list plus deny patterns plus DER magic plus gitleaks in CI; no key-opening code in the samples repo; holder keys outside every repo |
| R7 | Pages caching (`max-age=600`) and DNS for the CRL distribution point | CRLs re-issued 30 days before `nextUpdate`; the custom domain keeps the URL stable |
| R8 | Pages status snapshots mistaken for live status | snapshot pages show `exp` and "not authoritative"; the page always checks live |
| R9 | The Mac mini down means status unverifiable | inherent to D-N8; Cloudflare tunnel health; documented |
| R10 | mDL size growth (template doubles the image) breaks a wallet | JPEG target of at most 12 KB; Paradym and Talao re-tested in N-10a before redeploy |
| R11 | Strict profile typing refuses a deployment's existing credentials | opt-in `dataModel` (D-N24); no existing configuration declares it; bytes unchanged without it (I11) |
| R12 | JMRTD LGPL | test scope, test-only module, never shipped (D-N21) |
| R13 | `PkiCommand` and `certify-pki` keep growing | new command classes; validators per profile family |
| R14 | Inji Verify embeds the same MOSIP verification library family the issuer embeds (F17) | counted as a third-party tool, not as independent of the issuer's runtime |
| R15 | Signer rotation for SD-JWT while `key-ref` is global | N-06 before a second SD-JWT signer or configuration exists |
| R16 | Pages is down or the Type Metadata is edited in place, so wallets cannot render, or `vct#integrity` mismatches | verification never depends on Type Metadata; files are immutable once published (D-N34); S-05 checks the sha256 weekly |
| R17 | Wallets (Paradym, Talao) do not accept or render a custom docType or `vct` | recorded in N-10b and N-12 as best effort (confirm); the offer page and the samples harness are the acceptance path |
| R18 | We wrote both the schemas and the code, so a misread of the specification passes every typing gate | schemas written from the specification text in N-01 and reviewed separately from the Java tables; the Claim 169 round trip with a MOSIP decoder (N-11a) is the semantic cross-check; drift tests tie the three tables together |
| R19 | Ambiguities in the Claim 169 specification (date format, address separator, alpha-2 or alpha-3, legal-status meaning) | each one is a (confirm) in N-01, resolved before N-08a; anything unresolved is left out of the demo data |
| R20 | No independent Claim 169 decoder exists outside the PixelPass family | D-N32 fallback: our own reader written from the specification, labelled not third-party; Inji Verify interop (N-12) as external evidence |

## 9. Corrections to the proposed defaults

1. **"credential_issuer is that origin."** It is `https://credentials.loremipsum.co.in/v1/certify/oid4vci` (F1). `iss` and the URI SAN must use it.
2. **"iss a URL whose host matches a DNS SAN."** Incomplete. Earlier SD-JWT VC drafts require a URI SAN equal to an `https` `iss`. Put both in the certificate.
3. **"Status list JWT hosted on Pages."** Wrong for a revocable credential. Pages cannot send `application/statuslist+jwt` (TSL §8.2 MUST, F16), cannot update a bit without the signer key, and a snapshot's `exp` expires it. Keep it on the issuer, snapshot on Pages.
4. **"CRL distribution point on Pages"** is acceptable only under a custom domain. A `github.io/<repo>` URL is baked into a 10-year CA. Never move the live IACA's distribution point (D-N9).
5. **"biometric_template_face format as per ISO/IEC 19794-5".** Plausible, but the repository records only "7.2.3". Read the text before encoding (N-01). Also, the code's table has two wrong identifiers (G51).
6. **"Image Information: token/full frontal."** Choose full frontal unless the generator guarantees token geometry.
7. **"Libraries the issuer does not use."** pymdoccbor and Multipaz are already the issuer repo's own gate (independent of the runtime, fine). Authlete `sd-jwt` is the issuer's builder and must never be an SD-JWT oracle. Inji Verify's library is embedded in the issuer.
8. **"National-ID face as a data URL."** The national-ID face `data` is **standard base64** in JSON (`contentEncoding: base64`), not a data URL. The data source delivers base64url (D10), so the N-07 helper is required. The mdoc takes base64 or base64url and stores a bstr.
9. **QR libraries.** jsQR, html5-qrcode and zxing-js are unmaintained. Use native `BarcodeDetector` with the zxing-wasm polyfill.
10. **"National-ID biometric as a 19794-5 record in an extension namespace."** Not by default (D-N12). Claim 169 has no code for one (F18); the JPEG sits in the `face` slot the vocabulary defines. The 19794-5 record belongs where ISO/IEC 18013-5 Table 5 defines it, in the mDL.
11. **"CRLs about 90-day nextUpdate."** Right. The live IACA CRL was first issued for 30 days; it was renewed for 90 days on 2026-12-05.
12. **"Portrait 240x320."** Fine, but the live mDL portraits are 160x200: regenerating them is a demo-data change (D-N13).
13. **"MOSIP national ID dates as MOSIP stores them."** MOSIP data uses `YYYY/MM/DD` (F20). Credentials use ISO full-date (tag 1004). Only the Claim 169 QR uses the specification's own date format.
14. **"Use MOSIP's CBEFF tooling to check the face."** It is on the issuer's runtime classpath (`kernel-biometrics-api`, F23), so it is not an independent verifier.
15. **"Use PixelPass to map the national ID to Claim 169."** PixelPass 0.8.0 lacks keys 19 to 23 and is embedded in the issuer. N-11a's mapper is the product path; PixelPass is a consistency check only.
16. **"Claim 169 QR verified by `kid` alone."** Inji Verify's `vc-verifier` 1.9.0 requires `iss` and `<iss>/.well-known/jwks.json` (F22), hence D-N33.

## 10. Non-goals

- In-person ISO/IEC 18013-5 retrieval (BLE/NFC device engagement), and a web page as a DC API wallet (P5-03).
- A signed VICAL (D15, later); ETSI trusted lists or LoTE; OpenID Federation.
- Face matching, liveness, quality scoring, or any real person's image.
- A national ID usable for any real identity purpose; any claim to be issued by MOSIP, UIDAI or any government; qualified certificates.
- `/.well-known/jwt-vc-issuer` metadata (deferred; `x5c` covers key validation).
- The national ID on the legacy `POST /issuance/credential` path (G35-style: the `niddemo` data source is not reachable there; the offers target `/oid4vci`).
- Changing the legacy Claim 169 QR path (`Claim169QrListener`, keymanager `kid`; rule 1).
- Uploading any credential to a hosted online verifier other than the OpenID4VP flows of N-12.

## 11. Not possible, or deferred

- **Not possible:**
  - A static Pages verifier receiving an OpenID4VP `direct_post`.
  - A full mDL, national-ID mdoc or national-ID SD-JWT (even a minimal presentation) in a single QR code.
  - Revoking through Pages alone.
  - Re-pointing the live IACA's CRL distribution point without breaking existing trust.
  - The hosted Multipaz verifier trusting our IACA (P5-03 finding).
  - Proof of possession in the reference-QR flow.
- **Deferred:**
  - The signed Claim 169 QR (N-11b/S-06, D-N16 (b)).
  - DC API verification on Pages (D-N16 (c)).
  - Inji Verify interop (D-N16 (d)).
  - 19794-5:2011 with a CBEFF wrapper for a MOSIP deployment that needs it (D-N12 (c)), and the 39794-5 edition.
  - An ISO/IEC 23220 photo-ID mapping as a separate docType (D-N30).
  - The dedicated SD-JWT status signer (D-N7 (b)).
  - The demo wallet holding the national-ID mdoc (P5-03 follow-on).
  - G49 nits (M-11f).

## 12. Critical files for implementation

- `certify-format-mdoc/src/main/java/io/mosip/certify/format/mdoc/MdocElementTypes.java` (with `MdocDataModelValidator.java`, `MdocProcessor.java` and `MdocConstants.java` in the same package)
- `certify-format-sd-jwt/src/main/java/io/mosip/certify/format/sdjwt/SdJwtFormatter.java`
- `certify-service/src/main/java/io/mosip/certify/status/TokenStatusListService.java` (with `TokenStatusListProvider.java`, `TokenStatusListProperties.java`)
- `certify-pki/src/main/java/io/mosip/certify/pki/IsoMdocProfiles.java` (with `AnnexBValidator.java`, `CrlBuilder.java`, and `certify-cli/src/main/java/io/mosip/certify/cli/PkiCommand.java`)
- `certify-testkit-mdoc/src/main/java/io/mosip/certify/testkit/mdoc/IndependentMdocVerifier.java` (model for the new `certify-testkit-sdjwt`; also `certify-service/src/main/java/io/mosip/certify/trust/FileTrustAnchorRegistry.java` and `certify-template-velocity/src/main/java/io/mosip/certify/template/velocity/VelocityRenderer.java`)
- `certify-service/src/main/java/io/mosip/certify/oid4vci/Claim169QrListener.java` (with `pixelpass-jar` 0.8.0 `ConstantsKt`, and `certify-service/src/test/resources/goldens/legacy-develop/issuance/claim169-cwt-summary.json`)
- `api-test/src/main/resources/injicertify/VCIMosipID/AddCredentialConfigMosipId/AddCredentialConfigurationForMosipid.hbs` (the MOSIP national-ID source shape; with `api-test/src/main/resources/config/valueMapping.properties`)
- `certify-service/src/main/java/io/mosip/certify/datasource/file/FileCredentialDataSource.java` and `docker-compose/docker-compose-injistack/config/mdl/mdl.vm` (the template model)
