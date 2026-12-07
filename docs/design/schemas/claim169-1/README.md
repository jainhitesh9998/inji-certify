# `claim169-1`: CDDL and JSON Schemas for the Claim 169 national-ID profile

Written by N-01 on 2026-12-05, by hand from the specification text, never generated from Java. Keys 16 and 17 were removed on 2026-12-07 by the owner's answer to finding F-N01-1 (option (b)). Review round 4 (2026-12-07) added the presentation schema, ended every JSON Schema pattern so that a trailing line terminator no longer passes, and replaced the `$id`, which was not a valid URN. Plan: [doc 21](../../21-national-id-and-trust-samples.md) sections 2.0 (pins), 2.3 (attribute set) and 5.3 (N-01). This directory is the source of truth for all three schemas (D-N34); S-02 publishes byte-identical copies next to the Type Metadata.

## Files

| File | What it is |
| --- | --- |
| `claim169-1.cddl` | CDDL (RFC 8610; tag 1004 from RFC 8943) for the mdoc namespace, written as the map `{elementIdentifier: elementValue}`. Root rule `claim169-1-elements`. Every rule cites its Claim 169 key, or says "profile rule" |
| `claim169-1.schema.json` | JSON Schema 2020-12 for the SD-JWT VC **as issued**: the JSON object the payload becomes after every one of its disclosures is processed (RFC 9901 section 7.1: `_sd` and `_sd_alg` removed). `$id` `tag:loremipsum.co.in,2026-12-05:claim169-1:schema`. `$defs`: `envelope` types the SD-JWT VC registered claims (draft-ietf-oauth-sd-jwt-vc-28 section 2.2.2.3), `claim169-1-values` holds the value rule of every profile claim and the key 19/20 co-requirement, `claim169-1-claims` adds the mandatory set, `claim169-1-closed` lists the only claims allowed |
| `claim169-1.presentation.schema.json` | JSON Schema 2020-12 for the processed payload of an SD-JWT VC **presentation**, in which the holder disclosed a subset. `$id` `tag:loremipsum.co.in,2026-12-05:claim169-1:presentation-schema`. It applies `envelope`, `claim169-1-values` and `claim169-1-closed` of the issuance schema by `$ref` and requires only the mandatory plain claims (see "Which schema applies where"). A validator must be given both files |
| `examples/mdoc/*.diag` | mdoc examples in CBOR diagnostic notation (RFC 8949 section 8) |
| `examples/sd-jwt/*.json` | SD-JWT examples as issued, as the reconstructed JSON (every disclosure applied) |
| `examples/sd-jwt-presentation/*.json` | SD-JWT presentation examples, as the processed payload of a presentation |
| `examples/INDEX.tsv` | every example, the encodings it exists in (`both` is `mdoc` and `sd-jwt`; `sd-jwt-presentation` is validated with the presentation schema), and the rule it breaks |
| `sources/claim169-spec-1.2.1.md` | MOSIP "169 - QR Code Specifications" 1.2.1, the normative source, copied from `Claim169/id-claim-169` at commit `d4b13ad53d41a7abdcc05cbb1d4d5973f678412d` (`published-specs/169-qr-code-specification-1.2.1.md`, MIT, licence in `sources/claim169-spec.LICENSE`). sha256 `a91e56aa20f815fd46b4314ea3d7dfe048831130a692620c3ad41433d967ed47` |
| `sources/idpass-claim169-0.3.0.schema.json` | The canonical decode schema of the reference decoder `claim169` 0.3.0 (`idpass/claim-169`, tag `v0.3.0` = `5bd8f24d1e131e379bccbae524bd01b75d09e7e2`, `schema/claim169.schema.json`, MIT, licence in `sources/idpass-claim169.LICENSE`). sha256 `08deca0448113287478a349f47a77f223622bf067c6c4e946441b02f77c6ae3f`. The element and claim names come from here (see "Names") |

## Which schema applies where

| What is checked | Schema | Where |
| --- | --- | --- |
| mdoc IssuerSigned, namespace `in.co.loremipsum.demo.nationalid.1`, every element as issued | `claim169-1.cddl` | N-08a (the same rules in the formatter), N-08b gate, S-03 harness; S-04 checks a JSON projection of the published samples against the issuance rules and labels it "the gate's CDDL check is authoritative" |
| mdoc DeviceResponse (the holder disclosed a subset) | none of these: every element is its own IssuerSignedItem (doc 21 2.3.3), so any element, mandatory or not, may be withheld, and the CDDL root rule requires the mandatory set | not in this programme |
| SD-JWT VC as issued, every disclosure applied | `claim169-1.schema.json` | N-09 (`Claim169SdJwtValidator` before signing; gate with networknt and `jsonschema`), N-02b, S-03, and S-04 for the published issued samples, which carry every disclosure |
| SD-JWT VC presentation, the disclosures the holder chose | `claim169-1.presentation.schema.json`, with `claim169-1.schema.json` loaded beside it | N-09 gate (the presentation its KB-JWT round trip builds), S-02 `publish.py`, S-03, S-04 for any SD-JWT the page cannot know to carry every disclosure |
| Type Metadata `v1.json` | neither: draft -13 and -28 define no `schema_uri` (removed in -12), so the Type Metadata references no schema. Both JSON Schemas and the CDDL are published beside it (`v1.schema.json`, `v1.presentation.schema.json`, `v1.cddl`) and found by convention and by the Pages index | S-02, S-05 |

Why a presentation needs its own rule: draft-ietf-oauth-sd-jwt-vc-28 section 5.6, "Whether a mandatory claim was included can be determined by a Holder that has all Disclosures by evaluating the path against the complete Unsecured Payload. A Verifier MUST NOT treat absence of a selectively disclosable claim from a presentation as evidence that the Issuer failed to include a mandatory claim." Section 5.6.3: "A claim that is mandatory can nonetheless be selectively disclosable". -28 has no JSON Schema of its own; these schemas follow its claim-metadata rule. So the presentation schema requires only the claims that are mandatory **and** plain, which a holder cannot withhold: `language`, `countryOfIssuance` and `issuingAuthority` (doc 21 2.3.3, "Mandatory" yes and "SD" never), plus `vct` through `envelope` (-28 2.2.2.3: REQUIRED, "MUST NOT be selectively disclosed"). The mandatory SD claims `id`, `fullName`, `dateOfBirth` and `face` may be absent. Everything else is the same as at issuance: each claim that is present obeys its value rule, a plain optional claim (`version`, `secondaryLanguage`) is present whenever it was issued, the key 19/20 co-requirement holds (`secondaryLanguage` is plain, so a disclosed `secondaryFullName` always has it), and the claim set is closed. Whether a claim was disclosed that the Type Metadata marks `sd: "never"` (or the reverse) cannot be seen in a processed payload; that is the -28 5.6 claim-metadata check, made by the verifier from the SD-JWT itself.

Why a second file rather than a documented rule ("drop `required` for SD claims"): every validator in the verification matrix (networknt, `jsonschema`, `ajv`) applies a schema without extra code, and the value rules are not copied but referred to by `$ref`, so the two schemas cannot drift apart on values. A documented rule would have to be re-implemented, the same way, in Java, Python and page code. Decision log, N-01 review round 4.

Every issued positive is also a valid presentation (disclosing everything is a presentation), and each presentation positive fails the issuance schema only on `required` for SD claims (`id` and `face`; with nothing disclosed also `fullName` and `dateOfBirth`). The validation run checks both.

## What the schemas say

The profile restricts Claim 169; it never widens it. Claim 169 1.2.1 section 3.1 says "All the fields here are optional", so every "mandatory" below is a profile rule.

- **Mandatory (as issued):** `id` (key 1), `language` (3), `fullName` (4), `dateOfBirth` (8), `countryOfIssuance` (23), `face` (62), and `issuingAuthority` (not Claim 169). **In a presentation:** `language`, `countryOfIssuance`, `issuingAuthority` and `vct` (see above).
- **Closed:** an element or claim the profile does not list is refused (`fullname`, wrong case, is the test). The SD-JWT schemas also allow the SD-JWT VC registered claims `iss`, `sub`, `iat`, `nbf`, `exp`, `vct` (required), `vct#integrity`, `cnf` and `status`.
- **Dates:** `dateOfBirth` is an RFC 3339 full-date: `#6.1004(tstr)` in CBOR, a `YYYY-MM-DD` string in JSON (D-N29). Claim 169's QR form `YYYYMMDD` and MOSIP's source form `YYYY/MM/DD` are refused. The JSON Schema carries both a `pattern` and `format: date`; the pattern alone refuses every other shape, so the result does not depend on format assertion. Calendar validity (`2023-02-30`) is asserted only when a JSON Schema validator enables format assertion; "not in the future" is the formatter's check (N-08a).
- **Codes:** `gender` 1/2/3 and `maritalStatus` 1/2/3 are integers (Claim 169 keys 9 and 14).
- **Languages:** `language` and `secondaryLanguage` are three lower-case letters (ISO 639-3, keys 3 and 20).
- **Countries:** `nationality` and `countryOfIssuance` are ISO 3166-1 alpha-2 in upper case. Claim 169 key 13 also allows three letters; the profile does not (D-N29).
- **Phone:** E.123 international notation (key 12): `+`, country code, digit groups separated by single spaces. `+919876543210` and `+44 20 7946 0001` pass; `9876543210` and `+91-98765-43210` fail. The schemas do not count digits (E.164 allows at most 15).
- **Line terminators:** a value followed by `\n`, `\r\n`, `\r`, U+0085, U+2028 or U+2029 fails every pattern-checked claim. Each JSON Schema `pattern` ends in `(?![\s\S])` ("nothing follows"), not `$`. JSON Schema patterns are ECMA-262 regular expressions, where `$` without the `m` flag matches only at the end of the input; but Python `re`, which `jsonschema` uses, also matches `$` before a final `\n`, and `java.util.regex`, which networknt `json-schema-validator` uses by default, matches it before any final line terminator. `(?![\s\S])` is the end of the input in all three (tested with Node 24, Python 3.12 and JDK 21; validation below). The CDDL needed no change: RFC 8610 section 3.8.3 `.regexp` takes an XSD regular expression, which matches the whole string, and the `cddl` gem compiles each as `\A(?:…)\z` (`lib/cddl.rb:304` in 0.12.14). Free-text claims (`address` and the names) have no pattern, and `address` uses `\n` as its separator.
- **Co-requirement:** `secondaryFullName` (key 19) needs `secondaryLanguage` (key 20).
- **Keys 16 and 17 are not in the profile.** Claim 169 1.2.1 marks key 16 "Binary Image" and key 17 "Binary Image Format" "Deprecated - Use Object #62 instead". The owner dropped both on 2026-12-07 (N-01 finding F-N01-1, option (b); D-N2 now reads keys 1 to 15, 19 to 23 and 62). No schema names them, so the closed CDDL map and the closed claim set refuse them like any other unknown element (R23, R23b). The face travels only in key 62.
- **Face (key 62, `[Biometrics]`):** a non-empty array; each entry is `{data, format: 0, subFormat: 1, issuer?}` (Image, JPEG; D-N12), with no other keys. In JSON, `data` is padded standard base64 (RFC 4648 section 4); base64url, unpadded forms and line breaks are refused. Whether the bytes are a JPEG is the formatter's check (`portraitIsAJpeg`), so the examples carry a 22-byte JFIF stub.
- **`$id`:** each JSON Schema is named by a tag URI (RFC 4151; `tag:loremipsum.co.in,2026-12-05:…`, minted under the domain that already names the docType and the `vct`). A tag names and never locates: "There is no authoritative resolution mechanism for tags" (RFC 4151 section 2.3), so a validator that was not given the issuance schema fails to resolve the presentation schema's `$ref` instead of fetching anything. The `$id` of 2026-12-05, `urn:io.mosip.certify:profile:claim169-1:schema`, was not a URN: RFC 8141 section 2 allows only letters, digits and hyphens in a namespace identifier (`NID = (alphanum) 0*30(ldh) (alphanum)`), and `ajv` 8.20.0 refused to load the schema ("URN without nid cannot be serialized"), so the S-04 page could not have used it.
- **Not in the schemas:** `countryOfIssuance` equal to the Document Signer's `C` (N-08a), "TEST ONLY" in `issuingAuthority` (deployment data, not the product profile, D-N24), and JPEG decoding.

## Names

Claim 169 defines integer keys and English attribute names ("Full Name", "Date of Birth") only. It defines no JSON or text-key spelling: its informal JSON example uses `dob`, `SecondaryLangFullName`, `SecondaryLangCode`, `dataFormat` and `dataSubFormat`. The camelCase names here are those of the reference decoder's canonical decode schema (`sources/idpass-claim169-0.3.0.schema.json`), one for one: `id`, `version`, `language`, `fullName`, `firstName`, `middleName`, `lastName`, `dateOfBirth`, `gender`, `address`, `email`, `phone`, `nationality`, `maritalStatus`, `guardian`, `secondaryFullName`, `secondaryLanguage`, `locationCode`, `legalStatus`, `countryOfIssuance`, `face`, and in each biometric entry `data`, `format`, `subFormat`, `issuer`. (The decoder's schema also names keys 16 and 17, which the profile does not carry.) That is finding F-N01-2 (D-N25 keeps its names; only the citation changes), noted by the owner on 2026-12-07.

## Examples

Two issued positives per encoding (`positive-full` carries every profile element; `positive-minimal` carries the mandatory set), three presentation positives, and one negative per rule. Each negative is one mutation of a positive, so it breaks exactly one rule. The issued negatives R31 to R36, J05 and J06 mutate `positive-minimal` (R34 adds a phone to it, as R20 does); the presentation negatives mutate `positive-s02-fullname-and-dateofbirth-disclosed`.

| Ids | Rules |
| --- | --- |
| R01 to R08 | each mandatory element missing; an empty mandatory string |
| R09 | unknown element (`fullname`) |
| R10 to R12 | `dateOfBirth` as `YYYYMMDD`, with a time, as `YYYY/MM/DD` |
| R13 to R15 | `gender` 4, `gender` `"MLE"`, `maritalStatus` 0 |
| R16, R17 | `language` `en`; `secondaryLanguage` `AR` (the Claim 169 example's value) |
| R18, R19 | `nationality` `IND`; `countryOfIssuance` `in` |
| R20, R21 | `phone` `9876543210`; `+91-98765-43210` |
| R22, R23, R23b | key 19 without key 20; key 16 with key 17 = 1, the pair the profile accepted until 2026-12-07; key 17 (`photoFormat` 1) without key 16. R23 is byte-identical to the 2026-12-05 `positive-full`, so it proves the change: the schemas at `b9efbc48` accept it, these refuse it. R23b (added 2026-12-07 by review round 1) is `positive-full` plus `photoFormat` alone; at `b9efbc48` the JSON Schema accepted it (its co-requirement ran only from `photo` to `photoFormat`) while the CDDL refused it, and now both refuse it as an unknown element. R24 (key 17 = 2) was retired with keys 16 and 17; its number is not reused |
| R25 to R30 | `face` as a single map (as the Claim 169 example CWT encodes it); empty; `format` 1; `subFormat` 4; `subFormat` missing; an unknown key `dataFormat` |
| R31 to R36 (review round 4) | a trailing line terminator: `language` `"eng\n"`; `countryOfIssuance` `"IN\n"` and `"IN\r\n"`; `phone` `"+44 20 7946 0001\n"`; `dateOfBirth` `"1985-11-30\n"` and `"1985-11-30\r\n"` (inside tag 1004 in mdoc). With the patterns of `4e198245`, Python `jsonschema` accepted R31, R32, R34 and, without format assertion, R35; it refused the CRLF cases R33 and R36, which `java.util.regex` (the networknt default) accepted. The CDDL refused all six then and now |
| M01, M02 (mdoc only) | `dateOfBirth` without tag 1004; `face.data` as text |
| J01 to J06 (SD-JWT only) | `face.data` in base64url; unpadded; `vct` missing; `_sd` left in the processed payload; `face.data` with a trailing line feed; `vct#integrity` with a trailing line feed (J05 and J06 added by review round 4; `4e198245` accepted both) |
| Presentation positives | `positive-s02-fullname-and-dateofbirth-disclosed` is S-02's planned presentation of `positive-minimal`: `fullName` and `dateOfBirth` disclosed, the plain claims as issued; `positive-s02-from-positive-full-version-and-secondarylanguage-ride-along` makes the same disclosures from `positive-full`, whose plain `version` and `secondaryLanguage` come along; `positive-nothing-disclosed-plain-claims-only` discloses nothing |
| P01 to P07 (presentation only) | mandatory plain claim missing: `language`, `countryOfIssuance`, `issuingAuthority`; `vct` missing; a disclosed `dateOfBirth` in the QR form `19851130`; `secondaryFullName` disclosed without `secondaryLanguage`; `_sd` left in the processed payload |

The holder values are fictional. The phone number `+44 20 7946 0001` lies in the range Ofcom reserves for drama (London 020 7946 0000 to 0999, <https://www.ofcom.org.uk/phones-and-broadband/phone-numbers/numbers-for-drama>, retrieved 2026-12-05). The `cnf.jwk` in the SD-JWT examples is the public example key of RFC 9901 Appendix A; no private key appears anywhere.

## Validation (first run 2026-12-05; re-run 2026-12-07 after F-N01-1 (b), after review round 1 added R23b, and after review round 4; all third-party tools, local)

| Tool | Version (exact) | Licence | Use | Result (review round 4) |
| --- | --- | --- | --- | --- |
| `cddl` Ruby gem (the RFC 8610 Appendix F tool) | 0.12.14 (gem sha256 `6a2f33a7e8983ea79c215ccdfb803adeed0e58bac757c57e6909b5173413029d`), Ruby 4.0.5 | MIT | validates each `.cbor` against `claim169-1.cddl` | 40 of 40 as expected (2 valid, 38 invalid) |
| `cbor-diag` Ruby gem (`diag2cbor.rb`) | 0.11.8 (gem sha256 `60784d8fb92a45a3316289f307e3adbab782d00176a13264895e41b515f44ece`) | Apache-2.0 | converts each `.diag` to CBOR | 40 of 40 converted; the escapes in R31 to R36 decode to the intended `\n` and `\r\n` (checked with `cbor2`) |
| `jsonschema` (Python) | 4.26.0 with the `format` extra (`referencing` 0.37.0), Python 3.12 | MIT | checks both schemas against the 2020-12 meta-schema, then validates each example twice: patterns only (format as annotation, the 2020-12 default) and with `FormatChecker`. `sd-jwt/` against the issuance schema, `sd-jwt-presentation/` against the presentation schema with both schemas in one `referencing.Registry` | meta-schema check passes for both; in both modes 44 of 44 issued (2 valid, 42 invalid) and 10 of 10 presentations (3 valid, 7 invalid) as expected |
| `ajv` (Node) | `ajv` 8.20.0 (`Ajv2020`, npm `integrity` `sha512-Thbli+OlOj+iMPYFBVBfJ3OmCAnaSyNn4M1vz9T6Gka5Jt9ba/HIR56joy65tY6kx/FCF5VXNB819Y7/GUrBGA==`) with `ajv-formats` 3.0.1 (`sha512-8iUql50EUR+uUcdRQ3HDqa6EVyo3docL8g5WJ3FNcWmu62IbkGUue/pEyLBW8VGKKucTPgqeks4fIU1DA4yowQ==`), Node 24.15.0 | MIT | both schemas added to one instance with `strict: true` and `allErrors: true`; each example validated with `validateFormats: false` and with `ajv-formats` | both schemas compile in strict mode; in both modes the same counts as `jsonschema` |
| `java.util.regex` | JDK 21.0.11 | GPL-2.0 with Classpath Exception | each pattern of the issuance schema, old and new, against its valid sample with no suffix and with each line terminator appended | the six new patterns match only the bare value; the six patterns of `4e198245` matched every suffix. Only the regular expressions were tested: no Java JSON Schema validator was run (networknt is N-09's) |
| `cddl` Rust crate (CLI) | 0.10.7 | MIT | second CDDL opinion | **not usable as a gate** (not re-run in review round 4). It accepts four negatives: R11, R18, R21 (it does not anchor `.regexp`, but RFC 8610 section 3.8.3 uses XSD regular expressions, which match the whole string) and R22 (it does not evaluate group choices inside a map; on 2026-12-05 it also accepted the retired key 16/17 co-requirement negatives for the same reason). It also exits 0 when validation fails, so only its log line is meaningful |
| `zcbor` (Python) | 0.9.3 | Apache-2.0 | candidate named in doc 21 N-08b | **not usable** (not re-run in review round 4). It cannot parse the schema: `TypeError: Could not parse this: '.ne ""'`, and with `.ne` replaced, `Could not parse this: '.regexp "[a-z]{3}"'` |

So N-08b pins the `cddl` gem 0.12.14 with `cbor-diag` 0.11.8 (finding F-N01-8). Commands, from the repository root, with the tools in throwaway locations under `/tmp`:

```bash
/opt/homebrew/bin/python3.12 -m venv /tmp/n01-venv
/tmp/n01-venv/bin/pip install "jsonschema[format]==4.26.0" zcbor==0.9.3
GEM_HOME=/tmp/n01-gems gem install --no-document cddl -v 0.12.14     # pulls cbor-diag 0.11.8
cargo install cddl --version 0.10.7 --locked --root /tmp/n01-cargo    # optional second opinion
mkdir -p /tmp/n01-ajv && npm install --prefix /tmp/n01-ajv --save-exact --ignore-scripts ajv@8.20.0 ajv-formats@3.0.1
export GEM_HOME=/tmp/n01-gems PATH=/tmp/n01-gems/bin:$PATH
D=docs/design/schemas/claim169-1; mkdir -p /tmp/n01-cbor
for f in $D/examples/mdoc/*.diag; do
  b=$(basename "$f" .diag); diag2cbor.rb "$f" > /tmp/n01-cbor/$b.cbor
  if cddl $D/claim169-1.cddl validate /tmp/n01-cbor/$b.cbor >/dev/null 2>&1; then echo "valid   $b"; else echo "invalid $b"; fi
done
/tmp/n01-venv/bin/python -I - "$D" <<'EOF'
import glob, json, os, sys
from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource
d = sys.argv[1]
iss = json.load(open(f"{d}/claim169-1.schema.json")); pre = json.load(open(f"{d}/claim169-1.presentation.schema.json"))
for s in (iss, pre): Draft202012Validator.check_schema(s)
reg = Registry().with_resources([(s["$id"], Resource.from_contents(s)) for s in (iss, pre)])
for mode in ("plain", "format"):
    fc = FormatChecker() if mode == "format" else None
    for schema, sub in ((iss, "sd-jwt"), (pre, "sd-jwt-presentation")):
        v = Draft202012Validator(schema, registry=reg, format_checker=fc)
        for f in sorted(glob.glob(f"{d}/examples/{sub}/*.json")):
            print(mode, sub, "valid  " if v.is_valid(json.load(open(f))) else "invalid", os.path.basename(f))
EOF
node - "$D" <<'EOF'
const fs = require("fs"), path = require("path"), d = process.argv[2];
const Ajv2020 = require("/tmp/n01-ajv/node_modules/ajv/dist/2020").default, addFormats = require("/tmp/n01-ajv/node_modules/ajv-formats").default;
const load = f => JSON.parse(fs.readFileSync(f, "utf8"));
for (const mode of ["plain", "format"]) {
  const ajv = new Ajv2020({ strict: true, allErrors: true, validateFormats: mode === "format" });
  if (mode === "format") addFormats(ajv);
  const iss = load(`${d}/claim169-1.schema.json`), pre = load(`${d}/claim169-1.presentation.schema.json`);
  ajv.addSchema(iss); ajv.addSchema(pre);
  for (const [id, sub] of [[iss.$id, "sd-jwt"], [pre.$id, "sd-jwt-presentation"]])
    for (const f of fs.readdirSync(`${d}/examples/${sub}`).sort())
      console.log(mode, sub, ajv.getSchema(id)(load(`${d}/examples/${sub}/${f}`)) ? "valid  " : "invalid", path.basename(f));
}
EOF
```

Expected: every `positive-*` is `valid`, every `negative-*` is `invalid`. That a negative fails for its own reason only was checked by machine in review round 4, for both JSON validators in both modes: each example was compared with the positive it was made from, and every error had to fall on the claim that differs (a `required`, `additionalProperties` or `dependentRequired` error by the claim it names; R23 differs in the key 16/17 pair; R10 to R12, R35, R36 and P05 add a `format` error on `dateOfBirth` when format assertion is on). Each mdoc negative, decoded with `cbor2` 6.3.0 (tag 1004 kept raw), differs from its positive in exactly one element.

## Changing these files

The profile id is versioned. A change that accepts or refuses a value differently is `claim169-2` with a new docType and `vct` (doc 21 R2), never an edit in place once S-02 has published the files. Fixing a comment is fine. (F-N01-1 (b) changed `claim169-1` in place on 2026-12-07, and so did review round 4, before S-02 had published anything.) A drift test in N-08b ties the CDDL to the JSON type table in `certify-testkit-mdoc`. N-09 ties the issuance schema to the Type Metadata `claims` (`mandatory: true` is the issuance `required` list), and the presentation schema's `required` list to the claims with `mandatory: true` and `sd: "never"`, plus `vct`.
