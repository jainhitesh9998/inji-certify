# `claim169-1`: CDDL and JSON Schema for the Claim 169 national-ID profile

Written by N-01 on 2026-12-05, by hand from the specification text, never generated from Java. Keys 16 and 17 were removed on 2026-12-07 by the owner's answer to finding F-N01-1 (option (b)). Plan: [doc 21](../../21-national-id-and-trust-samples.md) sections 2.0 (pins), 2.3 (attribute set) and 5.3 (N-01). This directory is the source of truth for both schemas (D-N34); S-02 publishes byte-identical copies next to the Type Metadata.

## Files

| File | What it is |
| --- | --- |
| `claim169-1.cddl` | CDDL (RFC 8610; tag 1004 from RFC 8943) for the mdoc namespace, written as the map `{elementIdentifier: elementValue}`. Root rule `claim169-1-elements`. Every rule cites its Claim 169 key, or says "profile rule" |
| `claim169-1.schema.json` | JSON Schema 2020-12 for the JSON object an SD-JWT VC payload becomes after its disclosures are processed (RFC 9901 section 7.1: `_sd` and `_sd_alg` removed). `$defs/claim169-1-claims` holds the profile; `$defs/envelope` types the SD-JWT VC registered claims (draft-ietf-oauth-sd-jwt-vc-28 section 2.2.2.3) |
| `examples/mdoc/*.diag` | mdoc examples in CBOR diagnostic notation (RFC 8949 section 8) |
| `examples/sd-jwt/*.json` | SD-JWT examples as the reconstructed JSON |
| `examples/INDEX.tsv` | every example, the encodings it exists in, and the rule it breaks |
| `sources/claim169-spec-1.2.1.md` | MOSIP "169 - QR Code Specifications" 1.2.1, the normative source, copied from `Claim169/id-claim-169` at commit `d4b13ad53d41a7abdcc05cbb1d4d5973f678412d` (`published-specs/169-qr-code-specification-1.2.1.md`, MIT, licence in `sources/claim169-spec.LICENSE`). sha256 `a91e56aa20f815fd46b4314ea3d7dfe048831130a692620c3ad41433d967ed47` |
| `sources/idpass-claim169-0.3.0.schema.json` | The canonical decode schema of the reference decoder `claim169` 0.3.0 (`idpass/claim-169`, tag `v0.3.0` = `5bd8f24d1e131e379bccbae524bd01b75d09e7e2`, `schema/claim169.schema.json`, MIT, licence in `sources/idpass-claim169.LICENSE`). sha256 `08deca0448113287478a349f47a77f223622bf067c6c4e946441b02f77c6ae3f`. The element and claim names come from here (see "Names") |

## What the schemas say

The profile restricts Claim 169; it never widens it. Claim 169 1.2.1 section 3.1 says "All the fields here are optional", so every "mandatory" below is a profile rule.

- **Mandatory:** `id` (key 1), `language` (3), `fullName` (4), `dateOfBirth` (8), `countryOfIssuance` (23), `face` (62), and `issuingAuthority` (not Claim 169).
- **Closed:** an element or claim the profile does not list is refused (`fullname`, wrong case, is the test). The SD-JWT schema also allows the SD-JWT VC registered claims `iss`, `sub`, `iat`, `nbf`, `exp`, `vct` (required), `vct#integrity`, `cnf` and `status`.
- **Dates:** `dateOfBirth` is an RFC 3339 full-date: `#6.1004(tstr)` in CBOR, a `YYYY-MM-DD` string in JSON (D-N29). Claim 169's QR form `YYYYMMDD` and MOSIP's source form `YYYY/MM/DD` are refused. Calendar validity (`2023-02-30`) is asserted only when a JSON Schema validator enables format assertion; "not in the future" is the formatter's check (N-08a).
- **Codes:** `gender` 1/2/3 and `maritalStatus` 1/2/3 are integers (Claim 169 keys 9 and 14).
- **Languages:** `language` and `secondaryLanguage` are three lower-case letters (ISO 639-3, keys 3 and 20).
- **Countries:** `nationality` and `countryOfIssuance` are ISO 3166-1 alpha-2 in upper case. Claim 169 key 13 also allows three letters; the profile does not (D-N29).
- **Phone:** E.123 international notation (key 12): `+`, country code, digit groups separated by single spaces. `+919876543210` and `+44 20 7946 0001` pass; `9876543210` and `+91-98765-43210` fail. The schemas do not count digits (E.164 allows at most 15).
- **Co-requirement:** `secondaryFullName` (key 19) needs `secondaryLanguage` (key 20).
- **Keys 16 and 17 are not in the profile.** Claim 169 1.2.1 marks key 16 "Binary Image" and key 17 "Binary Image Format" "Deprecated - Use Object #62 instead". The owner dropped both on 2026-12-07 (N-01 finding F-N01-1, option (b); D-N2 now reads keys 1 to 15, 19 to 23 and 62). Neither schema names them, so the closed CDDL map and `additionalProperties: false` refuse them like any other unknown element (R23, R23b). The face travels only in key 62.
- **Face (key 62, `[Biometrics]`):** a non-empty array; each entry is `{data, format: 0, subFormat: 1, issuer?}` (Image, JPEG; D-N12), with no other keys. In JSON, `data` is padded standard base64 (RFC 4648 section 4); base64url and unpadded forms are refused. Whether the bytes are a JPEG is the formatter's check (`portraitIsAJpeg`), so the examples carry a 22-byte JFIF stub.
- **Not in the schemas:** `countryOfIssuance` equal to the Document Signer's `C` (N-08a), "TEST ONLY" in `issuingAuthority` (deployment data, not the product profile, D-N24), and JPEG decoding.

## Names

Claim 169 defines integer keys and English attribute names ("Full Name", "Date of Birth") only. It defines no JSON or text-key spelling: its informal JSON example uses `dob`, `SecondaryLangFullName`, `SecondaryLangCode`, `dataFormat` and `dataSubFormat`. The camelCase names here are those of the reference decoder's canonical decode schema (`sources/idpass-claim169-0.3.0.schema.json`), one for one: `id`, `version`, `language`, `fullName`, `firstName`, `middleName`, `lastName`, `dateOfBirth`, `gender`, `address`, `email`, `phone`, `nationality`, `maritalStatus`, `guardian`, `secondaryFullName`, `secondaryLanguage`, `locationCode`, `legalStatus`, `countryOfIssuance`, `face`, and in each biometric entry `data`, `format`, `subFormat`, `issuer`. (The decoder's schema also names keys 16 and 17, which the profile does not carry.) That is finding F-N01-2 (D-N25 keeps its names; only the citation changes), noted by the owner on 2026-12-07.

## Examples

Two positives per encoding (`positive-full` carries every profile element; `positive-minimal` carries the mandatory set) and one negative per rule. Each negative is one mutation of a positive, so it breaks exactly one rule:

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
| M01, M02 (mdoc only) | `dateOfBirth` without tag 1004; `face.data` as text |
| J01 to J04 (SD-JWT only) | `face.data` in base64url; unpadded; `vct` missing; `_sd` left in the processed payload |

The holder values are fictional. The phone number `+44 20 7946 0001` lies in the range Ofcom reserves for drama (London 020 7946 0000 to 0999, <https://www.ofcom.org.uk/phones-and-broadband/phone-numbers/numbers-for-drama>, retrieved 2026-12-05). The `cnf.jwk` in the SD-JWT examples is the public example key of RFC 9901 Appendix A; no private key appears anywhere.

## Validation (first run 2026-12-05; re-run 2026-12-07 after F-N01-1 (b) and again after review round 1 added R23b; all third-party tools, local)

| Tool | Version (exact) | Licence | Use | Result |
| --- | --- | --- | --- | --- |
| `cddl` Ruby gem (the RFC 8610 Appendix F tool) | 0.12.14 (gem sha256 `6a2f33a7e8983ea79c215ccdfb803adeed0e58bac757c57e6909b5173413029d`), Ruby 4.0.5 | MIT | validates each `.cbor` against `claim169-1.cddl` | 34 of 34 as expected (2 valid, 32 invalid) |
| `cbor-diag` Ruby gem (`diag2cbor.rb`) | 0.11.8 (gem sha256 `60784d8fb92a45a3316289f307e3adbab782d00176a13264895e41b515f44ece`) | Apache-2.0 | converts each `.diag` to CBOR | 34 of 34 converted |
| `jsonschema` (Python) | 4.26.0 with the `format` extra, Python 3.12 | MIT | checks the schema against the 2020-12 meta-schema, then validates each `.json` twice: patterns only (format as annotation, the 2020-12 default) and with `FormatChecker` | meta-schema check passes; 36 of 36 as expected in both modes (2 valid, 34 invalid) |
| `cddl` Rust crate (CLI) | 0.10.7 | MIT | second CDDL opinion | **not usable as a gate.** It accepts four negatives: R11, R18, R21 (it does not anchor `.regexp`, but RFC 8610 section 3.8.3 uses XSD regular expressions, which match the whole string) and R22 (it does not evaluate group choices inside a map; on 2026-12-05 it also accepted the retired key 16/17 co-requirement negatives for the same reason). It also exits 0 when validation fails, so only its log line is meaningful |
| `zcbor` (Python) | 0.9.3 | Apache-2.0 | candidate named in doc 21 N-08b | **not usable.** It cannot parse the schema: `TypeError: Could not parse this: '.ne ""'`, and with `.ne` replaced, `Could not parse this: '.regexp "[a-z]{3}"'` |

So N-08b pins the `cddl` gem 0.12.14 with `cbor-diag` 0.11.8 (finding F-N01-8). Commands, from the repository root, with the tools in throwaway locations under `/tmp`:

```bash
/opt/homebrew/bin/python3.12 -m venv /tmp/n01-venv
/tmp/n01-venv/bin/pip install "jsonschema[format]==4.26.0" zcbor==0.9.3
GEM_HOME=/tmp/n01-gems gem install --no-document cddl -v 0.12.14     # pulls cbor-diag 0.11.8
cargo install cddl --version 0.10.7 --locked --root /tmp/n01-cargo    # optional second opinion
export GEM_HOME=/tmp/n01-gems PATH=/tmp/n01-gems/bin:$PATH
D=docs/design/schemas/claim169-1; mkdir -p /tmp/n01-cbor
for f in $D/examples/mdoc/*.diag; do
  b=$(basename "$f" .diag); diag2cbor.rb "$f" > /tmp/n01-cbor/$b.cbor
  if cddl $D/claim169-1.cddl validate /tmp/n01-cbor/$b.cbor >/dev/null 2>&1; then echo "valid   $b"; else echo "invalid $b"; fi
done
/tmp/n01-venv/bin/python -I - "$D" <<'EOF'
import glob, json, os, sys
from jsonschema import Draft202012Validator, FormatChecker
d = sys.argv[1]; s = json.load(open(f"{d}/claim169-1.schema.json"))
Draft202012Validator.check_schema(s)
for mode, v in (("plain", Draft202012Validator(s)), ("format", Draft202012Validator(s, format_checker=FormatChecker()))):
    for f in sorted(glob.glob(f"{d}/examples/sd-jwt/*.json")):
        print(mode, "valid  " if v.is_valid(json.load(open(f))) else "invalid", os.path.basename(f))
EOF
```

Expected: every `positive-*` is `valid`, every `negative-*` is `invalid`. That a negative fails for its own reason only was checked on 2026-12-07 by decoding each example (`cbor2` with tags kept raw for mdoc) and comparing it with the positive it was made from: each differs in exactly one element (R23 in the one key 16/17 pair), and in JSON every `jsonschema` error points at that element (R10 to R12 add a `format` error on `dateOfBirth` when format assertion is on).

## Changing these files

The profile id is versioned. A change that accepts or refuses a value differently is `claim169-2` with a new docType and `vct` (doc 21 R2), never an edit in place once S-02 has published the files. Fixing a comment is fine. (F-N01-1 (b) changed `claim169-1` in place on 2026-12-07, before S-02 had published anything.) A drift test in N-08b ties the CDDL to the JSON type table in `certify-testkit-mdoc`, and N-09 ties the JSON Schema to the Type Metadata `claims`.
