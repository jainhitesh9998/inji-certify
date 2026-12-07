#!/usr/bin/env node
/*
 * P5-03a and P5-03b behaviour check: the offer page keeps an issued mDL in this browser, the demo wallet lists, shows
 * and deletes what it kept, and the presentation is built from it - the OpenID4VP 1.0 `SessionTranscript` and the
 * `DeviceResponse` - with the samples both independent verifiers read
 * (docs/design/wp/P5-03-demo-wallet-presentation.md, work packages P5-03a and P5-03b, plan sections 4.2, 4.7, 4.14).
 *
 * Plain Node (24, the version CI pins), no npm dependencies, no browser, no server:
 *   node docs/design/tools/check-offer-wallet.mjs
 * It shares the fake DOM, the fake fetch, the fake IndexedDB and the check helpers with check-offer-page.mjs, and
 * evaluates the page's own `src` scripts (cbor.js, mdoc.js, wallet-store.js, wallet.js; `scripts: "real"`), so
 * `Cbor.encode`, `Mdoc.readIssuerSigned`, `WalletStore` and the wallet page are the shipped files, not stubs.
 *
 * The storage scenarios (`storageConformance`, `walletDeleteScenarios`) are exported and take the IndexedDB factory
 * they run on: run directly they use the harness's fake, and docs/design/tools/wallet-probe/idb-crosscheck.mjs runs
 * the same ones on fake-indexeddb, an implementation of IndexedDB 3.0, so the fake and the page are both held to what
 * the standard does.
 *
 * The fixtures are of two kinds, on purpose:
 *
 * - `mdl-a`, recorded from **Certify's own `MdocFormatter`** (`certify-format-mdoc`'s WalletFixtureRecorderTest, plan
 *   4.12): the 15 elements the demo issues to `mdl-demo-1`, committed under docs/design/tools/fixtures/wallet/ with the
 *   holder key it was issued to. This is the layout the issuer really writes - an IssuerAuth whose payload is a bstr
 *   holding `#6.24(bstr .cbor MSO)`, and a DSC-only x5chain as a single bstr (RFC 9360 section 2) - and it is what a
 *   self-built fixture got wrong.
 * - built here, byte part by byte part, in the same ISO/IEC 18013-5 8.3.2.1.2 shape, plus the encodings a reader must
 *   also accept: a non-preferred tag head (`d9 00 18`), indefinite lengths, a `#6.18`-tagged COSE_Sign1. Each part's
 *   expected [start, end) is recorded as it is concatenated, so the slices and digests are computed independently of
 *   `Cbor.spans`, the reader under test.
 *
 * Sections 20-24 are P5-03b. The transcript vectors are the OpenID4VP 1.0 appendix's own, and everything they assert is
 * written a second time here in the harness's own encoder (`transcriptOf`, `deviceAuthenticationOf`, `sigStructureOf`),
 * so a defect in `cbor.js` or `mdoc.js` cannot hide behind itself: the device signature is verified with `node:crypto`
 * over bytes this file assembles. Section 24 records the samples `docs/design/tools/wallet-probe/probe.mjs` (`@owf/mdoc`)
 * and `certify-conformance-mdoc`'s `WalletPresentationConformanceTest` (Multipaz) verify: positives a verifier must
 * accept with exactly the expected elements, negatives it must reject at the check they name.
 *
 * Sections 25-32 are P5-03c: the X.509 reader the request checks rely on, and request intake (links, the single fetch,
 * R1-R11, the error responses, the hosted verifiers' captures, the wallet page), signed with the `verifier/` fixtures.
 *
 * What it cannot check: a real browser's IndexedDB (the fake is the storage model, cross-checked against
 * fake-indexeddb by wallet-probe/idb-crosscheck.mjs), a rendered layout, and the HTTP headers (check-offer-page.mjs is
 * offline; OfferPageTest recomputes the inline script's hash from the bytes the controller serves and finds it in the
 * Content-Security-Policy).
 */
import { createHash, createPrivateKey, createPublicKey, sign, verify, webcrypto, constants } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

import { openPage, parseMarkup, check, equal, section, counts, Element, Text, FakeIndexedDB, taskTimers, REPO,
    OID4VCI_ISSUER, OID4VCI_DOCUMENT, DEFAULT_AS_METADATA, offerByValue, offerDocument } from "./check-offer-page.mjs";

const STATIC = resolve(REPO, "certify-service/src/main/resources/static/offer");
const FIXTURES = resolve(REPO, "docs/design/tools/fixtures/wallet");
const DOC_TYPE = "org.iso.18013.5.1.mDL";
const PID_DOCTYPE = "eu.europa.ec.eudi.pid.1";
const MDL_NAMESPACE = "org.iso.18013.5.1";
const DB_NAME = "certify-demo-wallet";

/** Runs one shipped module with the globals it expects, returning its single global. */
function shipped(file, globals, name) {
    const names = Object.keys(globals);
    const values = names.map((key) => globals[key]);
    return new Function(...names, readFileSync(resolve(STATIC, file), "utf8") + `; return ${name};`)(...values);
}

const Cbor = shipped("cbor.js", {}, "Cbor");
const Mdoc = shipped("mdoc.js", { Cbor, crypto: webcrypto, btoa }, "Mdoc");

const hex = (bytes) => Buffer.from(bytes).toString("hex");
const b64url = (bytes) => Buffer.from(bytes).toString("base64url");
const hash = (algorithm, bytes) => new Uint8Array(createHash(algorithm.replace("-", "").toLowerCase()).update(bytes).digest());
const bytesOf = (value) => new Uint8Array(Buffer.from(value));
const sameBytes = (left, right) => hex(left) === hex(right);

/* ---------------------------------------------------------------- fixtures */

/**
 * Concatenates byte parts, recording each part's [start, end) as it is written. A fixture's expected slices therefore
 * come from the concatenation itself - not from `Cbor.spans`, the reader under test.
 */
class Bytes {
    constructor() {
        this.parts = [];
        this.length = 0;
    }

    add(part) {
        const bytes = Buffer.from(part);
        const start = this.length;
        this.parts.push(bytes);
        this.length += bytes.length;
        return { start, end: this.length };
    }

    bytes() {
        return new Uint8Array(Buffer.concat(this.parts, this.length));
    }
}

/** The preferred CBOR head for a major type and argument, written here rather than by `Cbor.encode`. */
function head(major, argument) {
    const bits = major << 5;
    if (argument < 24) return Uint8Array.of(bits | argument);
    if (argument < 256) return Uint8Array.of(bits | 24, argument);
    if (argument < 65536) return Uint8Array.of(bits | 25, argument >> 8, argument & 0xff);
    return Uint8Array.of(bits | 26, (argument >>> 24) & 0xff, (argument >> 16) & 0xff, (argument >> 8) & 0xff, argument & 0xff);
}

const tstr = (value) => {
    const bytes = Buffer.from(value, "utf8");
    return Buffer.concat([Buffer.from(head(3, bytes.length)), bytes]);
};
const bstr = (value) => Buffer.concat([Buffer.from(head(2, value.length)), Buffer.from(value)]);
/** A tag head, in its preferred form or in the (legal, non-preferred) three-byte form RFC 8949 allows. */
const tagHead = (tag, nonPreferred) => nonPreferred ? Uint8Array.of(0xd9, tag >> 8, tag & 0xff) : head(6, tag);

/** A stand-in for a DER certificate: mdoc.js reads the chain into a list, it does not parse certificates. */
const DUMMY_DER = new Uint8Array([0x30, 0x03, 0x02, 0x01, 0x01]);
const SECOND_DER = new Uint8Array([0x30, 0x03, 0x02, 0x01, 0x02]);

const HOLDER_A = await webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
const HOLDER_B = await webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
const HOLDER_A_JWK = await webcrypto.subtle.exportKey("jwk", HOLDER_A.publicKey);
const HOLDER_B_JWK = await webcrypto.subtle.exportKey("jwk", HOLDER_B.publicKey);
const HOLDER_A_PRIVATE = await webcrypto.subtle.exportKey("jwk", HOLDER_A.privateKey);
const HOLDER_B_PRIVATE = await webcrypto.subtle.exportKey("jwk", HOLDER_B.privateKey);

/** A COSE_Key for a P-256 JWK, or the override a negative case needs. */
function coseKey(jwk, override) {
    if (override) return override;
    return new Map([[1, 2], [-1, 1], [-2, bytesOf(Buffer.from(jwk.x, "base64url"))], [-3, bytesOf(Buffer.from(jwk.y, "base64url"))]]);
}

/**
 * Assembles one IssuerSigned the way ISO/IEC 18013-5 8.3.2.1.2 and RFC 9052 4.2 lay it out: `nameSpaces` of tag-24
 * IssuerSignedItemBytes and an `issuerAuth` COSE_Sign1 whose element 2 is a **byte string** holding
 * `#6.24(bstr .cbor MSO)` - the layout Certify's MdocFormatter writes. `options.forms` selects the encodings a reader
 * must also accept (`nonPreferredTagHead`, `indefiniteLengths`, `taggedCose`); `options.tamper` re-encodes one element's
 * value after its digest was computed (check 4); `options.payloadWithoutTag` writes the bare MSO map as the payload's
 * content, which is the "not tag 24" refusal (check 1).
 *
 * The shapes a decoder hides, each one a refusal (review round 2): `coseWrap` puts issuerAuth inside another tag than 18
 * (tag 24 as `#6.24(bstr .cbor COSE_Sign1)`); `payloadWrap` tags element 2 (tag 24 as `#6.24(bstr .cbor bstr)`, which
 * decodes to the very bstr a payload is); `protectedAsMap` writes element 0 as a map; `itemForms` writes an element as
 * a bare map (`"bare"`) or `#6.55799(map)` (`"tag55799"`), its digest taken over exactly those bytes so that only the
 * tag-24 check can refuse it.
 *
 * The COSE headers and the MSO's typed maps (review round 3): `protectedRaw` is the protected header's map content (the
 * builder wraps it in the bstr), `unprotectedRaw(x5chainValue)` writes the whole unprotected header map, and
 * `valueDigests(digests)` replaces the MSO's valueDigests (a text DigestID, say).
 *
 * Review round 4: `rawItems[identifier](digestId, random)` writes that element's IssuerSignedItem map bytes by hand (the
 * bstr's content; its digest is taken over the tag-24 item that wraps them), for a key or a digestID `Cbor.encode`
 * would never write; `itemForms` also takes `"tag24tagged"` (`#6.24(#6.99(bstr))`); `msoTag` wraps the MSO map in a
 * tag inside its bstr, and `msoContentTag` wraps that bstr in a tag inside the tag 24.
 *
 * P5-03b review round 2: `elements` may be a `Map` of `[namespace, elements]` instead of an object, for a namespace
 * order or a namespace name an object cannot express: JS writes `"2"` before `"10"` in an object's own keys, and a
 * P5-03b check needs the issuer's order, "10" then "2".
 */
function buildIssuerSigned(options) {
    const forms = options.forms || {};
    const algorithm = options.digestAlgorithm || "SHA-256";
    const msoTag = tagHead(24, forms.nonPreferredTagHead);
    const coseTag = tagHead(18, forms.nonPreferredTagHead);

    const itemParts = new Map();
    const digests = new Map();
    let digestId = 0;
    // an object's own keys are reordered for integer-like names; a Map keeps what the caller wrote
    const namespaceEntries = options.elements instanceof Map ? [...options.elements]
        : Object.entries(options.elements);
    for (const [namespace, namespaceElements] of namespaceEntries) {
        const byDigestId = new Map();
        const items = [];
        for (const [identifier, value] of Object.entries(namespaceElements)) {
            const itemMap = (elementValue) => Cbor.encode(new Map([
                ["digestID", digestId],
                ["random", new Uint8Array(16).fill(digestId + 1)],
                ["elementIdentifier", identifier],
                ["elementValue", elementValue],
            ]));
            const rawItem = (options.rawItems || {})[identifier];
            const content = rawItem !== undefined ? Buffer.from(rawItem(digestId, new Uint8Array(16).fill(digestId + 1)))
                : itemMap(value);
            const form = (options.itemForms || {})[identifier];
            const signed = form === "bare" ? Buffer.from(content)
                : form === "tag55799" ? Buffer.concat([Buffer.from(head(6, 55799)), Buffer.from(content)])
                : form === "tag24tagged" ? Buffer.concat([Buffer.from(msoTag), Buffer.from(head(6, 99)), bstr(content)])
                : Buffer.concat([Buffer.from(msoTag), bstr(content)]);
            const written = options.tamper === identifier
                ? Buffer.concat([Buffer.from(msoTag), bstr(itemMap("changed after signing"))])
                : signed;
            byDigestId.set(digestId, hash(algorithm, signed));
            items.push({ elementIdentifier: identifier, digestID: digestId, bytes: new Uint8Array(written) });
            digestId++;
        }
        digests.set(namespace, byDigestId);
        itemParts.set(namespace, items);
    }

    const chain = options.x5chain === undefined ? [DUMMY_DER] : (Array.isArray(options.x5chain) ? options.x5chain : [options.x5chain]);
    const x5chainValue = options.chainForm === "array" || chain.length > 1
        ? Buffer.concat([Buffer.from(head(4, chain.length)), ...chain.map((der) => bstr(der))])
        : bstr(chain[0]);

    const mso = new Map([
        ["version", "1.0"],
        ["digestAlgorithm", algorithm],
        ["valueDigests", options.valueDigests ? options.valueDigests(digests) : digests],
        ["deviceKeyInfo", new Map([["deviceKey", coseKey(options.holder, options.deviceKey)]])],
        ["docType", options.docType],
        ["validityInfo", new Map([["signed", "2026-11-01T00:00:00Z"], ["validFrom", "2026-11-01T00:00:00Z"],
            ["validUntil", "2026-12-01T00:00:00Z"]])],
    ]);
    const msoMap = Buffer.from(Cbor.encode(mso));
    const msoBytes = options.msoTag === undefined ? msoMap : Buffer.concat([Buffer.from(head(6, options.msoTag)), msoMap]);
    const msoContent = options.msoContentTag === undefined ? bstr(msoBytes)
        : Buffer.concat([Buffer.from(head(6, options.msoContentTag)), bstr(msoBytes)]);
    const trailing = Buffer.from(options.payloadTrailing || []);
    // ISO/IEC 18013-5 9.1.2.4: the payload's content is #6.24(bstr .cbor MSO), tag head and all - and nothing else
    const payload = options.payloadWithoutTag
        ? Buffer.concat([msoBytes, trailing])
        : Buffer.concat([Buffer.from(msoTag), msoContent, trailing]);

    // issuerAuth: [protected, unprotected, payload, signature] (RFC 9052 4.2); element 2 is a bstr either way
    const issuerAuth = new Bytes();
    issuerAuth.add(forms.indefiniteLengths ? Uint8Array.of(0x9f) : head(4, 4));
    const protectedMap = options.protectedRaw === undefined ? Cbor.encode(new Map([[1, -7]])) : Buffer.from(options.protectedRaw);
    issuerAuth.add(options.protectedAsMap ? protectedMap : bstr(protectedMap));
    issuerAuth.add(options.unprotectedRaw !== undefined ? Buffer.from(options.unprotectedRaw(x5chainValue))
        : Buffer.concat([Buffer.from(head(5, 1)), head(0, 33),
            Buffer.from(options.x5chainRaw === undefined ? x5chainValue : options.x5chainRaw)]));
    issuerAuth.add(options.payloadWrap === undefined ? bstr(payload)
        : Buffer.concat([Buffer.from(head(6, options.payloadWrap)), options.payloadWrap === 24 ? bstr(bstr(payload)) : bstr(payload)]));
    issuerAuth.add(bstr(new Uint8Array(64))); // a placeholder signature: the page checks structure, not this signature
    if (forms.indefiniteLengths) issuerAuth.add(Uint8Array.of(0xff));
    let issuerAuthBytes = Buffer.from(issuerAuth.bytes());
    if (forms.taggedCose) issuerAuthBytes = Buffer.concat([Buffer.from(coseTag), issuerAuthBytes]);
    if (options.coseWrap !== undefined) {
        issuerAuthBytes = Buffer.concat([Buffer.from(head(6, options.coseWrap)),
            options.coseWrap === 24 ? bstr(issuerAuthBytes) : issuerAuthBytes]);
    }

    // the IssuerSigned map, its parts' ranges recorded as they are written
    const out = new Bytes();
    out.add(forms.indefiniteLengths ? Uint8Array.of(0xbf) : head(5, 2));
    out.add(tstr("nameSpaces"));
    const nameSpacesStart = out.length;
    out.add(forms.indefiniteLengths ? Uint8Array.of(0xbf) : head(5, itemParts.size));
    const items = new Map();
    for (const [namespace, namespaceItems] of itemParts) {
        out.add(tstr(namespace));
        out.add(forms.indefiniteLengths ? Uint8Array.of(0x9f) : head(4, namespaceItems.length));
        const ranges = [];
        for (const item of namespaceItems) {
            const range = out.add(item.bytes);
            ranges.push({ elementIdentifier: item.elementIdentifier, digestID: item.digestID, start: range.start, end: range.end });
        }
        if (forms.indefiniteLengths) out.add(Uint8Array.of(0xff));
        items.set(namespace, ranges);
    }
    if (forms.indefiniteLengths) out.add(Uint8Array.of(0xff)); // closes nameSpaces' own map
    const nameSpacesRange = { start: nameSpacesStart, end: out.length };
    out.add(tstr("issuerAuth"));
    const issuerAuthRange = out.add(issuerAuthBytes);
    if (forms.indefiniteLengths) out.add(Uint8Array.of(0xff)); // closes the IssuerSigned map
    return { bytes: out.bytes(), items, nameSpacesRange, issuerAuthRange, digests, mso, docType: options.docType };
}

const MDL_ELEMENTS = {
    [MDL_NAMESPACE]: {
        family_name: "Ipsum",
        given_name: "Lorem",
        birth_date: new Cbor.Tagged(1004, "1985-04-12"),
        portrait: new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46]),
        age_over_18: true,
    },
};
const PID_ELEMENTS = {
    "eu.europa.ec.eudi.pid.1": {
        family_name: "Ipsum",
        given_name: "Lorem",
        birth_date: "1985-04-12",
        nationality: "IN",
    },
};
const MDL_A = buildIssuerSigned({ docType: DOC_TYPE, holder: HOLDER_A_JWK, elements: MDL_ELEMENTS });
const MDL_B = buildIssuerSigned({ docType: DOC_TYPE, holder: HOLDER_B_JWK, elements: MDL_ELEMENTS });
const PID = buildIssuerSigned({ docType: PID_DOCTYPE, holder: HOLDER_A_JWK, elements: PID_ELEMENTS });
/** The same mDL in the encodings a byte-preserving reader must also accept (RFC 8949 3.1, 3.2.3; RFC 9052 4.2). */
const MDL_TAGGED_COSE = buildIssuerSigned({ docType: DOC_TYPE, holder: HOLDER_A_JWK, elements: MDL_ELEMENTS,
    forms: { taggedCose: true } });
const MDL_NON_PREFERRED = buildIssuerSigned({ docType: DOC_TYPE, holder: HOLDER_A_JWK, elements: MDL_ELEMENTS,
    forms: { nonPreferredTagHead: true, taggedCose: true } });
const MDL_INDEFINITE = buildIssuerSigned({ docType: DOC_TYPE, holder: HOLDER_A_JWK, elements: MDL_ELEMENTS,
    forms: { indefiniteLengths: true } });
const MDL_TWO_CERTIFICATES = buildIssuerSigned({ docType: DOC_TYPE, holder: HOLDER_A_JWK, elements: MDL_ELEMENTS,
    x5chain: [DUMMY_DER, SECOND_DER], chainForm: "array" });

/**
 * `mdl-a`: the IssuerSigned Certify's own MdocFormatter produced for `mdl-demo-1`'s 15 elements, and the holder key it
 * was issued to (plan 4.12). Recorded by WalletFixtureRecorderTest with `-Dwallet.fixture.record=true`; see
 * docs/design/tools/fixtures/wallet/README.md.
 */
const CERTIFY_ISSUER_SIGNED = bytesOf(readFileSync(resolve(FIXTURES, "mdl-a.issuersigned")));
const CERTIFY_HOLDER = JSON.parse(readFileSync(resolve(FIXTURES, "mdl-a.holder.jwk"), "utf8"));
/** The elements the demo issues to mdl-demo-1 (config/mdl/holders.json, config/mdl/mdl.vm), in the template's order. */
const MDL_DEMO_1_ELEMENTS = ["family_name", "given_name", "birth_date", "issue_date", "expiry_date", "issuing_country",
    "issuing_authority", "document_number", "portrait", "driving_privileges", "sex", "age_over_18", "nationality",
    "resident_city", "un_distinguishing_sign"];
const CERTIFY_PUBLIC_JWK = { kty: CERTIFY_HOLDER.kty, crv: CERTIFY_HOLDER.crv, x: CERTIFY_HOLDER.x, y: CERTIFY_HOLDER.y };

/** The page's WebCrypto with `generateKey` answering the fixture holder's key, imported non-extractable. */
function cryptoForFixture(holder = { publicJwk: HOLDER_A_JWK, privateJwk: HOLDER_A_PRIVATE }) {
    const calls = [];
    return {
        subtle: new Proxy(webcrypto.subtle, {
            get(target, property) {
                if (property === "generateKey") {
                    return async (...args) => {
                        calls.push(args);
                        return {
                            privateKey: await webcrypto.subtle.importKey("jwk", holder.privateJwk,
                                { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]),
                            publicKey: await webcrypto.subtle.importKey("jwk", holder.publicJwk,
                                { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]),
                        };
                    };
                }
                const value = Reflect.get(target, property);
                return typeof value === "function" ? value.bind(target) : value;
            },
        }),
        randomUUID: () => webcrypto.randomUUID(),
        getRandomValues: (array) => webcrypto.getRandomValues(array),
        // every call the page made, in order: (algorithm, extractable, usages)
        generateKeyCalls: calls,
    };
}

/** The page's WebCrypto with the **real** `generateKey`: it records what the page asked for and the pair it produced. */
function cryptoRecordingRealKeys() {
    const calls = [];
    const pairs = [];
    return {
        subtle: new Proxy(webcrypto.subtle, {
            get(target, property) {
                if (property === "generateKey") {
                    return async (...args) => {
                        calls.push(args);
                        const pair = await webcrypto.subtle.generateKey(...args);
                        pairs.push(pair);
                        return pair;
                    };
                }
                const value = Reflect.get(target, property);
                return typeof value === "function" ? value.bind(target) : value;
            },
        }),
        randomUUID: () => webcrypto.randomUUID(),
        getRandomValues: (array) => webcrypto.getRandomValues(array),
        generateKeyCalls: calls,
        generatedPairs: pairs,
    };
}

/**
 * Asserts the one call the page must make (plan 4.2): a P-256 ECDSA key, generated non-extractable, usable only for
 * signing. Asserting what the page asked for is the point: a stub that ignored its arguments let a page asking for an
 * extractable key pass every other check.
 */
function assertGenerateKeyCall(label, calls) {
    equal(`${label}: the page generated exactly one key`, calls.length, 1);
    if (!calls.length) return;
    const [algorithm, extractable, usages] = calls[0];
    equal(`${label}: the key is ECDSA P-256`, [algorithm && algorithm.name, algorithm && algorithm.namedCurve], ["ECDSA", "P-256"]);
    equal(`${label}: the private key was generated non-extractable`, extractable, false);
    equal(`${label}: its only usage is sign`, [...usages], ["sign"]);
}

const CONFIGURATIONS = { mdoc: { format: "mso_mdoc", doctype: DOC_TYPE } };
const ISSUER_DOCUMENT = Object.assign({}, OID4VCI_DOCUMENT, { credential_configurations_supported: CONFIGURATIONS });
const CREDENTIAL_ANSWER = (credentials) => ({ status: 200, body: { credentials: credentials.map((credential) => ({ credential: b64url(credential.bytes) })) } });

/** Opens the offer page with the shipped scripts, an mso_mdoc configuration and one offer ready to redeem. */
function openOffer(options = {}) {
    const page = openPage({ subjects: [] }, {
        scripts: "real",
        pagePath: resolve(STATIC, "index.html"),
        configurations: options.configurations || CONFIGURATIONS,
        issuerMetadata: { [OID4VCI_ISSUER]: Object.assign({}, ISSUER_DOCUMENT, options.issuerDocument || {}) },
        asMetadata: DEFAULT_AS_METADATA,
        offers: [offerByValue("keep", offerDocument(OID4VCI_ISSUER, options.configurationId || "mdoc", "keep-code"))],
        credential: options.credential || CREDENTIAL_ANSWER([MDL_A]),
        indexedDB: options.indexedDB,
        crypto: options.crypto || cryptoForFixture(),
        // P5-03a: /offer/wallet/config. 404 means certify.offer-page.wallet.enabled=false: no Keep box, no storage.
        walletConfig: options.walletConfig === undefined ? true : options.walletConfig,
    });
    return page;
}

/** Creates the offer and runs the page's wallet, as a visitor does. */
async function issue(page) {
    await page.settle();
    page.el("subject").value = "mdl-demo-1";
    await page.createOffer();
    await page.runWallet();
    await page.settle();
}

const credentialsIn = (fake) => {
    const database = fake.databases.get(DB_NAME);
    return database === undefined ? [] : [...database.stores.get("credentials").records.values()];
};

/** The records' metadata without their key material, for a readable assertion. */
const summary = (fake) => credentialsIn(fake).map((record) => [record.format, record.docType, record.credentialConfigurationId,
    record.issuerSigned.length, record.privateKey && record.privateKey.type, record.privateKey && record.privateKey.extractable]);

/**
 * Opens the wallet page against an IndexedDB factory (the harness's fake, or another implementation), with the shipped
 * scripts. `walletConfig: false` makes `wallet/config` answer 404, as it does with the wallet switched off. Every fetch
 * the page makes is recorded in `requests` (I9).
 *
 * P5-03c adds: `pageUrl`, so a same-device invocation can arrive in the query or the fragment;
 * `respond`, the answers to every other request (`{status, body, contentType, contentLength}` or `"throw"`); and
 * `clock`, the instant the page's `new Date()` reads, so the request checks run under a faked clock.
 */
function openWallet(indexedDB, options = {}) {
    const source = readFileSync(resolve(STATIC, "wallet.html"), "utf8");
    const { ids: elements, scripts } = parseMarkup(source);
    const document = {
        getElementById(id) { return elements.get(String(id)) ?? null; },
        createElement: (tag) => new Element(String(tag).toLowerCase()),
        createTextNode: (data) => new Text(data),
    };
    const requests = [];
    const replacedUrls = [];
    const pageUrl = new URL(options.pageUrl || "https://credentials.example/v1/certify/offer/wallet");
    const fetch = async (url, init = {}) => {
        const target = new URL(String(url), pageUrl).href;
        const request = {
            method: (init.method || "GET").toUpperCase(),
            url: target,
            headers: Object.assign({}, init.headers || {}),
            body: init.body,
            redirect: init.redirect,
        };
        requests.push(request);
        if (target === new URL("/v1/certify/offer/wallet/config", pageUrl).href) {
            const enabled = options.walletConfig === undefined ? true : options.walletConfig;
            const text = JSON.stringify({ enabled });
            return enabled
                ? { status: 200, headers: { get: () => null }, body: null, text: async () => text }
                : { status: 404, headers: { get: () => null }, body: null, text: async () => "" };
        }
        if (typeof options.respond === "function") {
            const answer = options.respond(request);
            if (answer === "throw") throw new TypeError("fetch failed");
            if (answer !== undefined) {
                const text = typeof answer.body === "string" ? answer.body
                    : JSON.stringify(answer.body === undefined ? "" : answer.body);
                return {
                    status: answer.status,
                    headers: { get: (name) => {
                        const header = String(name).toLowerCase();
                        if (header === "content-type") return answer.contentType || "";
                        if (header === "content-length") return answer.contentLength === undefined ? null : String(answer.contentLength);
                        return null;
                    } },
                    body: {
                        getReader() {
                            let sent = false;
                            return {
                                read: async () => (sent ? { done: true, value: undefined }
                                    : (sent = true, { done: false, value: new TextEncoder().encode(text) })),
                                cancel: async () => {},
                            };
                        },
                    },
                    text: async () => text,
                };
            }
        }
        return { status: 404, headers: { get: () => null }, body: null, text: async () => "" };
    };
    // a faked clock: `new Date()` answers the pinned instant, every other Date call is the real one
    const PinnedDate = options.clock === undefined ? Date : class extends Date {
        constructor(...args) { if (args.length === 0) super(options.clock.getTime()); else super(...args); }
        static now() { return options.clock.getTime(); }
    };
    const context = vm.createContext({
        document,
        location: { href: pageUrl.href, origin: pageUrl.origin, pathname: pageUrl.pathname, search: pageUrl.search,
            hash: pageUrl.hash },
        // `replaceState` is recorded; a page that left the request parameters in the address bar shows here
        history: {
            replaceState(state, title, url) { replacedUrls.push(String(url)); },
        },
        fetch,
        console: { log: () => {}, warn: () => {}, error: () => {} },
        // a timer callback is a task of its own (the harness fake's transactions of the task before are inactive in it)
        setTimeout: taskTimers.setTimeout, clearTimeout: taskTimers.clearTimeout,
        URL, URLSearchParams, Blob, crypto: webcrypto,
        TextEncoder, TextDecoder, btoa, atob, structuredClone, indexedDB,
        Date: PinnedDate,
    });
    let scriptError = null;
    for (const script of scripts) {
        const src = script.attributes.get("src");
        try {
            vm.runInContext(src === undefined ? script.textContent : readFileSync(resolve(STATIC, src), "utf8"), context,
                { filename: src || "wallet.html" });
        } catch (error) {
            scriptError = scriptError || error;
        }
    }
    return { elements, document, scriptError, requests, replacedUrls, el: (id) => elements.get(id) ?? null };
}

async function settle() {
    for (let i = 0; i < 200; i++) await new Promise((done) => setImmediate(done));
}

/** Real time, for what a page does on a timer (the offer page's "waiting for the store" note): bounded, never a hang. */
async function waitForMs(predicate, ms) {
    const until = Date.now() + ms;
    while (Date.now() < until) {
        if (predicate()) return true;
        await new Promise((done) => setTimeout(done, 5));
    }
    return predicate();
}

/**
 * The wallet page's storage status and its "Delete everything" control, written in one ordered trace: `status: <text>`
 * and `deleteAll enabled` / `deleteAll disabled`. A control that came back for a moment and went off again still shows.
 */
function traceControls(wallet) {
    const trace = [];
    const node = wallet.el("storageStatus");
    const descriptor = Object.getOwnPropertyDescriptor(Element.prototype, "textContent");
    Object.defineProperty(node, "textContent", {
        configurable: true,
        get() { return descriptor.get.call(node); },
        set(value) { trace.push("status: " + String(value)); descriptor.set.call(node, value); },
    });
    const button = wallet.el("deleteAll");
    let disabled = button.disabled;
    Object.defineProperty(button, "disabled", {
        configurable: true,
        get() { return disabled; },
        set(value) { disabled = !!value; trace.push("deleteAll " + (disabled ? "disabled" : "enabled")); },
    });
    return trace;
}

/**
 * Turns of the event loop until `predicate()` holds, with a timer turn now and then so an implementation that queues
 * with timers rather than `setImmediate` gets its turn too. Bounded: a page that never gets there fails its check
 * instead of hanging the run.
 */
async function waitFor(predicate, turns = 2000) {
    for (let i = 0; i < turns; i++) {
        if (predicate()) return true;
        await new Promise((done) => (i % 50 === 49 ? setTimeout(done, 1) : setImmediate(done)));
    }
    return predicate();
}

/** The shipped WalletStore, bound to one IndexedDB factory. */
const storeOn = (indexedDB) => shipped("wallet-store.js", { indexedDB }, "WalletStore");

/** Keeps `count` records through the shipped store (no CryptoKey: the list, the details and the deletes need none). */
async function seedRecords(indexedDB, count) {
    const store = storeOn(indexedDB);
    const db = await store.open();
    for (let index = 0; index < count; index++) {
        await store.putWithinLimit(db, { id: "seed-" + index, format: "mso_mdoc", docType: DOC_TYPE,
            issuerSigned: MDL_A.bytes, storedAt: index + 1, label: "Seeded " + index }, Mdoc.MAX_CREDENTIALS);
    }
    db.close();
}

/** How many credentials the store holds, read through the shipped store on a connection of its own. */
async function keptCount(indexedDB) {
    const store = storeOn(indexedDB);
    const db = await store.open();
    const count = await store.count(db);
    db.close();
    return count;
}

/** Every text the page wrote into its storage status, in order: a message that was shown and replaced still counts. */
function statusHistory(wallet) {
    const node = wallet.el("storageStatus");
    const history = [];
    const descriptor = Object.getOwnPropertyDescriptor(Element.prototype, "textContent");
    Object.defineProperty(node, "textContent", {
        configurable: true,
        get() { return descriptor.get.call(node); },
        set(value) { history.push(String(value)); descriptor.set.call(node, value); },
    });
    return history;
}

const listButtons = (wallet) => wallet.el("records").children.map((item) => item.children[0]);

/** `refusedWith` for a call that returns a promise: the presentation builders are all async. */
async function refusedAsync(label, attempt, pattern) {
    let error = null;
    try {
        await attempt();
    } catch (caught) {
        error = caught;
    }
    check(`refused: ${label}`, error !== null && pattern.test(error.message), error ? error.message : "it was read");
}

/** A call that must throw, with a message matching `pattern`. */
function refusedWith(label, attempt, pattern) {
    let error = null;
    try {
        attempt();
    } catch (caught) {
        error = caught;
    }
    check(`refused: ${label}`, error !== null && pattern.test(error.message), error ? error.message : "it was read");
}

/** The extractable flag and an export attempt on a kept key, and its signature over a challenge. */
async function checkKeptKey(record, publicJwk, label = "") {
    check(`P5-03a: the kept private key is non-extractable${label}`, record.privateKey.extractable === false);
    let exported = false;
    try {
        await webcrypto.subtle.exportKey("jwk", record.privateKey);
        exported = true;
    } catch (error) {
        exported = false;
    }
    check(`P5-03a: the kept private key cannot be exported${label}`, exported === false);
    const challenge = Buffer.from("P5-03a challenge");
    const signature = await webcrypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, record.privateKey, challenge);
    const key = createPublicKey({ key: { kty: publicJwk.kty, crv: publicJwk.crv, x: publicJwk.x, y: publicJwk.y }, format: "jwk" });
    check(`P5-03a: the kept key signs a challenge that verifies with the fixture's public key${label}`,
        verify("sha256", challenge, { key, dsaEncoding: "ieee-p1363" }, Buffer.from(signature)) === true);
}

/* ---------------------------------------------------------------- storage scenarios (shared with wallet-probe) */

/**
 * The parts of IndexedDB 3.0 the wallet's correctness rests on, checked on one factory: the harness's fake or a
 * spec-conformant implementation (wallet-probe/idb-crosscheck.mjs). Both must pass the same checks.
 */
async function storageConformance(makeIndexedDB, label) {
    await section(`IndexedDB 3.0 (${label}): the connection queue and transaction lifetime`, async () => {
        const indexedDB = makeIndexedDB();
        const store = storeOn(indexedDB);
        const holder = await store.open();
        holder.onversionchange = null; // stays open: the delete below is blocked by it
        const events = [];
        const deleting = indexedDB.deleteDatabase(DB_NAME);
        deleting.onblocked = (event) => events.push("delete blocked " + event.newVersion);
        deleting.onsuccess = () => events.push("delete success");
        deleting.onerror = () => events.push("delete error");
        const reopening = indexedDB.open(DB_NAME, 1);
        reopening.onupgradeneeded = (event) => {
            events.push("open upgradeneeded " + event.oldVersion);
            reopening.result.createObjectStore("credentials", { keyPath: "id" });
        };
        reopening.onsuccess = () => { events.push("open success"); reopening.result.close(); };
        reopening.onerror = () => events.push("open error");
        await waitFor(() => events.length > 0);
        await settle();
        equal(`${label}: blocked, the delete stays pending, and an open made after it waits behind it (5.1, 5.3)`, events,
            ["delete blocked null"]);
        holder.close();
        await waitFor(() => events.length >= 4);
        equal(`${label}: once the last connection closes the delete succeeds, then the open answers on a new database`, events,
            ["delete blocked null", "delete success", "open upgradeneeded 0", "open success"]);

        const db = await store.open();
        const finished = db.transaction(store.CREDENTIALS, "readonly");
        const finishedStore = finished.objectStore(store.CREDENTIALS);
        await new Promise((done) => { finished.oncomplete = done; });
        let late = null;
        try {
            finishedStore.count();
        } catch (error) {
            late = error;
        }
        equal(`${label}: a request on a finished transaction throws TransactionInactiveError (4.5)`, late && late.name,
            "TransactionInactiveError");

        const writing = db.transaction(store.CREDENTIALS, "readwrite");
        const writingStore = writing.objectStore(store.CREDENTIALS);
        let fromHandler = null;
        const counting = writingStore.count();
        counting.onsuccess = () => { fromHandler = writingStore.put({ id: "from-handler", storedAt: 1 }); };
        const outcome = await new Promise((done) => {
            writing.oncomplete = () => done("complete");
            writing.onabort = () => done("abort");
        });
        equal(`${label}: a request made from a success handler extends its transaction, which then commits (2.7.1)`,
            [outcome, fromHandler !== null, await store.count(db)], ["complete", true, 1]);

        db.close();
        let closing = null;
        try {
            db.transaction(store.CREDENTIALS, "readonly");
        } catch (error) {
            closing = error;
        }
        equal(`${label}: a closed connection refuses a new transaction (InvalidStateError)`, closing && closing.name, "InvalidStateError");
    });
}

/**
 * "Delete everything" against other tabs, on one factory (review round 2, major 1 and minor 6). Every check reads what
 * the visitor sees - the status line, the list, the controls - and the store itself afterwards, never the factory's
 * internals, so the same checks hold the page to a spec implementation.
 *
 * `closeWaitsForTransactions` (default true) is IndexedDB 3.0 2.6 and 5.3 steps 8-9: a connection whose close is
 * pending is closed only once its transactions complete, so a delete is `blocked` by a tab mid-transaction and waits for
 * it. fake-indexeddb 6.2.4 counts a close-pending connection as closed (its `waitForOthersClosedDelete`), so on it the
 * delete neither reports `blocked` nor waits for that transaction; the outcome the page reports must be the same either
 * way, and only the two checks that depend on the wait are skipped there.
 */
async function walletDeleteScenarios(makeIndexedDB, label, { closeWaitsForTransactions = true } = {}) {
    await section(`Delete everything (${label}): another tab that does not close`, async () => {
        const indexedDB = makeIndexedDB();
        await seedRecords(indexedDB, 1);
        const stubborn = await storeOn(indexedDB).open();
        stubborn.onversionchange = null; // an older build, a frozen tab: it never closes by itself
        const wallet = openWallet(indexedDB);
        check(`${label}: the wallet page's scripts ran`, wallet.scriptError === null, wallet.scriptError && String(wallet.scriptError.stack));
        await waitFor(() => wallet.el("records").children.length === 1);
        equal(`${label}: the wallet lists the kept credential`, wallet.el("records").children.length, 1);
        let finished = false;
        const pressed = wallet.el("deleteAll").fire("click").then(() => { finished = true; });
        const told = await waitFor(() => wallet.el("storageStatus").textContent.includes("Waiting for other wallet tabs to close"));
        check(`${label}: blocked, the page says it is waiting for the other tabs - before it awaits anything`, told,
            wallet.el("storageStatus").textContent);
        await settle();
        check(`${label}: and it keeps waiting rather than reporting an outcome`, finished === false
            && !wallet.el("storageStatus").textContent.includes("could not"), wallet.el("storageStatus").textContent);
        equal(`${label}: every control is disabled while it waits`, [wallet.el("deleteAll").disabled, wallet.el("delete").disabled,
            listButtons(wallet).every((button) => button.disabled)], [true, true, true]);
        stubborn.close();
        const done = await waitFor(() => finished);
        check(`${label}: the delete finishes by itself once the other tab closes`, done);
        check(`${label}: and the page reports the real outcome: deleted`,
            wallet.el("storageStatus").textContent === "Everything kept in this browser was deleted.", wallet.el("storageStatus").textContent);
        equal(`${label}: the list follows`, wallet.el("records").children.length, 0);
        // review round 3 (nit): Delete stays off too, as nothing is selected - it waits for a credential to be chosen
        equal(`${label}: the controls come back (Delete everything off for an empty list, Delete off with nothing selected)`,
            [wallet.el("deleteAll").disabled, wallet.el("delete").disabled], [true, true]);
        equal(`${label}: nothing is kept any more`, await keptCount(indexedDB), 0);
        await pressed;
    });

    await section(`Delete everything (${label}): another tab still running a transaction`, async () => {
        const indexedDB = makeIndexedDB();
        await seedRecords(indexedDB, 1);
        // a tab that closes itself on versionchange (WalletStore's own handler), but is in the middle of a transaction:
        // its connection closes only once that transaction finishes, so the delete is blocked for a moment
        const busyTab = await storeOn(indexedDB).open();
        const wallet = openWallet(indexedDB);
        await waitFor(() => wallet.el("records").children.length === 1);
        const history = statusHistory(wallet);
        let reads = 0;
        const reading = busyTab.transaction("credentials", "readonly").objectStore("credentials");
        const readOn = () => {
            const request = reading.count();
            request.onsuccess = () => { reads++; if (reads < 150) readOn(); };
        };
        readOn();
        let finished = false;
        const pressed = wallet.el("deleteAll").fire("click").then(() => { finished = true; });
        const done = await waitFor(() => finished, 5000);
        check(`${label}: the delete completes`, done);
        if (closeWaitsForTransactions) {
            equal(`${label}: once the other tab's transaction has run to its end (2.6)`, reads, 150);
            check(`${label}: the page said it was waiting while the other tab finished`,
                history.some((text) => text.includes("Waiting for other wallet tabs to close")), JSON.stringify(history));
        }
        check(`${label}: and reports the delete it did, never a failure`,
            wallet.el("storageStatus").textContent === "Everything kept in this browser was deleted."
            && !history.some((text) => text.includes("could not")), JSON.stringify(history));
        equal(`${label}: nothing is kept any more`, await keptCount(indexedDB), 0);
        await pressed;
    });

    await section(`Delete everything (${label}): a wallet tab follows a delete made in another`, async () => {
        const indexedDB = makeIndexedDB();
        await seedRecords(indexedDB, 2);
        const first = openWallet(indexedDB);
        const second = openWallet(indexedDB);
        await waitFor(() => first.el("records").children.length === 2 && second.el("records").children.length === 2);
        // the first tab is looking at a credential when the second deletes everything
        await listButtons(first)[0].fire("click");
        equal(`${label}: the first tab shows a credential's details`, first.el("details").hidden, false);
        await second.el("deleteAll").fire("click");
        check(`${label}: the second tab deletes without waiting on the first`,
            second.el("storageStatus").textContent === "Everything kept in this browser was deleted.", second.el("storageStatus").textContent);
        const followed = await waitFor(() => first.el("storageStatus").textContent.includes("Another wallet tab deleted everything"));
        check(`${label}: the first tab says another tab deleted everything`, followed, first.el("storageStatus").textContent);
        equal(`${label}: its list and details follow`, [first.el("records").children.length, first.el("details").hidden], [0, true]);
        // its next action meets a live connection, not the closed one: nothing to delete, and no InvalidStateError
        await first.el("delete").fire("click");
        await settle();
        check(`${label}: pressing Delete in the first tab reports no error`, !first.el("detailsStatus").textContent.includes("could not")
            && !first.el("storageStatus").textContent.includes("could not"),
            first.el("detailsStatus").textContent + " | " + first.el("storageStatus").textContent);
        // and its new connection gives way to the next delete too, so that one is not blocked by it
        const blocked = [];
        await storeOn(indexedDB).deleteEverything(() => blocked.push("blocked"));
        equal(`${label}: a later delete from elsewhere is not blocked by either tab`, blocked, []);
        await waitFor(() => first.el("storageStatus").textContent.includes("Another wallet tab deleted everything")
            && second.el("storageStatus").textContent.includes("Another wallet tab deleted everything"));
        check(`${label}: and both tabs follow it`, second.el("storageStatus").textContent.includes("Another wallet tab deleted everything"),
            second.el("storageStatus").textContent);
    });
}

/* ---------------------------------------------------------------- P5-03c: the verifier's material */

const VERIFIER_DIR = resolve(FIXTURES, "verifier");
const HOSTED_DIR = resolve(FIXTURES, "hosted");
/** The harness's pinned instant: inside every fixture certificate's validity, and the hosted objects' lifetime. */
const NOW = new Date("2026-11-15T09:00:00Z");
const PUBLIC_PAGE = new URL("https://credentials.example/v1/certify/offer/wallet");
const LOCAL_PAGE = new URL("http://localhost:8090/v1/certify/offer/wallet");

const pemText = (name) => readFileSync(resolve(VERIFIER_DIR, name + ".pem"), "utf8");
/** A fixture certificate's DER. */
const fixtureDer = (name) => new Uint8Array(Buffer.from(pemText(name).replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""), "base64"));
const signerOf = (name) => createPrivateKey(readFileSync(resolve(VERIFIER_DIR, name + ".key.pem"), "utf8"));
/** An `x5c` entry: base64 of the DER, not base64url (RFC 7515 section 4.1.6). */
const x5cOf = (name) => Buffer.from(fixtureDer(name)).toString("base64");
const leafHashOf = (name) => createHash("sha256").update(fixtureDer(name)).digest("base64url");
const jsonPart = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");

/** The X.509 module exactly as the page loads it. */
const X509 = shipped("x509.js", { crypto: webcrypto, TextDecoder }, "X509");
/** The OpenID4VP module exactly as the page loads it. */
const Oid4vp = shipped("oid4vp.js", { X509, crypto: webcrypto, TextEncoder, TextDecoder, btoa, atob, URL, URLSearchParams },
    "Oid4vp");

/** A JWS signature over `signingInput` with a fixture key, for one of the algorithms the page verifies. */
function jwsSignature(alg, keyName, signingInput) {
    const data = Buffer.from(signingInput, "ascii");
    const key = signerOf(keyName);
    switch (alg) {
        case "ES256": return sign("sha256", data, { key, dsaEncoding: "ieee-p1363" });
        case "ES384": return sign("sha384", data, { key, dsaEncoding: "ieee-p1363" });
        case "ES512": return sign("sha512", data, { key, dsaEncoding: "ieee-p1363" });
        case "RS256": return sign("sha256", data, { key, padding: constants.RSA_PKCS1_PADDING });
        case "PS256": return sign("sha256", data, { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 });
        default: throw new Error("the harness does not sign " + alg);
    }
}

/**
 * A request object: a compact JWS over `payload`. `alg` picks the signature, `keyName` the fixture key that signs, and
 * `x5c` the chain (by default the signing key's own certificate). `options.header` is merged into the protected header,
 * `options.tamper` flips one bit of the signature, and `options.sign === false` carries no signature at all.
 */
function jar(payload, options = {}) {
    const alg = options.alg === undefined ? "ES256" : options.alg;
    const keyName = options.keyName === undefined ? "verifier" : options.keyName;
    const header = Object.assign({ alg, typ: "oauth-authz-req+jwt" }, options.header || {});
    if (options.x5c !== null) header.x5c = options.x5c === undefined ? [x5cOf(keyName)] : options.x5c;
    const signingInput = jsonPart(header) + "." + jsonPart(payload);
    if (options.sign === false) return signingInput + ".";
    const signature = Buffer.from(jwsSignature(alg, keyName, signingInput));
    if (options.tamper) signature[signature.length - 1] ^= 0x01;
    return signingInput + "." + signature.toString("base64url");
}

/** The members one request object starts from: an `x509_san_dns` request that passes R1-R11 under the pinned clock. */
const VERIFIER_REQUEST = () => ({
    client_id: "x509_san_dns:verifier.example",
    response_type: "vp_token",
    response_mode: "direct_post.jwt",
    response_uri: "https://verifier.example/response",
    nonce: "nonce-p503c",
    state: "state-p503c",
    aud: "https://self-issued.me/v2",
    iat: Math.floor(NOW.getTime() / 1000) - 10,
    exp: Math.floor(NOW.getTime() / 1000) + 600,
    dcql_query: {
        credentials: [{ id: "q1", format: "mso_mdoc", meta: { doctype_value: DOC_TYPE },
            claims: [{ path: [MDL_NAMESPACE, "family_name"] }] }],
    },
});

/** That request object with members replaced, or removed when the override is `undefined`. */
function withMembers(overrides) {
    const out = VERIFIER_REQUEST();
    for (const [key, value] of Object.entries(overrides || {})) {
        if (value === undefined) delete out[key];
        else out[key] = value;
    }
    return out;
}

/** The link parameters `checkRequest` takes, as a request_uri link of the given scheme gives them. */
function linkParams(extra = {}) {
    return Object.assign({
        scheme: "openid4vp",
        kind: "request_uri",
        clientId: "x509_san_dns:verifier.example",
        requestUri: "https://verifier.example/request.jwt/1",
        requestUriMethod: "get",
        findings: [],
    }, extra);
}

/** One `checkRequest` under the pinned clock and the public page's origin. */
async function checkRequestOf(text, options = {}) {
    return Oid4vp.checkRequest({
        text,
        link: options.link === undefined ? linkParams() : options.link,
        contentType: options.contentType === undefined ? "application/oauth-authz-req+jwt" : options.contentType,
        pageUrl: options.pageUrl === undefined ? PUBLIC_PAGE : options.pageUrl,
        now: options.now === undefined ? NOW : options.now,
        keptIssuerAuthAlgs: options.keptIssuerAuthAlgs,
    });
}

/** Asserts a refusal, naming the rule and what the message says (plan 4.5: "The panel names the rule"). */
function refusesWith(label, result, rule, fragment) {
    check(`${label}: refused under ${rule}`, result.ok === false && result.rule === rule,
        result.ok ? "it was accepted" : `${result.rule}: ${result.message}`);
    check(`${label}: the refusal names the reason`, result.ok === false && fragment.test(String(result.message)),
        result.ok ? "it was accepted" : String(result.message));
}

/**
 * A `fetch` for `Oid4vp.fetchRequestObject`, answering from a table of URLs and recording every call. The answer carries a
 * real `body` stream, because the page reads a request object under a byte cap rather than calling `text()`: `body`
 * is what a `Response` has, and `answer.contentLength` sets the header the page checks first.
 */
function scriptedFetch(answers) {
    const calls = [];
    const counted = { textCalls: 0 };
    const impl = async (url, init = {}) => {
        const target = String(url);
        calls.push({ url: target, method: (init.method || "GET").toUpperCase(), headers: Object.assign({}, init.headers || {}),
            body: init.body, redirect: init.redirect });
        const answer = answers[target];
        if (answer === undefined || answer === "throw") throw new TypeError("Failed to fetch");
        const chunks = typeof answer.body === "string" ? [new TextEncoder().encode(answer.body)]
            : Array.isArray(answer.body) ? answer.body.map((part) => (part instanceof Uint8Array ? part : new TextEncoder().encode(String(part))))
            : [new TextEncoder().encode("")];
        return {
            status: answer.status,
            headers: { get: (name) => {
                const header = String(name).toLowerCase();
                if (header === "content-type") return answer.contentType || "";
                if (header === "content-length") return answer.contentLength === undefined ? null : String(answer.contentLength);
                return null;
            } },
            body: {
                getReader() {
                    let index = 0;
                    return {
                        read: async () => (index >= chunks.length ? { done: true, value: undefined }
                            : { done: false, value: chunks[index++] }),
                        cancel: async () => {},
                    };
                },
            },
            // the page must never read a verifier's body through this: the count is what proves it
            text: async () => {
                counted.textCalls++;
                return answer.body;
            },
        };
    };
    return { impl, calls, counted };
}

/** One DER TLV with a definite length in the fewest octets (X.690 section 10.1), for the harness's own re-encodings. */
function derTlv(tag, body) {
    const n = body.length;
    const length = n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : [0x82, n >> 8, n & 0xff];
    return new Uint8Array(Buffer.concat([Buffer.from([tag, ...length]), Buffer.from(body)]));
}

/**
 * A certificate made of `tbs` and the fixture key `signer`'s ECDSA-with-SHA-256 signature over it, under the
 * signatureAlgorithm `algorithmDer` (which the TBS names too). The result carries `signedTbs` and `signature`, so a check
 * can show with node:crypto that the signature is real and only the encoding under test is wrong.
 */
function signedWith(tbs, algorithmDer, signer) {
    const signature = sign("sha256", tbs, { key: signerOf(signer), dsaEncoding: "der" });
    const out = derTlv(0x30, Buffer.concat([Buffer.from(tbs), Buffer.from(algorithmDer),
        derTlv(0x03, Buffer.concat([Buffer.from([0]), signature]))]));
    out.signedTbs = new Uint8Array(tbs);
    out.signature = new Uint8Array(signature);
    return out;
}

/**
 * The fixture certificate `name` with `edit(bytes, original)` applied in place to a copy - every length kept, and the
 * offsets read from the unedited original, because the reader under test may refuse the edited bytes - and its TBS
 * signed again by `signer` (the key that signed the original). The outer signatureAlgorithm is taken from the edited
 * copy, so an edit may change it together with the TBS's own.
 */
function resigned(name, edit, signer = "ca") {
    const original = fixtureDer(name);
    const [tbs, algorithm] = X509.children(original, X509.element(original, 0));
    const bytes = original.slice();
    edit(bytes, original);
    return signedWith(bytes.subarray(tbs.start, tbs.end), bytes.subarray(algorithm.start, algorithm.end), signer);
}

/** The fixture certificate `name` with its TBS field `index` replaced by `field` (any length), signed again by `signer`. */
function withTbsField(name, index, field, signer = "ca") {
    const original = fixtureDer(name);
    const [tbs, algorithm] = X509.children(original, X509.element(original, 0));
    const fields = X509.children(original, tbs).map((member) => original.subarray(member.start, member.end));
    fields[index] = field;
    return signedWith(derTlv(0x30, Buffer.concat(fields.map((member) => Buffer.from(member)))),
        original.subarray(algorithm.start, algorithm.end), signer);
}

/** Whether `signer`'s public key verifies a `signedWith` certificate's signature: the encoding is the only thing wrong. */
const signatureIsReal = (certificate, signer = "ca") => verify("sha256", certificate.signedTbs,
    { key: createPublicKey(pemText(signer)), dsaEncoding: "der" }, certificate.signature);

/** An X.501 Name's DER from `[[[attribute, stringType, text], ...], ...]`, one inner list per RDN, in the order given. */
const NAME_OIDS = { C: "550406", O: "55040a", OU: "55040b", CN: "550403", DC: "0992268993f22c640119" };
const STRING_TAGS = { utf8: 0x0c, numeric: 0x12, printable: 0x13, teletex: 0x14, ia5: 0x16, visible: 0x1a, universal: 0x1c, bmp: 0x1e };
function nameDer(rdns) {
    const value = (type, text) => {
        if (type === "utf8") return Buffer.from(text, "utf8");
        if (type === "bmp") return Buffer.from(text, "utf16le").swap16();
        if (type === "universal") {
            const points = Array.from(text);
            const out = Buffer.alloc(points.length * 4);
            points.forEach((point, index) => out.writeUInt32BE(point.codePointAt(0), index * 4));
            return out;
        }
        return Buffer.from(text, "latin1");
    };
    return derTlv(0x30, Buffer.concat(rdns.map((rdn) => Buffer.from(derTlv(0x31, Buffer.concat(rdn.map(([short, type, text]) =>
        Buffer.from(derTlv(0x30, Buffer.concat([Buffer.from(derTlv(0x06, Buffer.from(NAME_OIDS[short], "hex"))),
            Buffer.from(derTlv(STRING_TAGS[type], value(type, text)))]))))))))));
}
/** The fixture CA's subject as OpenSSL wrote it (`ca`: C a PrintableString, O and CN UTF8String), and its pieces. */
const CA_RDNS = (oType = "utf8", cnType = "utf8", cn = "Wallet Fixture Verifier CA") =>
    [[["C", "printable", "IN"]], [["O", oType, "Inji Demo Certify"]], [["CN", cnType, cn]]];


const isMain =process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
try {

// 1. RFC 8949 Appendix A, for every type the encoder supports
await section("1. Cbor.encode", async () => {
    const vectors = [
        [0, "00"], [23, "17"], [24, "1818"], [255, "18ff"], [256, "190100"], [65535, "19ffff"], [65536, "1a00010000"],
        [4294967296, "1b0000000100000000"], [9007199254740993n, "1b0020000000000001"],
        [-1, "20"], [-25, "3818"], [-18446744073709551616n, "3bffffffffffffffff"],
        [new Uint8Array(0), "40"], [new Uint8Array([1, 2, 3, 4]), "4401020304"],
        ["", "60"], ["IETF", "6449455446"], ["ü", "62c3bc"],
        [[], "80"], [[1, [2, 3]], "8201820203"], [new Map(), "a0"], [new Map([[1, 2], [3, 4]]), "a201020304"],
        [new Cbor.Tagged(24, new Uint8Array([0xa0])), "d81841a0"],
        // plan 4.3: the two constructors work without `new`, as the plan writes them
        [Cbor.Tagged(24, new Uint8Array([0xa0])), "d81841a0"],
    ];
    for (const [value, expected] of vectors) {
        const label = typeof value === "bigint" ? String(value) : value instanceof Uint8Array ? "h'" + hex(value) + "'"
            : value instanceof Map ? "Map" : value instanceof Cbor.Tagged ? "Tagged(24, h'a0')" : JSON.stringify(value);
        equal(`RFC 8949 Appendix A: ${label}`, hex(Cbor.encode(value)), expected);
    }
    // 2^64 is the first value a head cannot hold: tag 2 bignum (RFC 8949 3.4.3)
    equal("RFC 8949 Appendix A: 2^64 is a tag-2 bignum", hex(Cbor.encode(18446744073709551616n)), "c249010000000000000000");
    equal("RFC 8949 Appendix A: -1-2^64 is a tag-3 bignum", hex(Cbor.encode(-18446744073709551617n)), "c349010000000000000000");
    equal("Cbor.Raw works without new", hex(Cbor.encode(Cbor.Raw(new Uint8Array([0x82, 0x01, 0x02])))), "820102");
    for (const [label, value] of [["a float", 1.5], ["undefined", undefined], ["a Date", new Date(0)], ["NaN", NaN],
        ["a plain object (only Map is a map, plan 4.3)", { 1: 2 }]]) {
        let refused = false;
        try { Cbor.encode(value); } catch (error) { refused = true; }
        check(`Cbor.encode refuses ${label}`, refused);
    }
    for (const [label, bytes] of [["a non-item", new Uint8Array([0x1c])], ["two items", new Uint8Array([0x01, 0x02])],
        ["an empty buffer", new Uint8Array(0)]]) {
        let refused = false;
        try { new Cbor.Raw(bytes); } catch (error) { refused = true; }
        check(`Cbor.Raw refuses ${label}`, refused);
    }
    equal("Cbor.Raw emits exactly the item it was given", hex(Cbor.encode(new Cbor.Raw(new Uint8Array([0x82, 0x01, 0x02])))), "820102");

    // review round 2 (nit): nesting is capped with a message, not left to exhaust the stack - also across tag-24 content
    const nested = (depth) => new Uint8Array([...new Array(depth).fill(0x81), 0x00]);
    equal("64 nested arrays decode", JSON.stringify(Cbor.decode(nested(64))).length, 129);
    refusedWith("65 nested arrays", () => Cbor.decode(nested(65)), /nests deeper than 64/);
    refusedWith("a deep item hidden in tag-24 content", () => Cbor.decode(new Uint8Array([...new Array(40).fill(0x81),
        ...Cbor.encode(new Cbor.Tagged(24, nested(30)))])), /nests deeper than 64/);
    refusedWith("200 000 nested arrays (no stack overflow)", () => Cbor.decode(new Uint8Array(200000).fill(0x81)), /nests deeper than 64/);
});

// 2. Mdoc.readIssuerSigned: the raw slices are the issued items, exactly as the bytes carry them
await section("2. readIssuerSigned", async () => {
    const read = Mdoc.readIssuerSigned(MDL_A.bytes);
    equal("the docType and algorithm are read from the MSO", [read.issuerAuth.mso.get("docType"),
        read.issuerAuth.mso.get("digestAlgorithm")], [DOC_TYPE, "SHA-256"]);
    equal("the IssuerAuth keeps its ES256 algorithm", read.issuerAuth.alg, -7);
    equal("every element is read", read.nameSpaces.get(MDL_NAMESPACE).map((item) => item.elementIdentifier),
        Object.keys(MDL_ELEMENTS[MDL_NAMESPACE]));
    for (const item of read.nameSpaces.get(MDL_NAMESPACE)) {
        const expected = MDL_A.items.get(MDL_NAMESPACE).find((entry) => entry.elementIdentifier === item.elementIdentifier);
        check(`the slice of ${item.elementIdentifier} is the IssuerSignedItemBytes the fixture wrote`,
            sameBytes(item.raw, MDL_A.bytes.subarray(expected.start, expected.end)),
            hex(item.raw));
        equal(`the slice of ${item.elementIdentifier} hashes to the MSO's valueDigest`,
            hex(hash("sha256", item.raw)), hex(MDL_A.digests.get(MDL_NAMESPACE).get(item.digestID)));
        equal(`its digest is the one computed over the same expected bytes`,
            hex(hash("sha256", MDL_A.bytes.subarray(expected.start, expected.end))),
            hex(MDL_A.digests.get(MDL_NAMESPACE).get(item.digestID)));
    }
    // 10: the rebuild comes from the reader's own slices and is compared with the fixture's own bytes, not with the
    // builder's data: the array header is the only thing added
    const rebuilt = Cbor.encode(new Map([...read.nameSpaces.keys()].map((namespace) =>
        [namespace, read.nameSpaces.get(namespace).map((item) => new Cbor.Raw(item.raw))])));
    equal("the slices with their array headers reassemble the fixture's nameSpaces byte for byte", hex(rebuilt),
        hex(MDL_A.bytes.subarray(MDL_A.nameSpacesRange.start, MDL_A.nameSpacesRange.end)));
    equal("the IssuerAuth's raw slice is the whole COSE_Sign1", hex(read.issuerAuth.raw),
        hex(MDL_A.bytes.subarray(MDL_A.issuerAuthRange.start, MDL_A.issuerAuthRange.end)));

    // 2: RFC 9360 section 2 - COSE_X509 = bstr / [2*certs: bstr]. Certify emits the bstr form for a DSC-only chain.
    equal("a single-certificate x5chain, as a single bstr, is normalised to one certificate", read.issuerAuth.x5chain.length, 1);
    equal("and it is the certificate the fixture carries", hex(read.issuerAuth.x5chain[0]), hex(DUMMY_DER));
    const two = Mdoc.readIssuerSigned(MDL_TWO_CERTIFICATES.bytes);
    equal("the array form keeps both certificates, in order", two.issuerAuth.x5chain.map(hex), [hex(DUMMY_DER), hex(SECOND_DER)]);
    // RFC 9360 section 2: the array form is [2*certs: bstr]. A one-entry array is not a COSE_X509 (the single bstr is),
    // so it is refused rather than read as if it were one
    refusedWith("a one-entry x5chain array (RFC 9360 section 2: two or more)", () => Mdoc.readIssuerSigned(buildIssuerSigned({
        docType: DOC_TYPE, holder: HOLDER_A_JWK, elements: MDL_ELEMENTS, x5chain: [DUMMY_DER], chainForm: "array" }).bytes),
        /two or more/);
    refusedWith("a tagged certificate inside an x5chain array", () => Mdoc.readIssuerSigned(buildIssuerSigned({
        docType: DOC_TYPE, holder: HOLDER_A_JWK, elements: MDL_ELEMENTS,
        x5chainRaw: Buffer.concat([Buffer.from(head(4, 2)), Buffer.from(head(6, 99)), bstr(DUMMY_DER), bstr(SECOND_DER)]) }).bytes),
        /x5chain certificate 0/);
    let refusedChain = null;
    try {
        Mdoc.readIssuerSigned(buildIssuerSigned({ docType: DOC_TYPE, holder: HOLDER_A_JWK, elements: MDL_ELEMENTS,
            x5chainRaw: tstr("not a certificate") }).bytes);
    } catch (error) {
        refusedChain = error;
    }
    check("an x5chain that is not a byte string or an array of them is refused",
        refusedChain !== null && /x5chain/.test(refusedChain.message), refusedChain && refusedChain.message);

    // 9: a tag is recognised by its numeric value, whatever head carries it, and the bytes are kept
    const nonPreferred = Mdoc.readIssuerSigned(MDL_NON_PREFERRED.bytes);
    equal("a non-preferred tag head (d9 00 18) is the same tag 24", hex(nonPreferred.nameSpaces.get(MDL_NAMESPACE)[0].raw.subarray(0, 3)),
        "d90018");
    for (const item of nonPreferred.nameSpaces.get(MDL_NAMESPACE)) {
        const expected = MDL_NON_PREFERRED.items.get(MDL_NAMESPACE).find((entry) => entry.elementIdentifier === item.elementIdentifier);
        check(`the non-preferred head slice of ${item.elementIdentifier} is byte for byte the fixture's`,
            sameBytes(item.raw, MDL_NON_PREFERRED.bytes.subarray(expected.start, expected.end)));
        equal(`the non-preferred head slice of ${item.elementIdentifier} hashes to the MSO's valueDigest`,
            hex(hash("sha256", item.raw)), hex(MDL_NON_PREFERRED.digests.get(MDL_NAMESPACE).get(item.digestID)));
    }

    // indefinite lengths: the ranges come from the input, so they are still exact
    const indefinite = Mdoc.readIssuerSigned(MDL_INDEFINITE.bytes);
    for (const item of indefinite.nameSpaces.get(MDL_NAMESPACE)) {
        const expected = MDL_INDEFINITE.items.get(MDL_NAMESPACE).find((entry) => entry.elementIdentifier === item.elementIdentifier);
        check(`an indefinite-length IssuerSigned: the slice of ${item.elementIdentifier} is exact`,
            sameBytes(item.raw, MDL_INDEFINITE.bytes.subarray(expected.start, expected.end)));
        equal(`an indefinite-length IssuerSigned: ${item.elementIdentifier} hashes to its valueDigest`,
            hex(hash("sha256", item.raw)), hex(MDL_INDEFINITE.digests.get(MDL_NAMESPACE).get(item.digestID)));
    }
    equal("the indefinite-length IssuerAuth slice is exact too", hex(indefinite.issuerAuth.raw),
        hex(MDL_INDEFINITE.bytes.subarray(MDL_INDEFINITE.issuerAuthRange.start, MDL_INDEFINITE.issuerAuthRange.end)));

    // 1: a #6.18-tagged COSE_Sign1 reads the same, and `raw` keeps the tag head
    const tagged = Mdoc.readIssuerSigned(MDL_TAGGED_COSE.bytes);
    equal("a #6.18-tagged COSE_Sign1 is read, tag and all", hex(tagged.issuerAuth.raw.subarray(0, 1)), "d2");
    equal("and its MSO comes out of the bstr payload", tagged.issuerAuth.mso.get("docType"), DOC_TYPE);
    equal("the tagged COSE_Sign1's raw slice is the fixture's", hex(tagged.issuerAuth.raw),
        hex(MDL_TAGGED_COSE.bytes.subarray(MDL_TAGGED_COSE.issuerAuthRange.start, MDL_TAGGED_COSE.issuerAuthRange.end)));
    equal("its elements are read as well", tagged.nameSpaces.get(MDL_NAMESPACE).length, Object.keys(MDL_ELEMENTS[MDL_NAMESPACE]).length);

    // the one shape that must be refused: a bstr holding a bare MSO map, with no tag 24
    let refused = null;
    try {
        Mdoc.readIssuerSigned(buildIssuerSigned({ docType: DOC_TYPE, holder: HOLDER_A_JWK, elements: MDL_ELEMENTS,
            payloadWithoutTag: true }).bytes);
    } catch (error) {
        refused = error;
    }
    check("a payload that is a bare MSO map, with no tag 24, is refused", refused !== null && /tag-24/.test(refused.message),
        refused && refused.message);
    let refusedHead = null;
    try {
        // a tag 24 whose content is not a bstr (the tag wraps the map directly) is refused as well
        const bad = new Bytes();
        bad.add(head(5, 2));
        bad.add(tstr("nameSpaces"));
        bad.add(head(5, 0));
        bad.add(tstr("issuerAuth"));
        const cose = new Bytes();
        cose.add(head(4, 4));
        cose.add(bstr(Cbor.encode(new Map([[1, -7]]))));
        cose.add(head(5, 0));
        cose.add(Buffer.concat([Buffer.from(head(6, 24)), Buffer.from(Cbor.encode(new Map([["docType", DOC_TYPE]])))]));
        cose.add(bstr(new Uint8Array(64)));
        bad.add(cose.bytes());
        Mdoc.readIssuerSigned(bad.bytes());
    } catch (error) {
        refusedHead = error;
    }
    check("a tag 24 whose content is not a byte string is refused", refusedHead !== null && /byte string/.test(refusedHead.message),
        refusedHead && refusedHead.message);
    let refusedTrailing = null;
    try {
        Mdoc.readIssuerSigned(buildIssuerSigned({ docType: DOC_TYPE, holder: HOLDER_A_JWK, elements: MDL_ELEMENTS,
            payloadTrailing: new Uint8Array([0x00]) }).bytes);
    } catch (error) {
        refusedTrailing = error;
    }
    check("a payload with bytes after the tag-24 item is refused", refusedTrailing !== null && /exactly one/.test(refusedTrailing.message),
        refusedTrailing && refusedTrailing.message);

    // review round 2, minor 1: the COSE_Sign1 shape is read from the bytes. The decoder resolves tags to what they carry,
    // so each of these decoded to a value the old checks accepted.
    const shaped = (extra) => buildIssuerSigned(Object.assign({ docType: DOC_TYPE, holder: HOLDER_A_JWK, elements: MDL_ELEMENTS }, extra));
    for (const [tag, why] of [[1, "an epoch date"], [24, "embedded CBOR, as #6.24(bstr .cbor COSE_Sign1)"], [55799, "self-described CBOR"]]) {
        refusedWith(`issuerAuth wrapped in tag ${tag} (${why}); only tag 18 may wrap a COSE_Sign1`,
            () => Mdoc.readIssuerSigned(shaped({ coseWrap: tag }).bytes), new RegExp(`wrapped in tag ${tag}`));
    }
    refusedWith("a payload that is #6.24(bstr .cbor bstr) - decoding to the very bstr - instead of a bstr",
        () => Mdoc.readIssuerSigned(shaped({ payloadWrap: 24 }).bytes), /issuerAuth element 2 .* is a tag/);
    refusedWith("a payload that is a bstr inside another tag (21)",
        () => Mdoc.readIssuerSigned(shaped({ payloadWrap: 21 }).bytes), /issuerAuth element 2 .* is a tag/);
    refusedWith("a protected header that is a map rather than a bstr (RFC 9052 section 4.2)",
        () => Mdoc.readIssuerSigned(shaped({ protectedAsMap: true }).bytes), /issuerAuth element 0 .* is a map/);
    for (const [label, extra] of [["issuerAuth wrapped in tag 1", { coseWrap: 1 }], ["a tag-24 payload", { payloadWrap: 24 }],
        ["a map as the protected header", { protectedAsMap: true }]]) {
        const verdict = await Mdoc.checkKeepable({ issuerSigned: shaped(extra).bytes, doctype: DOC_TYPE, publicJwk: HOLDER_A_JWK });
        check(`checkKeepable refuses ${label}`, verdict.ok === false && verdict.code === "issuer-signed", JSON.stringify(verdict));
    }

    // the same for the containers above the items: a tag around the IssuerSigned, its nameSpaces or a namespace's array
    const selfDescribed = Buffer.from(head(6, 55799));
    const nsArrayAt = MDL_A.nameSpacesRange.start + 1 + tstr(MDL_NAMESPACE).length;
    for (const [label, at, pattern] of [["the IssuerSigned map", 0, /not an IssuerSigned map/],
        ["the nameSpaces map", MDL_A.nameSpacesRange.start, /IssuerSigned nameSpaces is a tag, not a map/],
        ["a namespace's array", nsArrayAt, /the namespace org.iso.18013.5.1 is a tag, not an array/]]) {
        const wrapped = new Uint8Array(Buffer.concat([Buffer.from(MDL_A.bytes.subarray(0, at)), selfDescribed,
            Buffer.from(MDL_A.bytes.subarray(at))]));
        refusedWith(`${label} wrapped in tag 55799`, () => Mdoc.readIssuerSigned(wrapped), pattern);
    }

    // review round 2, minor 5: an IssuerSignedItem that is not tag 24 is refused even when its digest matches - its
    // digest is taken over exactly the bytes written, so the tag-24 check is the only one that can refuse it
    for (const form of ["bare", "tag55799"]) {
        const untagged = shaped({ itemForms: { given_name: form } });
        refusedWith(`an IssuerSignedItem written as ${form === "bare" ? "a bare map" : "#6.55799(map)"}, its digest matching`,
            () => Mdoc.readIssuerSigned(untagged.bytes), /given_name is not a tag-24 IssuerSignedItemBytes/);
        const verdict = await Mdoc.checkKeepable({ issuerSigned: untagged.bytes, doctype: DOC_TYPE, publicJwk: HOLDER_A_JWK });
        check(`checkKeepable refuses an IssuerSignedItem written as ${form}`, verdict.ok === false && /tag-24/.test(verdict.message),
            JSON.stringify(verdict));
    }

    // review round 2, major 2: a map key's contents are never a range. The decoy below is a key of the nameSpaces map,
    // {"org.iso.18013.5.1": [decoy item]}; recorded, its item would sit at ["nameSpaces", ns, 0] after the real one
    const nsStart = MDL_A.nameSpacesRange.start;
    const nsEnd = MDL_A.nameSpacesRange.end;
    const decoyItem = Buffer.concat([Buffer.from(head(6, 24)), bstr(Cbor.encode(new Map([["digestID", 0],
        ["random", new Uint8Array(16)], ["elementIdentifier", "family_name"], ["elementValue", "Decoy"]])))]);
    const decoyKey = Buffer.concat([Buffer.from(head(5, 1)), tstr(MDL_NAMESPACE), Buffer.from(head(4, 1)), decoyItem]);
    const itemProbe = new Uint8Array(Buffer.concat([Buffer.from(MDL_A.bytes.subarray(0, nsStart)), Buffer.from([head(5, 2)[0]]),
        Buffer.from(MDL_A.bytes.subarray(nsStart + 1, nsEnd)), decoyKey, Buffer.from([0xf6]), Buffer.from(MDL_A.bytes.subarray(nsEnd))]));
    equal("probe: the nameSpaces map of the item probe starts as the fixture's did", MDL_A.bytes[nsStart], head(5, 1)[0]);
    const itemWalk = Cbor.spans(itemProbe, 3);
    MDL_A.items.get(MDL_NAMESPACE).forEach((expected, index) => {
        const at = itemWalk.ranges.filter((range) => JSON.stringify(range.path) === JSON.stringify(["nameSpaces", MDL_NAMESPACE, index]));
        equal(`Cbor.spans records exactly the real item at ["nameSpaces", ns, ${index}], never the key's decoy`,
            at.map((range) => [range.start, range.end]), [[expected.start, expected.end]]);
    });
    const insideKey = (range) => range.start >= nsEnd && range.end <= nsEnd + decoyKey.length;
    check("Cbor.spans records nothing inside the decoy key", !itemWalk.ranges.some(insideKey),
        JSON.stringify(itemWalk.ranges.filter(insideKey)));
    refusedWith("a nameSpaces key that is a map (NameSpace = tstr)", () => Mdoc.readIssuerSigned(itemProbe),
        /a nameSpaces key is a map, not a text string/);
    const itemVerdict = await Mdoc.checkKeepable({ issuerSigned: itemProbe, doctype: DOC_TYPE, publicJwk: HOLDER_A_JWK });
    check("checkKeepable refuses the item probe", itemVerdict.ok === false && itemVerdict.code === "issuer-signed", JSON.stringify(itemVerdict));
    // an integer namespace key is not a NameSpace either
    const intKeyProbe = new Uint8Array(Buffer.concat([Buffer.from(MDL_A.bytes.subarray(0, nsStart)), Buffer.from([head(5, 2)[0]]),
        Buffer.from(MDL_A.bytes.subarray(nsStart + 1, nsEnd)), Buffer.from(head(0, 7)), Buffer.from(head(4, 1)), decoyItem,
        Buffer.from(MDL_A.bytes.subarray(nsEnd))]));
    refusedWith("an integer nameSpaces key", () => Mdoc.readIssuerSigned(intKeyProbe), /a nameSpaces key is an unsigned integer/);

    // and the reader's own guard, should a walk ever hand it two items at one path: refused, never "the last one wins"
    const doubled = shipped("mdoc.js", { Cbor: Object.assign({}, Cbor, { spans: (input, depth) => {
        const walked = Cbor.spans(input, depth);
        const real = walked.ranges.find((range) => JSON.stringify(range.path) === "[\"issuerAuth\"]");
        return Object.assign({}, walked, { ranges: walked.ranges.concat([Object.assign({}, real, { start: real.start + 1 })]) });
    } }), crypto: webcrypto, btoa }, "Mdoc");
    refusedWith("a walk with two items at one path", () => doubled.readIssuerSigned(MDL_A.bytes), /two data items sit at \["issuerAuth"\]/);
});

// review round 3: helpers of sections 2b and 2c
const cat = (...parts) => new Uint8Array(Buffer.concat(parts.map((part) => Buffer.from(part))));
const verdictOf = (built, publicJwk = HOLDER_A_JWK) => Mdoc.checkKeepable({ issuerSigned: built.bytes, doctype: DOC_TYPE,
    publicJwk });
const shapedMdl = (extra) => buildIssuerSigned(Object.assign({ docType: DOC_TYPE, holder: HOLDER_A_JWK, elements: MDL_ELEMENTS }, extra));
/** A typed map key as a check prints it: a text or an integer key as itself, a float its value, another key "#" + identity. */
const keyName = (key) => key instanceof Cbor.OtherKey ? (typeof key.value === "number" ? String(key.value) : "#" + key.identity) : key;
// {1: -7, "1": "private extension"}: RFC 9052 1.5, label = int / tstr, so these are two labels
const TWO_LABELS = cat(head(5, 2), head(0, 1), head(1, 6), tstr("1"), tstr("private extension"));

// 2b. review round 3, major 1: the decoder keeps map keys' types, and still refuses a key that is one data item twice
await section("2b. typed map keys in the decoder", async () => {
    const twoLabels = TWO_LABELS;
    // the decoder: one map, two keys of two types
    const typed = Cbor.decodeTyped(twoLabels);
    equal("decodeTyped keeps the integer key 1 and the text key \"1\" apart", [typed.size, typed.get(1), typed.get("1")],
        [2, -7, "private extension"]);
    const walked = Cbor.spans(twoLabels, 1);
    equal("Cbor.spans records both values, each under a path of its own type", walked.ranges.map((range) =>
        [range.path, range.start, range.end]), [[[1], 2, 3], [["1"], 5, 23]]);
    equal("and both keys, with their major types", walked.keys.map((key) => [key.key, key.major]), [[1, 0], ["1", 3]]);
    check("Cbor.Raw takes the map as the one well-formed item it is", hex(Cbor.encode(Cbor.Raw(twoLabels))) === hex(twoLabels));
    equal("Cbor.tagged reads it inside tag 24", Cbor.tagged(cat(head(6, 24), bstr(twoLabels))).tag, 24);
    // Cbor.decode is the offer page's display and is unchanged (plan 4.3): its plain objects cannot hold both keys
    refusedWith("Cbor.decode (the display form) still refuses the keys it would render alike",
        () => Cbor.decode(twoLabels), /ambiguous map key 1/);

    // the same data item twice is still a duplicate (RFC 8949 5.6), whatever head or chunks carry it
    for (const [label, first, second] of [
        ["the integer 1 under 01 and 18 01", head(0, 1), [0x18, 0x01]],
        ["the integer 1 under 01 and 19 00 01", head(0, 1), [0x19, 0x00, 0x01]],
        ["the integer 1 under 01 and 1b 00..01", head(0, 1), [0x1b, 0, 0, 0, 0, 0, 0, 0, 0x01]],
        ["the integer -7 under 26 and 38 06", head(1, 6), [0x38, 0x06]],
        ["the text \"1\" under 61 and 78 01", tstr("1"), [0x78, 0x01, 0x31]],
        ["the text \"1\" under 61 and 79 00 01", tstr("1"), [0x79, 0x00, 0x01, 0x31]],
        ["the text \"1\" and the same text in indefinite-length chunks", tstr("1"), [0x7f, 0x61, 0x31, 0xff]],
        ["the text \"ab\" and \"a\" \"b\" as two chunks", tstr("ab"), [0x7f, 0x61, 0x61, 0x61, 0x62, 0xff]],
        ["the byte string h'01' and the same bytes in chunks", bstr([1]), [0x5f, 0x41, 0x01, 0xff]],
    ]) {
        const doubled = cat(head(5, 2), first, head(0, 0), second, head(0, 0));
        refusedWith(`decodeTyped: ${label} is one key twice`, () => Cbor.decodeTyped(doubled), /duplicate map key/);
        refusedWith(`Cbor.spans: ${label} is one key twice`, () => Cbor.spans(doubled, 1), /duplicate map key/);
    }
    // two text keys whose bytes differ but would decode alike (invalid UTF-8, each one U+FFFD) are never merged: review
    // round 4 reads text strictly, so invalid UTF-8 is refused before any key is compared
    refusedWith("two invalid UTF-8 text keys that a lenient decoder reads as one string", () => Cbor.decodeTyped(cat(head(5, 2),
        [0x61, 0xff], head(0, 0), [0x61, 0xfe], head(0, 1))), /not valid UTF-8/);
    // ... while two distinct items of other types stay two keys (0 and 0.0, RFC 8949 5.6)
    equal("the integer 0 and the float 0.0 are two keys", Cbor.decodeTyped(cat(head(5, 2), head(0, 0), head(0, 1),
        [0xf9, 0x00, 0x00], head(0, 2))).size, 2);
    refusedWith("0.0 as a half and as a double is one float twice", () => Cbor.decodeTyped(cat(head(5, 2),
        [0xf9, 0x00, 0x00], head(0, 1), [0xfb, 0, 0, 0, 0, 0, 0, 0, 0], head(0, 2))), /duplicate map key/);
});

// 2d. review round 4: map keys compare as RFC 8949 5.6.1 says. Text keys compare by their UTF-8 bytes (a leading
// U+FEFF is a character, never stripped), +0.0 and -0.0 are one key, NaNs are one key exactly when their significands
// are, and a bignum is the integer it carries. Each probe runs on both typed entry points, decodeTyped and spans
await section("2d. map key equivalence (RFC 8949 5.6.1)", async () => {
    const BOM_X = Buffer.from("\ufeffx", "utf8"); // ef bb bf 78
    const bothRead = (label, bytes, expected) => {
        let typed;
        let walked;
        try {
            typed = [...Cbor.decodeTyped(bytes).keys()].map(keyName);
        } catch (error) {
            typed = "refused: " + error.message;
        }
        try {
            walked = Cbor.spans(bytes, 1).ranges.map((range) => JSON.stringify(range.path));
        } catch (error) {
            walked = "refused: " + error.message;
        }
        equal(`decodeTyped: ${label}`, typed, expected.keys);
        equal(`Cbor.spans: ${label}`, walked, expected.paths);
    };
    const bothRefuse = (label, bytes, pattern) => {
        refusedWith(`decodeTyped: ${label}`, () => Cbor.decodeTyped(bytes), pattern);
        refusedWith(`Cbor.spans: ${label}`, () => Cbor.spans(bytes, 1), pattern);
    };

    // finding 1: a leading U+FEFF is kept, in a definite string and in every chunk of an indefinite one
    equal("a text string with a leading U+FEFF reads as that string", Cbor.decodeTyped(cat(head(3, 4), BOM_X)), "\ufeffx");
    equal("and so does a chunk that starts with one", Cbor.decodeTyped(cat([0x7f], tstr("x"), head(3, 4), BOM_X, [0xff])), "x\ufeffx");
    equal("the display form keeps it too", Cbor.decode(cat(head(3, 4), BOM_X)), "\ufeffx");
    bothRead("the texts \"x\" and \"\\ufeffx\" are two keys", cat(head(5, 2), tstr("x"), head(0, 1), head(3, 4), BOM_X, head(0, 2)),
        { keys: ["x", "\ufeffx"], paths: ['["x"]', '["\ufeffx"]'] });
    bothRead("\"x\" and the chunks \"\\ufeff\" \"x\" are two keys", cat(head(5, 2), tstr("x"), head(0, 1),
        [0x7f, 0x63, 0xef, 0xbb, 0xbf], tstr("x"), [0xff], head(0, 2)), { keys: ["x", "\ufeffx"], paths: ['["x"]', '["\ufeffx"]'] });
    bothRead("\"xy\" and the chunks \"x\" \"\\ufeffy\" are two keys", cat(head(5, 2), tstr("xy"), head(0, 1),
        [0x7f], tstr("x"), tstr("\ufeffy"), [0xff], head(0, 2)), { keys: ["xy", "x\ufeffy"], paths: ['["xy"]', '["x\ufeffy"]'] });
    equal("the display form keeps \"x\" and \"\\ufeffx\" apart", Object.keys(Cbor.decode(cat(head(5, 2), tstr("x"), head(0, 1),
        head(3, 4), BOM_X, head(0, 2)))), ["x", "\ufeffx"]);
    // and UTF-8 is read strictly: a code point split across two chunks is not two chunks of text (RFC 8949 3.2.3)
    refusedWith("\"\u00fc\" split across two chunks", () => Cbor.decodeTyped(Uint8Array.of(0x7f, 0x61, 0xc3, 0x61, 0xbc, 0xff)),
        /not valid UTF-8/);
    refusedWith("an overlong encoding of \"/\"", () => Cbor.decodeTyped(Uint8Array.of(0x62, 0xc0, 0xaf)), /not valid UTF-8/);

    // finding 2: +0.0 and -0.0 are one key, whatever their widths
    bothRefuse("+0.0 and -0.0 (a2 f9 0000 01 f9 8000 02) are one key", Buffer.from("a2f9000001f9800002", "hex"), /duplicate map key/);
    bothRefuse("+0.0 as a half and -0.0 as a double are one key", Buffer.from("a2f9000001fb800000000000000002", "hex"), /duplicate map key/);
    // NaNs are one key exactly when their significands are, zero-extended at the right to 64 bits, sign aside
    bothRead("two NaNs whose significands differ (a2 f9 7e00 01 f9 7e01 02) are two keys", Buffer.from("a2f97e0001f97e0102", "hex"),
        { keys: ["NaN", "NaN"], paths: ['[{"key":"fNaN8000000000000000"}]', '[{"key":"fNaN8040000000000000"}]'] });
    bothRefuse("one NaN significand as a half and as a single", Buffer.from("a2f97e0001fa7fc0000002", "hex"), /duplicate map key/);
    bothRefuse("one NaN significand as a half and as a double", Buffer.from("a2f97e0001fb7ff800000000000002", "hex"), /duplicate map key/);
    bothRefuse("one NaN significand with either sign", Buffer.from("a2f97e0001f9fe0002", "hex"), /duplicate map key/);
    bothRead("a single-width NaN payload a half cannot hold is another key", Buffer.from("a2f97e0001fa7fc0000102", "hex"),
        { keys: ["NaN", "NaN"], paths: ['[{"key":"fNaN8000000000000000"}]', '[{"key":"fNaN8000020000000000"}]'] });

    // nit: a bignum key is the integer it carries (RFC 8949 3.4.3); one whose value an integer head holds is refused
    bothRefuse("the integer 1 and the bignum #6.2(h'01')", cat(head(5, 2), head(0, 1), head(0, 0), [0xc2, 0x41, 0x01], head(0, 0)),
        /bignum .* fits an integer head/);
    bothRefuse("a lone bignum key #6.3(h'00'), which is -1", cat(head(5, 1), [0xc3, 0x41, 0x00], head(0, 0)), /bignum .* fits an integer head/);
    bothRead("a bignum key beyond any integer head (2^64) is a key of its own",
        cat(head(5, 1), [0xc2, 0x49, 0x01, 0, 0, 0, 0, 0, 0, 0, 0], head(0, 0)), { keys: ["#i18446744073709551616"],
            paths: ['[{"key":"i18446744073709551616"}]'] });
    bothRefuse("2^64 as a bignum with and without a leading zero byte", cat(head(5, 2), [0xc2, 0x49, 0x01, 0, 0, 0, 0, 0, 0, 0, 0],
        head(0, 0), [0xc2, 0x4a, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0], head(0, 1)), /duplicate map key/);
    bothRefuse("the key [1] and the key [#6.2(h'01')]", cat(head(5, 2), head(4, 1), head(0, 1), head(0, 0), head(4, 1),
        [0xc2, 0x41, 0x01], head(0, 1)), /duplicate map key/);
    // a tag's byte-string content is read from the bytes, never through another tag
    refusedWith("a bignum around a tagged byte string (#6.2(#6.99(h'01')))", () => Cbor.decodeTyped(Uint8Array.of(0xc2, 0xd8, 0x63, 0x41, 0x01)),
        /tag 2 content is not a byte string/);
    refusedWith("a tag 24 around a tagged byte string (#6.24(#6.99(h'00')))", () => Cbor.decodeTyped(Uint8Array.of(0xd8, 0x18, 0xd8, 0x63, 0x41, 0x00)),
        /tag 24 content is not a byte string/);
});

// 2c. review round 3, major 1 and minor 4: the reader looks labels up by type, takes only int / tstr labels, and no
// label in both header buckets (RFC 9052 1.5 and 3). Only Mdoc's own interface is used, so these run on any build
await section("2c. COSE header labels and typed lookups in readIssuerSigned", async () => {
    const shaped = shapedMdl;
    const twoLabels = TWO_LABELS;
    // what the reader makes of the bytes, or its refusal: a refusal of a conformant credential is a failed check, not a crash
    const readsAs = (label, bytes, pick, expected) => {
        let got;
        try {
            got = pick(Mdoc.readIssuerSigned(bytes));
        } catch (error) {
            got = "refused: " + error.message;
        }
        equal(label, got, expected);
    };
    // the IssuerAuth: a protected header with both labels is a conformant credential, and alg is the integer label
    const bothProtected = shaped({ protectedRaw: twoLabels });
    readsAs("a protected header {1: -7, \"1\": ...} is read, and alg is the integer label's -7", bothProtected.bytes,
        (read) => read.issuerAuth.alg, -7);
    const bothVerdict = await verdictOf(bothProtected);
    check("checkKeepable keeps a credential whose protected header carries 1 and \"1\"", bothVerdict.ok === true,
        JSON.stringify(bothVerdict));
    // an unprotected header with x5chain (33) and a text label "33": the chain is the integer label's
    const textAndInt = shaped({ unprotectedRaw: (chain) => cat(head(5, 2), tstr("33"), tstr("not a chain"), head(0, 33), chain) });
    readsAs("x5chain is the integer label 33, never the text label \"33\"", textAndInt.bytes,
        (read) => read.issuerAuth.x5chain.map(hex), [hex(DUMMY_DER)]);
    check("checkKeepable keeps it", (await verdictOf(textAndInt)).ok === true);
    const textOnly = shaped({ unprotectedRaw: () => cat(head(5, 1), tstr("33"), bstr(DUMMY_DER)) });
    readsAs("a text label \"33\" alone is not an x5chain", textOnly.bytes, (read) => read.issuerAuth.x5chain, []);
    // a COSE_Key with a text label "1" next to kty: still the holder's EC2 P-256 key (RFC 9052 7: label = int / tstr)
    const deviceKey = coseKey(HOLDER_A_JWK);
    deviceKey.set("1", "a text label beside kty");
    const keyed = shaped({ deviceKey });
    const keyedVerdict = await verdictOf(keyed);
    check("checkKeepable reads the deviceKey's integer labels beside a text label \"1\"", keyedVerdict.ok === true,
        JSON.stringify(keyedVerdict));
    // DigestID = uint: a valueDigests keyed by the text "0", "1", ... is not the MSO's digest for item 0, 1, ...
    const textDigestIds = shaped({ valueDigests: (digests) => new Map([...digests].map(([namespace, byId]) =>
        [namespace, new Map([...byId].map(([id, digest]) => [String(id), digest]))])) });
    const textVerdict = await verdictOf(textDigestIds);
    check("checkKeepable refuses digests filed under text DigestIDs (the uint key is the one that counts)",
        textVerdict.ok === false && textVerdict.code === "digest", JSON.stringify(textVerdict));

    // a label of another type is not a COSE label (RFC 9052 1.5, 3)
    for (const [label, key] of [
        ["a byte string", bstr([0x21])],
        ["a float (33.0)", [0xfb, 0x40, 0x40, 0x80, 0, 0, 0, 0, 0]],
        ["a tag around the integer 33 (#6.1(33))", [0xc1, 0x18, 0x21]],
        ["an array", cat(head(4, 1), head(0, 33))],
        ["true", [0xf5]],
    ]) {
        const built = shaped({ unprotectedRaw: (chain) => cat(head(5, 2), head(0, 33), chain, key, head(0, 0)) });
        refusedWith(`an unprotected label that is ${label}`, () => Mdoc.readIssuerSigned(built.bytes),
            /a COSE label is an int or a tstr/);
    }
    const tagged33 = shaped({ protectedRaw: cat(head(5, 2), head(0, 1), head(1, 6), [0xc1, 0x18, 0x21], head(0, 0)) });
    refusedWith("a protected label that is a tag", () => Mdoc.readIssuerSigned(tagged33.bytes), /protected header has a label that is a tag/);
    // the round-2 decoy, in a header: a label that is the map {33: decoy}. Nothing inside it is a range, and it is refused
    const decoyDer = Uint8Array.from([0x30, 0x03, 0x02, 0x01, 0x09]);
    const decoyKey = cat(head(5, 1), head(0, 33), bstr(decoyDer));
    const decoyHeader = shaped({ unprotectedRaw: (chain) => cat(head(5, 2), head(0, 33), chain, decoyKey, head(0, 0)) });
    const decoyBytes = cat(head(5, 2), head(0, 33), bstr(DUMMY_DER), decoyKey, head(0, 0));
    const decoyKeyStart = 1 + head(0, 33).length + bstr(DUMMY_DER).length;
    equal("Cbor.spans records nothing inside a header label that is a map", Cbor.spans(decoyBytes, 2).ranges
        .filter((range) => range.start >= decoyKeyStart && range.end <= decoyKeyStart + decoyKey.length), []);
    equal("only the real x5chain is recorded at [33]", Cbor.spans(decoyBytes, 2).ranges
        .filter((range) => JSON.stringify(range.path) === "[33]").map((range) => [range.start, range.end]),
        [[1 + head(0, 33).length, decoyKeyStart]]);
    refusedWith("a header label that is a map holding a decoy x5chain", () => Mdoc.readIssuerSigned(decoyHeader.bytes),
        /has a label that is a map; a COSE label is an int or a tstr/);
    // true duplicates in a header are refused, under any encoding
    refusedWith("a protected header with the label 1 twice (01, 18 01)", () => Mdoc.readIssuerSigned(shaped({
        protectedRaw: cat(head(5, 2), head(0, 1), head(1, 6), [0x18, 0x01], head(1, 6)) }).bytes), /duplicate map key 1/);
    refusedWith("an unprotected header with the label \"x\" twice (one in chunks)", () => Mdoc.readIssuerSigned(shaped({
        unprotectedRaw: (chain) => cat(head(5, 3), head(0, 33), chain, tstr("x"), head(0, 0), [0x7f, 0x61, 0x78, 0xff], head(0, 1)) })
        .bytes), /duplicate map key "x"/);

    // minor 4: a label in both buckets (RFC 9052 3). A stand-in x5chain in the protected bucket next to the real one in
    // the unprotected bucket, where ISO/IEC 18013-5 9.1.2.4 puts it, must not be what the reader returns
    const FAKE_DER = Uint8Array.from([0x30, 0x03, 0x02, 0x01, 0x66]);
    const shadowed = shaped({ protectedRaw: cat(head(5, 2), head(0, 1), head(1, 6), head(0, 33), bstr(FAKE_DER)) });
    refusedWith("x5chain in the protected and the unprotected header", () => Mdoc.readIssuerSigned(shadowed.bytes),
        /label 33 is in both the protected and the unprotected header/);
    const shadowVerdict = await verdictOf(shadowed);
    check("checkKeepable refuses the shadowed x5chain", shadowVerdict.ok === false && shadowVerdict.code === "issuer-signed",
        JSON.stringify(shadowVerdict));
    refusedWith("alg in both headers", () => Mdoc.readIssuerSigned(shaped({
        unprotectedRaw: (chain) => cat(head(5, 2), head(0, 1), head(1, 6), head(0, 33), chain) }).bytes),
        /label 1 is in both/);
    const textBeside = shaped({ unprotectedRaw: (chain) => cat(head(5, 2), tstr("1"), tstr("not alg"), head(0, 33), chain) });
    readsAs("the integer label 1 in one bucket and the text label \"1\" in the other are two labels: both kept",
        textBeside.bytes, (read) => read.issuerAuth.alg, -7);

    // a namespace named "__proto__" is a namespace like any other: its items are checked, never hidden
    const proto = buildIssuerSigned({ docType: DOC_TYPE, holder: HOLDER_A_JWK,
        elements: { [MDL_NAMESPACE]: { given_name: "Lorem" }, ["__proto__"]: { proto_element: "a value" } }, tamper: "proto_element" });
    readsAs("readIssuerSigned lists a \"__proto__\" namespace", proto.bytes, (read) => [...read.nameSpaces.keys()].sort(),
        ["__proto__", MDL_NAMESPACE].sort());
    const protoVerdict = await verdictOf(proto);
    check("and checkKeepable checks its items: a changed one is refused", protoVerdict.ok === false && protoVerdict.code === "digest",
        JSON.stringify(protoVerdict));
});

// 2e. review round 4: the same equivalence where a credential is decided - COSE header labels, an element value whose
// digest matches - and the major types of the values a decision reads (the MSO, the deviceKey, each item's digestID)
await section("2e. key equivalence and value types in readIssuerSigned and checkKeepable", async () => {
    const shaped = shapedMdl;
    const BOM_X = Buffer.from("\ufeffx", "utf8");
    const keeps = async (label, built) => {
        const verdict = await verdictOf(built);
        check(`checkKeepable keeps ${label}`, verdict.ok === true, JSON.stringify(verdict));
    };
    const refuses = async (label, built, code, pattern, options = {}) => {
        let verdict;
        try {
            verdict = await verdictOf(built, options.publicJwk);
        } catch (error) {
            verdict = { thrown: String(error) };
        }
        check(`checkKeepable refuses ${label}`, verdict.ok === false && verdict.code === code && pattern.test(verdict.message),
            JSON.stringify(verdict));
    };

    // finding 1, in a COSE header: the labels "x" and "\ufeffx" are two labels (RFC 9052 1.5: tstr labels are text)
    const bomProtected = shaped({ protectedRaw: cat(head(5, 3), head(0, 1), head(1, 6), tstr("x"), head(0, 1), head(3, 4), BOM_X, head(0, 2)) });
    let alg;
    try {
        alg = Mdoc.readIssuerSigned(bomProtected.bytes).issuerAuth.alg;
    } catch (error) {
        alg = "refused: " + error.message;
    }
    equal("a protected header {1: -7, \"x\": 1, \"\\ufeffx\": 2} is read, alg -7", alg, -7);
    await keeps("a protected header carrying \"x\" and \"\\ufeffx\"", bomProtected);
    const bomChunked = shaped({ unprotectedRaw: (chain) => cat(head(5, 3), head(0, 33), chain, tstr("x"), head(0, 1),
        [0x7f, 0x63, 0xef, 0xbb, 0xbf], tstr("x"), [0xff], head(0, 2)) });
    await keeps("an unprotected header carrying \"x\" and the chunks \"\\ufeff\" \"x\"", bomChunked);
    const bomBuckets = shaped({ unprotectedRaw: (chain) => cat(head(5, 2), head(0, 33), chain, head(3, 4), BOM_X, head(0, 2)),
        protectedRaw: cat(head(5, 2), head(0, 1), head(1, 6), tstr("x"), head(0, 1)) });
    await keeps("\"x\" in the protected and \"\\ufeffx\" in the unprotected header (two labels, not one in both)", bomBuckets);

    // finding 2, in an element value whose digest is computed over exactly these bytes: only the key rule can refuse it
    const element = (valueBytes) => (digestId, random) => cat(head(5, 4), tstr("digestID"), head(0, digestId), tstr("random"),
        bstr(random), tstr("elementIdentifier"), tstr("family_name"), tstr("elementValue"), valueBytes);
    await refuses("an element value {+0.0: 1, -0.0: 2} (one key twice), its digest matching",
        shaped({ rawItems: { family_name: element(Buffer.from("a2f9000001f9800002", "hex")) } }), "issuer-signed", /duplicate map key/);
    const nans = shaped({ rawItems: { family_name: element(Buffer.from("a2f97e0001f97e0102", "hex")) } });
    await keeps("an element value whose two NaN keys have distinct significands", nans);
    equal("and reads both of its keys", Mdoc.readIssuerSigned(nans.bytes).nameSpaces.get(MDL_NAMESPACE)[0].elementValue.size, 2);
    await refuses("an element value {1: \"a\", #6.2(h'01'): \"b\"}", shaped({ rawItems: { family_name: element(cat(head(5, 2),
        head(0, 1), tstr("a"), [0xc2, 0x41, 0x01], tstr("b"))) } }), "issuer-signed", /bignum/);

    // nit: the values a decision reads are of their CDDL types, read from the bytes, not only from what they decode to
    const item = (digestIdBytes) => (digestId, random) => cat(head(5, 4), tstr("digestID"), digestIdBytes, tstr("random"),
        bstr(random), tstr("elementIdentifier"), tstr("family_name"), tstr("elementValue"), tstr("Ipsum"));
    const notUint = /family_name digestID .* not an unsigned integer/;
    for (const [label, digestId, pattern] of [["the float 0.0", [0xf9, 0x00, 0x00], notUint], ["#6.99(0)", [0xd8, 0x63, 0x00], notUint],
        // a bignum decodes to a BigInt, which the value check refuses before the shape check is reached
        ["a bignum #6.2(h'00')", [0xc2, 0x41, 0x00], /is not an element map/]]) {
        await refuses(`a digestID that is ${label} (DigestID = uint), its digest matching`, shaped({ rawItems: { family_name: item(digestId) } }),
            "issuer-signed", pattern);
    }
    await refuses("an elementIdentifier that is #6.99(tstr)", shaped({ rawItems: { family_name: (digestId, random) => cat(head(5, 4),
        tstr("digestID"), head(0, digestId), tstr("random"), bstr(random), tstr("elementIdentifier"), [0xd8, 0x63], tstr("family_name"),
        tstr("elementValue"), tstr("Ipsum")) } }), "issuer-signed", /elementIdentifier .* not a text string/);
    await refuses("an IssuerSignedItem map inside #6.55799 within its tag-24 bstr", shaped({ rawItems: { family_name: (digestId, random) =>
        cat(head(6, 55799), item(head(0, digestId))(digestId, random)) } }), "issuer-signed", /does not embed an IssuerSignedItem map/);
    await refuses("an IssuerSignedItemBytes #6.24(#6.99(bstr))", shaped({ itemForms: { family_name: "tag24tagged" } }), "issuer-signed",
        /tag 24 content is not a byte string/);

    const keyWith = (overrides) => {
        const key = coseKey(HOLDER_A_JWK);
        for (const [label, value] of overrides) key.set(label, value);
        return key;
    };
    const holderX = bytesOf(Buffer.from(HOLDER_A_JWK.x, "base64url"));
    for (const [label, overrides, pattern] of [
        ["kty is the float 2.0", [[1, Cbor.Raw([0xf9, 0x40, 0x00])]], /deviceKey kty .* is a simple value/],
        ["kty is #6.99(2)", [[1, Cbor.Raw([0xd8, 0x63, 0x02])]], /deviceKey kty .* is a tag/],
        ["crv is the float 1.0", [[-1, Cbor.Raw([0xf9, 0x3c, 0x00])]], /deviceKey crv .* is a simple value/],
        ["x is #6.99(bstr)", [[-2, new Cbor.Tagged(99, holderX)]], /deviceKey x .* is a tag/],
        ["y is null", [[-3, null]], /deviceKey y .* is a simple value/],
    ]) {
        await refuses(`a deviceKey whose ${label}`, shaped({ deviceKey: keyWith(overrides) }), "issuer-signed", pattern);
    }
    // the shapes COSE_Key allows still reach check 3, which names what this page holds
    await refuses("a deviceKey whose kty is the text \"EC2\" at check 3, not as a shape", shaped({ deviceKey: keyWith([[1, "EC2"]]) }),
        "device-key", /label 1 must be 2/);
    // a compressed point (RFC 9053 7.1.1: y is the bool sign of the y coordinate) is the holder's key when x and the sign match
    const holderYOdd = (Buffer.from(HOLDER_A_JWK.y, "base64url").at(-1) & 1) === 1;
    await keeps("a deviceKey compressed to x and the bool sign of the holder's y", shaped({ deviceKey: keyWith([[-3, holderYOdd]]) }));
    await refuses("a deviceKey compressed to x and the opposite sign", shaped({ deviceKey: keyWith([[-3, !holderYOdd]]) }),
        "device-key", /not this browser's key/);
    // a bstr y is still compared in full: the holder's x with another y of the same sign is another key
    const sameSignOtherY = Buffer.from(HOLDER_A_JWK.y, "base64url");
    sameSignOtherY[31] ^= 0x02;
    await refuses("a deviceKey with the holder's x and another bstr y of the same sign", shaped({ deviceKey: keyWith([[-3,
        new Uint8Array(sameSignOtherY)]]) }), "device-key", /not this browser's key/);
    // and a held y that is not a 32-byte base64url coordinate gives no sign: refused, never thrown
    for (const badY of ["A", "AAAAA", "AA", HOLDER_A_JWK.y + "="]) {
        await refuses(`a compressed deviceKey checked against a held y of ${JSON.stringify(badY.slice(0, 8))}… (${badY.length} chars)`,
            shaped({ deviceKey: keyWith([[-3, true]]) }), "device-key", /not this browser's key/, { publicJwk: { ...HOLDER_A_JWK, y: badY } });
    }
    await refuses("a deviceKey compressed to another x and the holder's sign", shaped({ deviceKey: keyWith([[-2, new Uint8Array(32).fill(7)],
        [-3, holderYOdd]]) }), "device-key", /not this browser's key/);
    await refuses("a docType that is #6.99(tstr)", shaped({ docType: new Cbor.Tagged(99, DOC_TYPE) }), "issuer-signed", /docType, a tstr, is a tag/);
    await refuses("a Digest that is #6.99(bstr)", shaped({ valueDigests: (digests) => new Map([...digests].map(([namespace, byId]) =>
        [namespace, new Map([...byId].map(([id, digest]) => [id, new Cbor.Tagged(99, digest)]))])) }), "issuer-signed", /Digest 0 of .* is a tag/);
    await refuses("a valueDigests namespace map inside #6.99", shaped({ valueDigests: (digests) => new Map([...digests].map(([namespace, byId]) =>
        [namespace, new Cbor.Tagged(99, byId)])) }), "issuer-signed", /DigestIDs of .* is a tag/);
    await refuses("an MSO map inside #6.55799 within its bstr", shaped({ msoTag: 55799 }), "issuer-signed", /not an MSO map/);
    await refuses("an MSO bstr inside #6.99 within the tag 24", shaped({ msoContentTag: 99 }), "issuer-signed", /MSO content is not a byte string/);
    // and Certify's own credential and the built one are still kept
    await keeps("the built mDL", MDL_A);
});

// 3. the IssuerSigned Certify's own MdocFormatter produced (plan 4.12): the layout real mDLs arrive in
await section("3. Certify's own IssuerSigned", async () => {
    const read = Mdoc.readIssuerSigned(CERTIFY_ISSUER_SIGNED);
    equal("the fixture is the mDL the formatter issued", read.issuerAuth.mso.get("docType"), DOC_TYPE);
    equal("its MSO version is the formatter's", read.issuerAuth.mso.get("version"), "1.0");
    equal("the IssuerAuth payload is a bstr holding the tag-24 MSO", read.issuerAuth.mso.get("digestAlgorithm"), "SHA-256");
    const validityInfo = read.issuerAuth.mso.get("validityInfo");
    check("the validity window is the formatter's tdate text",
        /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(validityInfo.get("validFrom"))
        && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(validityInfo.get("validUntil")),
        JSON.stringify([...validityInfo]));
    // Certify signs without the IACA, so the chain is the DSC alone: RFC 9360 section 2's single bstr, which this
    // reader used to refuse outright
    equal("the DSC-only x5chain arrives as a single bstr and is read as one certificate", read.issuerAuth.x5chain.length, 1);
    check("and it is a real DER certificate, not a placeholder", read.issuerAuth.x5chain[0].length > 300,
        String(read.issuerAuth.x5chain[0].length));
    const items = read.nameSpaces.get(MDL_NAMESPACE);
    equal("mdl-a carries the 15 elements the demo issues to mdl-demo-1 (plan 4.12)",
        items.map((item) => item.elementIdentifier).sort(), MDL_DEMO_1_ELEMENTS.slice().sort());
    for (const item of items) {
        const expected = read.issuerAuth.mso.get("valueDigests").get(MDL_NAMESPACE).get(item.digestID);
        equal(`Certify fixture: ${item.elementIdentifier} hashes to its valueDigest`, hex(hash("sha256", item.raw)), hex(expected));
    }
    const verdict = await Mdoc.checkKeepable({ issuerSigned: CERTIFY_ISSUER_SIGNED, doctype: DOC_TYPE,
        publicJwk: CERTIFY_PUBLIC_JWK });
    check("Certify's own credential passes every keep check", verdict.ok === true, JSON.stringify(verdict));
    equal("and it reports the formatter's docType", verdict.docType, DOC_TYPE);

    // review round 2, major 2: the real Certify credential plus one more IssuerSigned entry whose key is the map
    // {"issuerAuth": <10-byte decoy>}. Were the key's contents recorded, the reader would return the decoy as
    // issuerAuth.raw while every check ran on the real MSO.
    const issuerAuthKey = tstr("issuerAuth");
    const nameSpacesKey = tstr("nameSpaces");
    equal("probe: Certify writes a two-entry IssuerSigned with issuerAuth first", hex(CERTIFY_ISSUER_SIGNED.subarray(0, 12)),
        "a2" + hex(issuerAuthKey));
    const realEnd = Buffer.from(CERTIFY_ISSUER_SIGNED).indexOf(nameSpacesKey, 12);
    const decoy = Uint8Array.from([0x4a, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    const rootProbe = new Uint8Array(Buffer.concat([Buffer.from([0xa3]), Buffer.from(CERTIFY_ISSUER_SIGNED.subarray(1)),
        Buffer.from(head(5, 1)), issuerAuthKey, Buffer.from(decoy), Buffer.from([0xf6])]));
    const rootWalk = Cbor.spans(rootProbe, 3);
    equal("Cbor.spans records one issuerAuth, the real one, and nothing of the key's decoy",
        rootWalk.ranges.filter((range) => JSON.stringify(range.path) === "[\"issuerAuth\"]").map((range) => [range.start, range.end]),
        [[12, realEnd]]);
    const rootKeyStart = CERTIFY_ISSUER_SIGNED.length;
    const rootKeyEnd = rootKeyStart + head(5, 1).length + issuerAuthKey.length + decoy.length;
    const insideRootKey = (range) => range.start >= rootKeyStart && range.end <= rootKeyEnd;
    check("no range lies inside the decoy key", !rootWalk.ranges.some(insideRootKey),
        JSON.stringify(rootWalk.ranges.filter(insideRootKey)));
    equal("the key is recorded as what it is: a map at the IssuerSigned's top level",
        rootWalk.keys.filter((key) => key.path.length === 0).map((key) => key.major), [3, 3, 5]);
    refusedWith("an IssuerSigned key that is a map", () => Mdoc.readIssuerSigned(rootProbe), /an IssuerSigned key is a map, not a text string/);
    const probeVerdict = await Mdoc.checkKeepable({ issuerSigned: rootProbe, doctype: DOC_TYPE, publicJwk: CERTIFY_PUBLIC_JWK });
    check("checkKeepable refuses the decoy-key probe", probeVerdict.ok === false && probeVerdict.code === "issuer-signed",
        JSON.stringify(probeVerdict));
    // a text key IssuerSigned does not define is refused too (its CDDL map is closed)
    const extraKey = new Uint8Array(Buffer.concat([Buffer.from([0xa3]), Buffer.from(CERTIFY_ISSUER_SIGNED.subarray(1)),
        tstr("deviceSigned"), Buffer.from([0xa0])]));
    refusedWith("an IssuerSigned key the structure does not define", () => Mdoc.readIssuerSigned(extraKey), /"deviceSigned"/);

    // the same bytes through the page: kept exactly once, byte for byte, with the key the fixture was issued to
    const crypto = cryptoForFixture({ publicJwk: CERTIFY_PUBLIC_JWK, privateJwk: CERTIFY_HOLDER });
    const page = openOffer({ crypto, credential: CREDENTIAL_ANSWER([{ bytes: CERTIFY_ISSUER_SIGNED }]) });
    await issue(page);
    assertGenerateKeyCall("Certify fixture through the page", crypto.generateKeyCalls);
    const kept = credentialsIn(page.indexedDB);
    equal("Certify's own mDL is kept, exactly once", kept.length, 1);
    equal("and byte for byte", hex(kept[0].issuerSigned), hex(CERTIFY_ISSUER_SIGNED));
    equal("the record names the docType the MSO carries", kept[0].docType, DOC_TYPE);
    check("the page says it kept it", page.el("keepNote").hidden === false
        && page.el("keepNote").textContent.includes("Kept in this browser"), page.el("keepNote").textContent);
    await checkKeptKey(kept[0], CERTIFY_PUBLIC_JWK, " (Certify fixture)");
});

// 4. the holder key: what the page asks WebCrypto for, and the proof it still sends
await section("4. holder key and proof", async () => {
    const crypto = cryptoForFixture();
    const page = openOffer({ crypto });
    await issue(page);
    check("the shipped page scripts ran", page.scriptError === null, page.scriptError && String(page.scriptError.stack));
    // 6: the arguments the page passed, not only what the stub handed back
    assertGenerateKeyCall("fixture key", crypto.generateKeyCalls);
    const request = page.requests.filter((entry) => entry.method === "POST" && typeof entry.body === "string" && entry.body.includes("\"proofs\"")).pop();
    const proof = request && JSON.parse(request.body).proofs.jwt[0];
    check("the page still sends one compact proof JWT", typeof proof === "string" && proof.split(".").length === 3);
    const [, claimsPart] = proof.split(".");
    const claims = JSON.parse(Buffer.from(claimsPart, "base64url").toString("utf8"));
    equal("the proof claims are unchanged: aud, iat and the nonce the issuer gave", Object.keys(claims).sort(), ["aud", "iat", "nonce"]);
    equal("aud is still the credential issuer", claims.aud, OID4VCI_ISSUER);
    const [record] = credentialsIn(page.indexedDB);
    await checkKeptKey(record, HOLDER_A_JWK);

    // 6: and one run with the real generateKey, whose key is genuinely the browser's: non-extractable, not exportable
    const real = cryptoRecordingRealKeys();
    const realPage = openOffer({ crypto: real });
    await issue(realPage);
    assertGenerateKeyCall("real generateKey", real.generateKeyCalls);
    equal("real generateKey: one pair was produced", real.generatedPairs.length, 1);
    const [pair] = real.generatedPairs;
    equal("real generateKey: the private key is non-extractable", pair.privateKey.extractable, false);
    let exported = false;
    try {
        await webcrypto.subtle.exportKey("jwk", pair.privateKey);
        exported = true;
    } catch (error) {
        exported = false;
    }
    check("real generateKey: exportKey('jwk', privateKey) rejects", exported === false);
    const signature = await webcrypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, Buffer.from("challenge"));
    const publicJwk = await webcrypto.subtle.exportKey("jwk", pair.publicKey);
    const key = createPublicKey({ key: { kty: publicJwk.kty, crv: publicJwk.crv, x: publicJwk.x, y: publicJwk.y }, format: "jwk" });
    check("real generateKey: the key it produced signs and verifies",
        verify("sha256", Buffer.from("challenge"), { key, dsaEncoding: "ieee-p1363" }, Buffer.from(signature)) === true);
    check("real generateKey: issuance is as before", realPage.el("walletStatus").textContent.includes("Credential issued"),
        realPage.el("walletStatus").textContent);
});

// 5. checks 1-5 of plan 4.2, each with its own refusal
await section("5. checkKeepable refusals", async () => {
    const doctype = DOC_TYPE;
    const keep = (credential, extra = {}) => Mdoc.checkKeepable(Object.assign({
        issuerSigned: credential.bytes, doctype, publicJwk: HOLDER_A_JWK, stored: 0,
    }, extra));
    const refused = async (label, result, expected) => {
        check(`checkKeepable refuses ${label}`, result.ok === false && result.message.includes(expected), JSON.stringify(result));
    };
    await refused("undecodable bytes", await keep({ bytes: new Uint8Array([0xff, 0x00]) }), "not an IssuerSigned");
    await refused("an IssuerAuth payload that is not tag 24",
        await keep(buildIssuerSigned({ docType: DOC_TYPE, holder: HOLDER_A_JWK, elements: MDL_ELEMENTS, payloadWithoutTag: true })),
        "tag-24 MSO");
    await refused("another doctype than the configuration's", await keep(PID), "docType");
    await refused("another credential's key", await keep(MDL_B), "another holder");
    await refused("a P-384 deviceKey", await keep(buildIssuerSigned({ docType: DOC_TYPE, holder: HOLDER_A_JWK,
        elements: MDL_ELEMENTS, deviceKey: new Map([[1, 2], [-1, 2], [-2, new Uint8Array(48)], [-3, new Uint8Array(48)]]) })),
        "P-256");
    await refused("a changed element value", await keep(buildIssuerSigned({ docType: DOC_TYPE, holder: HOLDER_A_JWK,
        elements: MDL_ELEMENTS, tamper: "given_name" })), "does not hash");
    await refused("257 KiB", await keep({ bytes: new Uint8Array(257 * 1024) }), "at most");
    await refused("the 51st credential", await keep(MDL_A, { stored: 50 }), "delete one first");
    equal("the fixture passes every check", (await keep(MDL_A)).ok, true);
});

// 6. what the page does with a refusal: nothing kept, the check named, and the issuance result unchanged
await section("6. the page refuses to keep a wrong credential", async () => {
    const cases = [
        ["another credential's key", MDL_B, "another holder"],
        ["another doctype", PID, "docType"],
        ["undecodable bytes", { bytes: new Uint8Array([0xff]) }, "not an IssuerSigned"],
    ];
    for (const [label, credential, expected] of cases) {
        const page = openOffer({ credential: CREDENTIAL_ANSWER([credential]) });
        await issue(page);
        equal(`${label}: nothing is kept`, credentialsIn(page.indexedDB).length, 0);
        check(`${label}: the refusal names the check`, page.el("keepNote").hidden === false
            && page.el("keepNote").textContent.includes(expected), page.el("keepNote").textContent);
        check(`${label}: the issuance result is still reported`, page.el("walletStatus").textContent.includes("Credential issued"),
            page.el("walletStatus").textContent);
    }
});

// 7. issuing keeps exactly one record, byte for byte
await section("7. keep one credential", async () => {
    const page = openOffer();
    await issue(page);
    equal("one credential is kept", credentialsIn(page.indexedDB).length, 1);
    const [record] = credentialsIn(page.indexedDB);
    equal("the record is the shape the plan names", summary(page.indexedDB),
        [["mso_mdoc", DOC_TYPE, "mdoc", MDL_A.bytes.length, "private", false]]);
    equal("the kept issuerSigned is the fixture's bytes", hex(record.issuerSigned), hex(MDL_A.bytes));
    equal("the public key is the holder's, and carries no private member", [record.publicJwk.x, record.publicJwk.y, "d" in record.publicJwk],
        [HOLDER_A_JWK.x, HOLDER_A_JWK.y, false]);
    equal("the record names the issuer and the configuration", [record.credentialIssuer, record.credentialConfigurationId],
        [OID4VCI_ISSUER, "mdoc"]);
    check("the record carries its validity window", record.validFrom === "2026-11-01T00:00:00Z" && record.validUntil === "2026-12-01T00:00:00Z");
    check("the page says what it kept", page.el("keepNote").hidden === false && page.el("keepNote").textContent.includes("Kept in this browser"),
        page.el("keepNote").textContent);
    // I9: keeping is a local write. Every request the run made is one the issuance flow already made: the page's own
    // paths on this origin, or the issuer and authorization server documents and endpoints the offer named.
    equal("keeping sends nothing anywhere else", page.requests.filter((request) =>
        !request.url.startsWith("/v1/certify/") && !request.url.startsWith("https://credentials.example/")).map((request) => request.url), []);
});

// 8. two credentials in one response: the first is kept and the page says so
await section("8. two credentials", async () => {
    const page = openOffer({ credential: CREDENTIAL_ANSWER([MDL_A, PID]) });
    await issue(page);
    const kept = credentialsIn(page.indexedDB);
    equal("only the first credential is kept", kept.length, 1);
    equal("and it is the first one", hex(kept[0].issuerSigned), hex(MDL_A.bytes));
    check("the page says the rest were shown, not kept", page.el("keepNote").textContent.includes("only the first was kept"),
        page.el("keepNote").textContent);
});

// 9. when nothing may be kept: the box unticked, another format, or no IndexedDB
await section("9. nothing kept", async () => {
    const unticked = openOffer();
    await unticked.settle();
    unticked.el("keep").checked = false;
    unticked.el("subject").value = "mdl-demo-1";
    await unticked.createOffer();
    await unticked.runWallet();
    await unticked.settle();
    equal("unticked: nothing is kept", credentialsIn(unticked.indexedDB).length, 0);
    check("unticked: issuance is as today", unticked.el("walletStatus").textContent.includes("Credential issued"));

    // review round 2 (nit): a run's note about keeping belongs to that run. The first run keeps and says so; a second
    // run with the box unticked keeps nothing and must not leave the first run's "Kept" on screen
    const twice = openOffer();
    await issue(twice);
    check("first run: the page says it kept the credential", twice.el("keepNote").hidden === false
        && twice.el("keepNote").textContent.includes("Kept in this browser"), twice.el("keepNote").textContent);
    twice.el("keep").checked = false;
    await twice.runWallet();
    await twice.settle();
    equal("second run, unticked: the first run's note is gone", [twice.el("keepNote").hidden, twice.el("keepNote").textContent], [true, ""]);
    equal("and still only the first run's credential is kept", credentialsIn(twice.indexedDB).length, 1);

    const other = openOffer({ configurations: { demo: { format: "ldp_vc" } }, configurationId: "demo",
        credential: { status: 200, body: { credentials: [{ credential: "ldp-credential" }] } } });
    await issue(other);
    equal("a non-mso_mdoc configuration: the Keep box is hidden", other.el("keepLabel").hidden, true);
    equal("a non-mso_mdoc configuration: nothing is kept", credentialsIn(other.indexedDB).length, 0);

    const noStore = openOffer({ indexedDB: null });
    await issue(noStore);
    equal("no IndexedDB: nothing is kept", noStore.indexedDB, null);
    check("no IndexedDB: the page says so once", noStore.el("keepNote").hidden === false
        && noStore.el("keepNote").textContent.includes("IndexedDB"), noStore.el("keepNote").textContent);
    check("no IndexedDB: issuance is as today", noStore.el("walletStatus").textContent.includes("Credential issued"));
});

// 10. I4: with the wallet switched off, /offer/wallet/config answers 404 and nothing is stored - not even a store opened
await section("10. the wallet switch gates storage", async () => {
    const fake = new FakeIndexedDB();
    const page = openOffer({ indexedDB: fake, walletConfig: false });
    await issue(page);
    equal("a 404 from /offer/wallet/config: the Keep box is not shown", page.el("keepLabel").hidden, true);
    equal("the offer page does not even link the wallet", page.el("walletLink").hidden, true);
    equal("no connection to the wallet's store was opened", fake.opens, 0);
    equal("and nothing was kept", credentialsIn(fake).length, 0);
    check("issuance is as before", page.el("walletStatus").textContent.includes("Credential issued"),
        page.el("walletStatus").textContent);
    // the endpoint was asked: the page's silence comes from its answer, not from a skipped fetch
    check("the page asked for the wallet's config", page.requests.some((request) => request.url === "/v1/certify/offer/wallet/config"),
        JSON.stringify(page.requests.map((request) => request.url)));
    // and with the wallet on, the same run shows the box and stores the credential: the gate is the answer, not the format
    const enabled = openOffer();
    await issue(enabled);
    equal("with a 200 from /offer/wallet/config the box is shown", enabled.el("keepLabel").hidden, false);
    equal("and the credential is kept", credentialsIn(enabled.indexedDB).length, 1);
});

// 11. the 51st credential, and the cap that two tabs cannot walk past
await section("11. the 50-credential cap", async () => {
    const fake = new FakeIndexedDB();
    fake.seed("credentials", Array.from({ length: 50 }, (item, index) => ({ id: "seed-" + index, storedAt: index })));
    const page = openOffer({ indexedDB: fake });
    await issue(page);
    equal("the 51st is refused", credentialsIn(fake).length, 50);
    check("with 'delete one first'", page.el("keepNote").textContent.includes("delete one first"), page.el("keepNote").textContent);

    // 5: two tabs keeping their 50th and 51st at the same moment. The count and the put share one readwrite
    // transaction, so only one of the two can succeed; with them apart, both would read 49 and 51 would be kept.
    const WalletStore = shipped("wallet-store.js", { indexedDB: fake }, "WalletStore");
    const first = await WalletStore.open();
    const second = await WalletStore.open();
    fake.databases.get(DB_NAME).stores.get("credentials").records.clear();
    for (let index = 0; index < 49; index++) {
        fake.databases.get(DB_NAME).stores.get("credentials").putClone({ id: "concurrent-" + index, storedAt: index });
    }
    const [keptFirst, keptSecond] = await Promise.all([
        WalletStore.putWithinLimit(first, { id: "tab-1", storedAt: 100 }, Mdoc.MAX_CREDENTIALS),
        WalletStore.putWithinLimit(second, { id: "tab-2", storedAt: 101 }, Mdoc.MAX_CREDENTIALS),
    ]);
    equal("two tabs starting at 49 keep exactly one more between them", credentialsIn(fake).length, 50);
    equal("one tab was told its credential was stored", [keptFirst, keptSecond].filter(Boolean).length, 1);
    first.close();
    second.close();
});

// 12. the wallet page: list, details, delete one, delete everything
await section("12. the wallet page", async () => {
    const fake = new FakeIndexedDB();
    const opened = openOffer({ indexedDB: fake });
    await issue(opened);
    const again = openOffer({ indexedDB: fake });
    await issue(again);
    equal("two credentials were kept", credentialsIn(fake).length, 2);

    const wallet = openWallet(fake);
    check("the wallet page's scripts ran", wallet.scriptError === null, wallet.scriptError && String(wallet.scriptError.stack));
    await settle();
    const list = wallet.el("records");
    equal("the list shows both", list.children.length, 2);
    equal("and is not empty", wallet.el("empty").hidden, true);
    equal("Delete everything is enabled", wallet.el("deleteAll").disabled, false);
    // review round 3 (nit): Delete acts on the selected credential, so it is off until one is selected
    equal("Delete is disabled while nothing is selected", wallet.el("delete").disabled, true);
    const openedDetails = list.children[0].children[0];
    await openedDetails.fire("click");
    equal("the details view opens", wallet.el("details").hidden, false);
    equal("and Delete is enabled for the selected credential", wallet.el("delete").disabled, false);
    check("the details name the docType and show an element", wallet.el("detailsTable").children.length >= 6,
        String(wallet.el("detailsTable").children.length));
    equal("the details title is the credential's label", wallet.el("detailsTitle").textContent, DOC_TYPE);

    await wallet.el("delete").fire("click");
    await settle();
    equal("Delete removes one record", credentialsIn(fake).length, 1);
    equal("the list follows", list.children.length, 1);
    // 16: the confirmation is written where the visitor can still see it: the details section is hidden on success
    equal("the details section is hidden again", wallet.el("details").hidden, true);
    check("the deletion is confirmed in the section that stays on screen",
        wallet.el("storageStatus").textContent.includes("Deleted") && wallet.el("storageStatus").textContent.includes("key went with it"),
        wallet.el("storageStatus").textContent);

    await wallet.el("deleteAll").fire("click");
    await settle();
    equal("Delete everything empties the store", credentialsIn(fake).length, 0);
    equal("the empty message is shown", wallet.el("empty").hidden, false);
    equal("the list follows", list.children.length, 0);
    check("and says so", wallet.el("storageStatus").textContent.includes("was deleted"), wallet.el("storageStatus").textContent);
    // the page reopens the store afterwards (a version-1 open recreates an empty database, as a browser does), so what
    // proves the delete is the delete request's own success, not the database's absence
    equal("the delete request completed", fake.deletions, 1);
});

// 13. Delete everything with other tabs open (the harness's fake: its own bookkeeping says what happened underneath)
await section("13. Delete everything with other tabs open", async () => {
    const fake = new FakeIndexedDB();
    const keepOne = openOffer({ indexedDB: fake });
    await issue(keepOne);
    equal("a credential is kept", credentialsIn(fake).length, 1);

    // two more connections, as two open wallet tabs would hold: the page's own delete closes its own first
    const WalletStore = storeOn(fake);
    const tabA = await WalletStore.open();
    const tabB = await WalletStore.open();
    let versionChangesA = 0;
    let versionChangesB = 0;
    const pageHandlerA = tabA.onversionchange;
    const pageHandlerB = tabB.onversionchange;
    // the wrapper counts what the browser delivered and then defers to the page's own handler, when it set one
    tabA.onversionchange = (event) => { versionChangesA++; if (typeof pageHandlerA === "function") pageHandlerA(event); };
    tabB.onversionchange = (event) => { versionChangesB++; if (typeof pageHandlerB === "function") pageHandlerB(event); };
    equal("WalletStore's own connection closes itself on versionchange", typeof pageHandlerA, "function");

    // the wallet page opens a third connection; its "Delete everything" closes that one, then deletes
    const wallet = openWallet(fake);
    check("the wallet page's scripts ran", wallet.scriptError === null, wallet.scriptError && String(wallet.scriptError.stack));
    await settle();
    await wallet.el("deleteAll").fire("click");
    await settle();
    equal("both other tabs were asked to close", [versionChangesA, versionChangesB], [1, 1]);
    equal("the delete request completed", fake.deletions, 1);
    check("the page says so", wallet.el("storageStatus").textContent.includes("was deleted"), wallet.el("storageStatus").textContent);
    equal("and the closed tabs did close", [tabA.closed, tabB.closed], [true, true]);

    // a tab that does not close: the delete stays queued (blocked is not an outcome) and the store stays until it does
    const blocking = new FakeIndexedDB();
    await seedRecords(blocking, 1);
    const stubborn = await storeOn(blocking).open();
    stubborn.onversionchange = null; // a tab that does not close (an older build, a frozen tab)
    const blockedWallet = openWallet(blocking);
    await waitFor(() => blockedWallet.el("records").children.length === 1);
    const openRequestsBefore = blocking.openRequests;
    let finished = false;
    const pressed = blockedWallet.el("deleteAll").fire("click").then(() => { finished = true; });
    await waitFor(() => blockedWallet.el("storageStatus").textContent.includes("Waiting for other wallet tabs"));
    await settle();
    equal("while blocked, the delete has not completed", [blocking.deletions, blocking.databases.has(DB_NAME), finished], [0, true, false]);
    equal("and the page has asked for no open behind it (an open would queue behind the delete)",
        blocking.openRequests, openRequestsBefore);
    stubborn.close();
    await pressed;
    await settle();
    equal("once the other tab closes, the delete completes, and only then the page reopens (an empty store)",
        [blocking.deletions, blocking.openRequests - openRequestsBefore, blocking.databases.has(DB_NAME)], [1, 1, true]);

    // the browser closing the page's connection (site data cleared): the page says so instead of failing later
    const closing = new FakeIndexedDB();
    await seedRecords(closing, 1);
    const closedWallet = openWallet(closing);
    await waitFor(() => closedWallet.el("records").children.length === 1);
    [...closing.databases.get(DB_NAME).connections].forEach((connection) => connection.forceClose());
    await waitFor(() => closedWallet.el("storageStatus").textContent.includes("closed the credential store"));
    check("a connection the browser closed is reported, with what to do", closedWallet.el("storageStatus").textContent.includes("reload"),
        closedWallet.el("storageStatus").textContent);
    equal("and the list and the controls no longer offer a closed store", [closedWallet.el("records").children.length,
        closedWallet.el("deleteAll").disabled, closedWallet.el("delete").disabled], [0, true, true]);
});

// 14. the storage model itself, and the page's deletes, held to IndexedDB 3.0 (the same scenarios run on fake-indexeddb)
await storageConformance(() => new FakeIndexedDB(), "harness fake");
await walletDeleteScenarios(() => new FakeIndexedDB(), "harness fake");

// 15. I4 on the wallet page: with the wallet switched off, wallet/config answers 404 and the page opens no store at all,
// whatever path served it; with it on, the only request the page makes is that one (I9)
await section("15. the wallet page asks the switch before it stores anything", async () => {
    const off = new FakeIndexedDB();
    const offWallet = openWallet(off, { walletConfig: false });
    await settle();
    equal("switched off: no connection was opened", off.opens, 0);
    equal("and no database exists", off.databases.size, 0);
    check("the page says the wallet is off", offWallet.el("storageStatus").textContent.includes("switched off"),
        offWallet.el("storageStatus").textContent);
    equal("and offers nothing to delete", [offWallet.el("deleteAll").disabled, offWallet.el("delete").disabled], [true, true]);
    const on = new FakeIndexedDB();
    const onWallet = openWallet(on);
    await settle();
    equal("switched on: one connection", on.opens, 1);
    equal("the wallet page's only request is its own config (I9)", onWallet.requests.map((request) => [request.method, request.url]),
        [["GET", "https://credentials.example/v1/certify/offer/wallet/config"]]);
});

// 16. review round 3, minor 2: a keep that waits behind another tab's "Delete everything" does not hold the run. The
// store's open queues behind the pending delete (IndexedDB 3.0 5.1); the harness fake models that queue
await section("16. a keep waiting for the store does not hold the run", async () => {
    const fake = new FakeIndexedDB();
    await seedRecords(fake, 1);
    const stubborn = await storeOn(fake).open();
    stubborn.onversionchange = null; // another wallet tab that does not close, so the delete stays pending
    const blocked = [];
    let deleted = false;
    storeOn(fake).deleteEverything(() => blocked.push("blocked")).then(() => { deleted = true; });
    await waitFor(() => blocked.length === 1);
    equal("probe: another tab's delete is pending, blocked by a tab that stays open", [blocked.length, deleted], [1, false]);

    const page = openOffer({ indexedDB: fake });
    await page.settle();
    page.el("subject").value = "mdl-demo-1";
    await page.createOffer();
    let handlerDone = false;
    const run = page.runWallet().then(() => { handlerDone = true; });
    const back = await waitForMs(() => page.el("walletStatus").textContent.includes("Credential issued")
        && page.el("wallet").disabled === false && page.el("create").disabled === false, 3000);
    check("the run ends - Redeem and Create come back - while the store waits behind the delete", back,
        JSON.stringify([page.el("walletStatus").textContent, page.el("wallet").disabled, page.el("create").disabled]));
    const told = await waitForMs(() => page.el("keepNote").textContent.includes("Waiting for the credential store"), 3000);
    check("the page says it is waiting for the store, and why", told && page.el("keepNote").hidden === false
        && page.el("keepNote").textContent.includes("another tab is deleting it"), page.el("keepNote").textContent);
    equal("nothing is written while the delete is pending", credentialsIn(fake).map((record) => record.id), ["seed-0"]);
    equal("and the keep is still waiting", handlerDone, false);

    stubborn.close();
    const kept = await waitForMs(() => page.el("keepNote").textContent.includes("Kept in this browser"), 3000);
    check("once the other tab closes, the delete finishes and the keep reports its outcome", kept, page.el("keepNote").textContent);
    equal("the delete happened first, and the credential went into the new store", [deleted, credentialsIn(fake).length,
        credentialsIn(fake).length === 1 && hex(credentialsIn(fake)[0].issuerSigned) === hex(MDL_A.bytes)], [true, 1, true]);
    await run;
});

// 16b. review round 4, finding 3: a keep tagged with its run. Run 1's keep waits behind another tab's blocked delete;
// the visitor unticks Keep and redeems again. Run 2 must not hide run 1's pending note, and when the blocker closes
// run 1's outcome is reported as the earlier credential's, never as run 2's
await section("16b. a late keep reports as the earlier run's, in a note of its own", async () => {
    const blockedStore = async () => {
        const fake = new FakeIndexedDB();
        await seedRecords(fake, 1);
        const stubborn = await storeOn(fake).open();
        stubborn.onversionchange = null; // another wallet tab that does not close, so the delete stays pending
        const blocked = [];
        storeOn(fake).deleteEverything(() => blocked.push("blocked"));
        await waitFor(() => blocked.length === 1);
        return { fake, stubborn };
    };
    const notes = (page) => page.el("keepNote").children.map((note) => note.textContent);
    const KEPT = "Kept in this browser: " + DOC_TYPE + ".";

    const { fake, stubborn } = await blockedStore();
    const page = openOffer({ indexedDB: fake });
    await page.settle();
    page.el("subject").value = "mdl-demo-1";
    await page.createOffer();
    const first = page.runWallet(); // ends only when its keep does
    const waiting = await waitForMs(() => page.el("keepNote").textContent.includes("Waiting for the credential store")
        && page.el("wallet").disabled === false, 3000);
    check("run 1 has ended and its keep waits behind the other tab's delete", waiting, page.el("keepNote").textContent);

    page.el("keep").checked = false;
    await page.runWallet();
    await page.settle();
    check("run 2 (Keep unticked) has ended", page.el("walletStatus").textContent.includes("Credential issued"),
        page.el("walletStatus").textContent);
    equal("run 2 does not hide the note of run 1's keep, which is still pending", page.el("keepNote").hidden, false);
    equal("and labels it as the earlier credential's", page.el("keepNote").textContent, "Earlier credential: Waiting for the"
        + " credential store (another tab is deleting it). This credential is checked and kept once that delete is done.");

    stubborn.close();
    const reported = await waitForMs(() => page.el("keepNote").textContent.includes("Kept in this browser"), 3000);
    check("once the blocker closes, run 1's keep reports its outcome", reported, page.el("keepNote").textContent);
    equal("as the earlier credential's result, never as run 2's", page.el("keepNote").textContent, "Earlier credential: " + KEPT);
    equal("in the one note on screen", notes(page), ["Earlier credential: " + KEPT]);
    equal("run 1's credential was kept, run 2's was not", credentialsIn(fake).length, 1);
    await first;

    // the next run starts afresh: the finished earlier note goes, and its own note is unlabelled
    page.el("keep").checked = true;
    await page.runWallet();
    await page.settle();
    equal("run 3's note is its own, and only that", notes(page), [KEPT]);
    equal("and it kept its credential", credentialsIn(fake).length, 2);

    // two keeps pending at once: each has its own note, and neither result replaces the other's
    const both = await blockedStore();
    const twice = openOffer({ indexedDB: both.fake });
    await twice.settle();
    twice.el("subject").value = "mdl-demo-1";
    await twice.createOffer();
    const runOne = twice.runWallet();
    await waitForMs(() => twice.el("keepNote").textContent.includes("Waiting") && twice.el("wallet").disabled === false, 3000);
    const runTwo = twice.runWallet();
    const twoWaiting = await waitForMs(() => notes(twice).length === 2 && notes(twice)[1].startsWith("Waiting"), 3000);
    check("two pending keeps: two notes, the earlier one labelled", twoWaiting && notes(twice)[0].startsWith("Earlier credential: Waiting"),
        JSON.stringify(notes(twice)));
    both.stubborn.close();
    await waitForMs(() => credentialsIn(both.fake).length === 2, 3000);
    await Promise.all([runOne, runTwo]);
    equal("each reports in its own note", notes(twice), ["Earlier credential: " + KEPT, KEPT]);
    equal("and both were kept", credentialsIn(both.fake).length, 2);
});

// 17. review round 3, minor 3: a wallet tab whose first list read outlives its connection. Another tab deletes
// everything while the startup getAll is outstanding (the fake's `hold` keeps that read pending)
await section("17. a list read on a given-up connection is never shown", async () => {
    const fake = new FakeIndexedDB();
    await seedRecords(fake, 2);
    const stubborn = await storeOn(fake).open();
    stubborn.onversionchange = null; // keeps the delete pending after the wallet tab has let go
    const startupList = fake.hold("getAll", "credentials");
    const wallet = openWallet(fake);
    check("the wallet page's scripts ran", wallet.scriptError === null, wallet.scriptError && String(wallet.scriptError.stack));
    const trace = traceControls(wallet);
    await startupList.reached;
    let deleted = false;
    storeOn(fake).deleteEverything().then(() => { deleted = true; });
    const told = await waitFor(() => wallet.el("storageStatus").textContent.includes("Another wallet tab is deleting everything"));
    check("the tab hears of the delete while its first list read is still outstanding",
        told && startupList.request.readyState === "pending", wallet.el("storageStatus").textContent);
    startupList.release();
    await waitFor(() => startupList.request.readyState === "done");
    await settle();
    equal("probe: the read answered on the given-up connection, and the delete still waits for the other tab",
        [startupList.request.result.length, deleted], [2, false]);
    equal("the answer is dropped: no deleted record is listed, so none can be clicked", [wallet.el("records").children.length,
        listButtons(wallet).filter((button) => !button.disabled).length], [0, 0]);
    equal("Delete everything and Delete stay off while the tab reconnects", [wallet.el("deleteAll").disabled,
        wallet.el("delete").disabled], [true, true]);

    // the reconnect's own read, held so the controls can be seen while it runs; another tab keeps a credential meanwhile
    const reconnectList = fake.hold("getAll", "credentials");
    stubborn.close();
    await reconnectList.reached;
    fake.databases.get(DB_NAME).stores.get("credentials").putClone({ id: "kept-after", format: "mso_mdoc", docType: DOC_TYPE,
        issuerSigned: MDL_A.bytes, storedAt: 99, label: "Kept after the delete" });
    await settle();
    equal("while the reconnect lists the store, nothing is listed and every control is off", [wallet.el("records").children.length,
        wallet.el("deleteAll").disabled, wallet.el("delete").disabled], [0, true, true]);
    reconnectList.release();
    await waitFor(() => wallet.el("records").children.length === 1 && wallet.el("deleteAll").disabled === false);
    check("the tab says another tab deleted everything", wallet.el("storageStatus").textContent.includes("Another wallet tab deleted everything"),
        wallet.el("storageStatus").textContent);
    equal("the list is the store as it now is", listButtons(wallet).map((button) => button.textContent), ["Kept after the delete"]);
    equal("and the controls are back (Delete waits for a selection)", [wallet.el("deleteAll").disabled, listButtons(wallet)[0].disabled,
        wallet.el("delete").disabled], [false, false, true]);
    // the startup ending must not clear the reconnect's busy: no control came back before the reconnect had finished
    const enabledAt = trace.indexOf("deleteAll enabled");
    const reconnectedAt = trace.findIndex((entry) => entry.startsWith("status: Another wallet tab deleted everything"));
    check("no control came back before the reconnect said it was done", reconnectedAt >= 0 && enabledAt > reconnectedAt,
        JSON.stringify(trace));
});

// 18. review round 3 (nit): a page timer is a task of its own, so the fake's transactions of the task before are
// inactive in its callback (IndexedDB 3.0 2.7.1), as they are in a browser
await section("18. a page timer starts a task", async () => {
    const fake = new FakeIndexedDB();
    const store = storeOn(fake);
    const db = await store.open();
    // two timers due together run back to back in Node's timers phase, before any setImmediate: the second callback is
    // a task after the first, so the transaction the first one made is inactive in it
    const seen = await new Promise((done) => {
        let objectStore = null;
        taskTimers.setTimeout(() => {
            objectStore = db.transaction(store.CREDENTIALS, "readonly").objectStore(store.CREDENTIALS);
        }, 0);
        taskTimers.setTimeout(() => {
            try {
                objectStore.count();
                done("active");
            } catch (error) {
                done(error.name);
            }
        }, 0);
    });
    equal("a request from the next timer's callback meets an inactive transaction", seen, "TransactionInactiveError");
    db.close();
});

// 19. review round 4 (nit): an operation's closing message is written only while its connection is still the page's.
// Another tab deletes everything while this tab's own "Delete everything" (or "Delete") is finishing; that tab's
// message is the newer news, and the older confirmation must not be written over it
await section("19. a closing message never overwrites another tab's newer one", async () => {
    const DELETING = "Another wallet tab is deleting everything";
    const after = (history, message) => history.slice(history.findIndex((entry) => entry.startsWith(DELETING)) + 1)
        .filter((entry) => entry.startsWith(message));

    // "Delete everything": its list read after reopening is held while the other tab's delete begins
    const fake = new FakeIndexedDB();
    await seedRecords(fake, 2);
    const wallet = openWallet(fake);
    check("the wallet page's scripts ran", wallet.scriptError === null, wallet.scriptError && String(wallet.scriptError.stack));
    await settle();
    const history = statusHistory(wallet);
    const reopenList = fake.hold("getAll", "credentials");
    const pressed = wallet.el("deleteAll").fire("click");
    await reopenList.reached;
    storeOn(fake).deleteEverything();
    const told = await waitFor(() => history.some((entry) => entry.startsWith(DELETING)));
    check("probe: the other tab's delete reached this tab while its own was finishing", told, JSON.stringify(history));
    reopenList.release();
    await pressed;
    await waitFor(() => wallet.el("storageStatus").textContent.startsWith("Another wallet tab deleted everything"));
    equal("this tab's \"was deleted\" is never written after the other tab's message", after(history,
        "Everything kept in this browser was deleted"), []);
    check("the status is the other tab's outcome", wallet.el("storageStatus").textContent.startsWith("Another wallet tab deleted everything"),
        JSON.stringify(history));

    // "Delete": its delete request is held while the other tab's delete begins
    const single = new FakeIndexedDB();
    await seedRecords(single, 2);
    const one = openWallet(single);
    await settle();
    const oneHistory = statusHistory(one);
    await listButtons(one)[0].fire("click");
    const removal = single.hold("delete", "credentials");
    const deleting = one.el("delete").fire("click");
    await removal.reached;
    storeOn(single).deleteEverything();
    const heard = await waitFor(() => oneHistory.some((entry) => entry.startsWith(DELETING)));
    check("probe: the other tab's delete reached this tab while its Delete was finishing", heard, JSON.stringify(oneHistory));
    removal.release();
    await deleting;
    await waitFor(() => one.el("storageStatus").textContent.startsWith("Another wallet tab deleted everything"));
    equal("this tab's \"Deleted …\" is never written after the other tab's message", after(oneHistory, "Deleted "), []);
    check("the status is the other tab's outcome", one.el("storageStatus").textContent.startsWith("Another wallet tab deleted everything"),
        JSON.stringify(oneHistory));
});

/* ---------------------------------------------------------------- presentation (P5-03b, plan 4.7 and 4.14) */

/**
 * The bowl of `mdoc.js`'s presentation half, held to the standards' own numbers. Everything a check needs is written
 * here a second time, in the harness's own encoder, so a defect in `Cbor.encode`, `Mdoc.oid4vpSessionTranscript` or
 * `Mdoc.deviceResponse` cannot hide behind itself: the OpenID4VP 1.0 B.2.6.1 transcript, the ISO/IEC 18013-5 9.1.3.4
 * `DeviceAuthenticationBytes`, the RFC 9052 4.4 `Sig_structure`, and the raw-to-DER conversion node:crypto needs to
 * verify the device signature. The samples written here (`$WALLET_SAMPLES_DIR`, default `target/wallet-samples/`) are
 * what `docs/design/tools/wallet-probe/probe.mjs` (`@owf/mdoc`) and `certify-conformance-mdoc`'s
 * `WalletPresentationConformanceTest` (Multipaz) read, so the two libraries Certify does not maintain verify every
 * DeviceResponse the page can produce (non-negotiable 2).
 */
const CLOCK = readFileSync(resolve(FIXTURES, "clock.txt"), "utf8").trim();
const IACA_PEM = readFileSync(resolve(FIXTURES, "iaca.pem"), "utf8");
/** The IACA's DER, from the PEM the probe and Multipaz anchor to. */
const IACA_DER = new Uint8Array(Buffer.from(IACA_PEM.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""), "base64"));
/** The RFC 7638 thumbprint of the JWK in the VP B.2.6.1 vectors (plan section 1.1), 32 bytes. */
const EXAMPLE_THUMBPRINT = new Uint8Array(Buffer.from("4283ec927ae0f208daaa2d026a814f2b22dca52cf85ffa8f3f8626c6bd669047", "hex"));
/** Certify's own fixture, kept the way the page keeps it: a non-extractable key and the bytes as received. */
const CERTIFY_PRIVATE_KEY = await webcrypto.subtle.importKey("jwk", CERTIFY_HOLDER,
    { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
const CERTIFY_RECORD = { docType: DOC_TYPE, issuerSigned: CERTIFY_ISSUER_SIGNED, privateKey: CERTIFY_PRIVATE_KEY,
    publicJwk: CERTIFY_PUBLIC_JWK };
/** The verifier's inputs for the transcripts below: what a request object's client_id, nonce and response_uri are. */
const REQUEST = { clientId: "x509_san_dns:verifier.example", nonce: "n-0S6_WzA2Mj",
    responseUri: "https://verifier.example/response" };
/** The elements plan 4.7's example query asks for, in the order the demo mDL keeps them. */
const SHOWN = ["family_name", "birth_date", "portrait", "age_over_18"].map((identifier) => [MDL_NAMESPACE, identifier]);
/**
 * The verifier's response-encryption JWK the encrypted-response transcripts below thumbprint: the OpenID4VP 1.0
 * Appendix B.2.6.1 example P-256 key, so its RFC 7638 thumbprint is the appendix's own 4283ec92…669047.
 */
const RESPONSE_KEY_JWK = { crv: "P-256", kty: "EC", x: "DxiH5Q4Yx3UrukE2lWCErq8N8bqC9CHLLrAwLz5BmE0",
    y: "XtLM4-3h5o3HUH0MHVJV0kyq0iBlrBwlh8qEDMZ4-Pc" };
/**
 * That JWK's real RFC 7638 thumbprint: SHA-256 over the required members only, in lexicographic order
 * (`{"crv","kty","x","y"}`), base64url-encoded by `transcriptRecord` - not a hash of a stand-in string.
 */
const RESPONSE_KEY_THUMBPRINT = hash("sha256", Buffer.from(JSON.stringify(RESPONSE_KEY_JWK)));
const SAMPLES = process.env.WALLET_SAMPLES_DIR === undefined ? resolve(REPO, "target/wallet-samples")
    : resolve(process.env.WALLET_SAMPLES_DIR);

/** A CBOR array of already-encoded items, written here rather than by `Cbor.encode`. */
const encodedArray = (items) => cat(head(4, items.length), ...items);

/** OpenID4VP 1.0 Appendix B.2.6.1, written from the text: [null, null, ["OpenID4VPHandover", SHA-256(info)]]. */
function transcriptOf({ clientId, nonce, responseUri, thumbprint = null }) {
    const info = encodedArray([tstr(clientId), tstr(nonce), thumbprint === null ? Uint8Array.of(0xf6) : bstr(thumbprint),
        tstr(responseUri)]);
    const handover = encodedArray([tstr("OpenID4VPHandover"), bstr(hash("sha256", info))]);
    return encodedArray([Uint8Array.of(0xf6), Uint8Array.of(0xf6), handover]);
}

/** ISO/IEC 18013-5 9.1.3.4: #6.24(bstr .cbor ["DeviceAuthentication", SessionTranscript, docType, d8 18 41 a0]). */
function deviceAuthenticationOf(transcript, docType) {
    return cat(Uint8Array.of(0xd8, 0x18), bstr(encodedArray([tstr("DeviceAuthentication"), transcript, tstr(docType),
        Uint8Array.of(0xd8, 0x18, 0x41, 0xa0)])));
}

/** RFC 9052 4.4: ["Signature1", protected, external_aad h'', payload], the payload detached in the COSE_Sign1. */
const sigStructureOf = (protectedHeader, authentication) => encodedArray([tstr("Signature1"),
    bstr(protectedHeader), Uint8Array.of(0x40), bstr(authentication)]);

/** A COSE ES256 signature's raw r || s as the DER ECDSA-Sig-Value node:crypto verifies (RFC 9053 2.1, X.690 3.3). */
function derOf(signature) {
    const integer = (bytes) => {
        let at = 0;
        while (at < bytes.length - 1 && bytes[at] === 0) at += 1;
        const value = bytes.subarray(at);
        return value[0] & 0x80 ? cat(Uint8Array.of(0), value) : value;
    };
    const r = integer(signature.subarray(0, 32));
    const s = integer(signature.subarray(32));
    return cat(Uint8Array.of(0x30, 4 + r.length + s.length, 0x02, r.length), r, Uint8Array.of(0x02, s.length), s);
}

const firstDocument = (response) => Cbor.decodeTyped(response).get("documents")[0];
const deviceSignatureOf = (response) => firstDocument(response).get("deviceSigned").get("deviceAuth")
    .get("deviceSignature");
/** The ranges of a produced DeviceResponse, so a slice is read from the bytes and not from a decoded value. */
const responseSpans = (response) => Cbor.spans(response, 6);
const sliceAt = (response, path) => {
    const range = responseSpans(response).ranges.find((entry) => JSON.stringify(entry.path) === JSON.stringify(path));
    return range === undefined ? null : response.subarray(range.start, range.end);
};

/** Whether the device signature verifies over `transcript`, built here rather than by mdoc.js. */
function verifiesDeviceSignature(response, { transcript, docType = DOC_TYPE, jwk = CERTIFY_PUBLIC_JWK } = {}) {
    const signature = deviceSignatureOf(response);
    return verify("sha256", sigStructureOf(signature[0], deviceAuthenticationOf(transcript, docType)),
        { key: createPublicKey({ key: { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y }, format: "jwk" }),
            dsaEncoding: "der" },
        derOf(signature[3]));
}

/** One recorded sample: the bytes, what the wallet signed over, and what an independent verifier must do with them. */
function writeSample(name, response, { transcript, expected }) {
    const directory = resolve(SAMPLES, name);
    mkdirSync(directory, { recursive: true });
    writeFileSync(resolve(directory, "device-response.cbor"), Buffer.from(response));
    writeFileSync(resolve(directory, "transcript.json"), JSON.stringify(transcript, null, 2) + "\n");
    writeFileSync(resolve(directory, "expected.json"), JSON.stringify(expected, null, 2) + "\n");
    writeFileSync(resolve(directory, "iaca.pem"), IACA_PEM);
}

/** The `transcript.json` shape: the handover's four inputs, the thumbprint as base64url or null. */
const transcriptRecord = ({ clientId, nonce, responseUri, thumbprint = null }) => ({ clientId, nonce,
    jwkThumbprint: thumbprint === null ? null : b64url(thumbprint), responseUri });

/** The `expected.json` shape: the verifier's own inputs, what to expect, and what must come back. */
function expectation({ expect = "accepted", rejectedBy, verifier, docType = DOC_TYPE, elements = [], alg = -7 }) {
    return { expect, rejectedBy: rejectedBy === undefined ? null : rejectedBy, verifier,
        docType, elements, alg, now: CLOCK, iacaSha256: createHash("sha256").update(IACA_DER).digest("hex") };
}

// 20. the OpenID4VP 1.0 SessionTranscript reproduces the appendix's own vectors
await section("20. the OpenID4VP 1.0 SessionTranscript (VP B.2.6.1)", async () => {
    const clientId = "x509_san_dns:example.com";
    const nonce = "exc7gBkxjx1rdc9udRrveKvSsJIq80avlXeLHhGwqtA";
    const responseUri = "https://example.com/response";
    equal("the example JWK's RFC 7638 thumbprint is the one the appendix prints", hex(EXAMPLE_THUMBPRINT),
        "4283ec927ae0f208daaa2d026a814f2b22dca52cf85ffa8f3f8626c6bd669047");
    equal("the same JWK's thumbprint, computed from its {\"crv\",\"kty\",\"x\",\"y\"} members, is that thumbprint",
        hex(RESPONSE_KEY_THUMBPRINT), hex(EXAMPLE_THUMBPRINT));
    equal("OpenID4VPHandoverInfo is CBOR([client_id, nonce, jwkThumbprint, response_uri])", hex(encodedArray([tstr(clientId),
        tstr(nonce), bstr(EXAMPLE_THUMBPRINT), tstr(responseUri)])),
        "847818783530395f73616e5f646e733a6578616d706c652e636f6d782b6578633767426b786a7831726463397564527276654b"
        + "7653734a4971383061766c58654c4868477771744158204283ec927ae0f208daaa2d026a814f2b22dca52cf85ffa8f3f8626c6bd"
        + "669047781c68747470733a2f2f6578616d706c652e636f6d2f726573706f6e7365");
    equal("SHA-256(OpenID4VPHandoverInfo) is the appendix's 048bc053…aad38ac",
        hex(hash("sha256", encodedArray([tstr(clientId), tstr(nonce), bstr(EXAMPLE_THUMBPRINT), tstr(responseUri)]))),
        "048bc053c00442af9b8eed494cefdd9d95240d254b046b11b68013722aad38ac");
    equal("the handover is [\"OpenID4VPHandover\", h'…']", hex(encodedArray([tstr("OpenID4VPHandover"),
        bstr(hash("sha256", encodedArray([tstr(clientId), tstr(nonce), bstr(EXAMPLE_THUMBPRINT), tstr(responseUri)])))])),
        "82714f70656e494434565048616e646f7665725820048bc053c00442af9b8eed494cefdd9d95240d254b046b11b68013722aad38ac");
    equal("the SessionTranscript is the appendix's 83f6f6 82 714f70656e…5820 048bc053…aad38ac",
        hex(transcriptOf({ clientId, nonce, responseUri, thumbprint: EXAMPLE_THUMBPRINT })),
        "83f6f682714f70656e494434565048616e646f7665725820048bc053c00442af9b8eed494cefdd9d95240d254b046b11b68013722aad38ac");
    equal("Mdoc.oid4vpSessionTranscript reproduces the appendix byte for byte", hex(await Mdoc.oid4vpSessionTranscript(
        { clientId, nonce, responseUri, jwkThumbprint: EXAMPLE_THUMBPRINT })),
        "83f6f682714f70656e494434565048616e646f7665725820048bc053c00442af9b8eed494cefdd9d95240d254b046b11b68013722aad38ac");

    // without a thumbprint the third element is null: the plaintext direct_post form
    const plain = await Mdoc.oid4vpSessionTranscript({ clientId, nonce, responseUri });
    equal("without a thumbprint the transcript is the null form", hex(plain), hex(transcriptOf({ clientId, nonce, responseUri })));
    equal("DeviceEngagementBytes and EReaderKeyBytes are null (B.2.6.1)", hex(plain).slice(0, 6), "83f6f6");
    check("the two forms differ", hex(plain) !== hex(await Mdoc.oid4vpSessionTranscript({ clientId, nonce, responseUri,
        jwkThumbprint: EXAMPLE_THUMBPRINT })));
    const third = Cbor.decodeTyped(plain);
    equal("the handover names itself", third[2][0], "OpenID4VPHandover");
    equal("and carries a 32-byte hash", third[2][1].length, 32);
    equal("a null thumbprint is the CBOR null (0xf6), never an empty byte string", hex(Cbor.encode(new Map([[1, null]]))),
        "a101f6");
    equal("and the handover's hash is SHA-256 over the null form's info",
        hex(Cbor.decodeTyped(plain)[2][1]), hex(hash("sha256", encodedArray([tstr(clientId), tstr(nonce),
            Uint8Array.of(0xf6), tstr(responseUri)]))));

    // the appendix's own warning: every input is in the hash, so each one changes the transcript
    const inputs = [["clientId", { ...REQUEST, clientId: "x509_san_dns:other.example" }],
        ["nonce", { ...REQUEST, nonce: "another-nonce" }], ["responseUri", { ...REQUEST, responseUri: "https://verifier.example/other" }],
        ["thumbprint", { ...REQUEST, jwkThumbprint: EXAMPLE_THUMBPRINT }]];
    for (const [label, options] of inputs) {
        check(`a different ${label} is a different transcript`, hex(await Mdoc.oid4vpSessionTranscript(options))
            !== hex(await Mdoc.oid4vpSessionTranscript(REQUEST)));
    }
    for (const [label, options, pattern] of [
        ["no client_id", { nonce: "n", responseUri: "https://verifier.example/response" }, /client_id/],
        ["no nonce", { clientId: "x509_san_dns:verifier.example", responseUri: "https://v.example/r" }, /nonce/],
        ["no response_uri", { clientId: "x509_san_dns:verifier.example", nonce: "n" }, /response_uri/],
        ["a 16-byte thumbprint", { ...REQUEST, jwkThumbprint: new Uint8Array(16) }, /32-byte/],
        ["a thumbprint that is not bytes", { ...REQUEST, jwkThumbprint: "4283ec92" }, /32-byte/],
    ]) {
        await refusedAsync(`a transcript with ${label}`, () => Mdoc.oid4vpSessionTranscript(options), pattern);
    }
});

// 21. the DeviceResponse carries the issued bytes and signs the transcript (ISO/IEC 18013-5 8.3.2.1.2.2, 9.1.3)
const TRANSCRIPT = await Mdoc.oid4vpSessionTranscript(REQUEST);
const RESPONSE = (await Mdoc.deviceResponse(CERTIFY_RECORD, SHOWN, TRANSCRIPT, { alg: -7 })).bytes;
const KEPT = Mdoc.readIssuerSigned(CERTIFY_ISSUER_SIGNED);

await section("21. the DeviceResponse (ISO/IEC 18013-5 8.3.2.1.2.2)", async () => {
    const built = await Mdoc.deviceResponse(CERTIFY_RECORD, SHOWN, TRANSCRIPT, { alg: -7 });
    const document = firstDocument(built.bytes);
    const decoded = Cbor.decodeTyped(built.bytes);
    equal("version is \"1.0\"", decoded.get("version"), "1.0");
    equal("status is 0 (OK)", decoded.get("status"), 0);
    equal("one document", decoded.get("documents").length, 1);
    equal("the docType is the one the issuer signed in the MSO", document.get("docType"), KEPT.issuerAuth.mso.get("docType"));
    equal("the disclosed set is the chosen set, in the credential's order", built.disclosed, SHOWN);
    equal("and is reported by the builder", built.disclosed, SHOWN);

    // every disclosed IssuerSignedItemBytes is the kept slice, byte for byte, and still hashes to the MSO's valueDigest
    const nameSpaces = document.get("issuerSigned").get("nameSpaces");
    equal("one namespace", [...nameSpaces.keys()], [MDL_NAMESPACE]);
    const carried = nameSpaces.get(MDL_NAMESPACE);
    equal("four items are carried", carried.length, SHOWN.length);
    for (const [index, [namespace, identifier]] of SHOWN.entries()) {
        const kept = KEPT.nameSpaces.get(namespace).find((item) => item.elementIdentifier === identifier);
        const slice = sliceAt(built.bytes, ["documents", 0, "issuerSigned", "nameSpaces", namespace, index]);
        check(`${identifier}: the DeviceResponse carries the kept IssuerSignedItemBytes byte for byte`,
            slice !== null && sameBytes(slice, kept.raw), slice === null ? "no slice" : hex(slice).slice(0, 40));
        const shownItem = Cbor.decodeTyped(Cbor.decodeTyped(Cbor.tagged(slice).content));
        const keptItem = Cbor.decodeTyped(Cbor.decodeTyped(Cbor.tagged(kept.raw).content));
        equal(`${identifier}: and its digestID and random are the issuer's`,
            [shownItem.get("digestID"), hex(shownItem.get("random"))], [kept.digestID, hex(keptItem.get("random"))]);
        equal(`${identifier}: it hashes to the MSO's valueDigest over the carried bytes`,
            hex(hash("sha256", slice)), hex(KEPT.issuerAuth.mso.get("valueDigests").get(namespace).get(kept.digestID)));
    }
    const issuerAuth = sliceAt(built.bytes, ["documents", 0, "issuerSigned", "issuerAuth"]);
    check("issuerAuth is the kept IssuerAuth byte for byte", issuerAuth !== null && sameBytes(issuerAuth, KEPT.issuerAuth.raw),
        issuerAuth === null ? "no slice" : hex(issuerAuth).slice(0, 40));
    equal("the IssuerAuth still carries one DSC", KEPT.issuerAuth.x5chain.length, 1);

    // the device side: no device-signed element, so DeviceNameSpacesBytes is exactly #6.24(bstr .cbor {})
    equal("deviceSigned.nameSpaces is exactly d8 18 41 a0", hex(sliceAt(built.bytes,
        ["documents", 0, "deviceSigned", "nameSpaces"])), "d81841a0");
    const signature = deviceSignatureOf(built.bytes);
    equal("the deviceSignature is an untagged COSE_Sign1 with a detached payload", [signature.length, signature[2]], [4, null]);
    equal("its protected header is {1: -7}: a1 01 26", hex(signature[0]), "a10126");
    equal("its unprotected header is empty", signature[1].size, 0);
    equal("an ES256 signature is 64 bytes of r || s (RFC 9053 2.1)", signature[3].length, 64);
    check("the device signature verifies over DeviceAuthenticationBytes built by this harness", verifiesDeviceSignature(
        built.bytes, { transcript: TRANSCRIPT }), hex(signature[3]));

    // nothing of the eleven elements that were not chosen is anywhere in the bytes (plan 4.7, 4.14)
    const responseHex = hex(built.bytes);
    const absent = KEPT.nameSpaces.get(MDL_NAMESPACE).filter((item) => !SHOWN.some(([, identifier]) => identifier === item.elementIdentifier));
    equal("eleven elements are not disclosed", absent.length, 11);
    let leaks = 0;
    let searched = 0;
    for (const item of absent) {
        const embedded = Cbor.decodeTyped(Cbor.tagged(item.raw).content);
        const itemHex = hex(item.raw);
        const randomHex = hex(Cbor.decodeTyped(embedded).get("random"));
        const identifierHex = hex(Buffer.from(item.elementIdentifier, "utf8"));
        for (const probe of [itemHex, randomHex, identifierHex]) {
            searched += 1;
            if (responseHex.includes(probe)) {
                leaks += 1;
                check(`${item.elementIdentifier}: absent from the response`, false, probe.slice(0, 40));
            }
        }
        // the encoded value, when it is long enough to be unambiguous (`sex` is one byte, and occurs everywhere)
        const valueRange = Cbor.spans(embedded, 1).ranges.find((range) => JSON.stringify(range.path) === "[\"elementValue\"]");
        const valueHex = valueRange === undefined ? "" : hex(embedded.subarray(valueRange.start, valueRange.end));
        if (valueHex.length >= 16) {
            searched += 1;
            if (responseHex.includes(valueHex)) {
                leaks += 1;
                check(`${item.elementIdentifier}: its value is absent from the response`, false, valueHex);
            }
        }
    }
    equal(`no absent element has its item, random, identifier or value in the response (${searched} probes)`, leaks, 0);
    check("the probe really searched", searched >= 33);

    // a DeviceResponse for another docType is refused before anything is built (plan 4.7; P5-03b negative tests)
    await refusedAsync("a docType other than the kept one", () => Mdoc.deviceResponse(CERTIFY_RECORD, SHOWN, TRANSCRIPT,
        { docType: PID_DOCTYPE }), /cannot be built/);
    await refusedAsync("a record whose docType is not its MSO's", () => Mdoc.deviceResponse(
        { ...CERTIFY_RECORD, docType: PID_DOCTYPE }, SHOWN, TRANSCRIPT, {}), /carries the docType the issuer signed/);
    await refusedAsync("an element the credential does not carry", () => Mdoc.deviceResponse(CERTIFY_RECORD,
        [[MDL_NAMESPACE, "eye_colour"]], TRANSCRIPT, {}), /no "org\.iso\.18013\.5\.1"\/"eye_colour" element/);
    await refusedAsync("a namespace the credential does not carry", () => Mdoc.deviceResponse(CERTIFY_RECORD,
        [["eu.europa.ec.eudi.pid.1", "family_name"]], TRANSCRIPT, {}), /no "eu\.europa\.ec\.eudi\.pid\.1"/);
    await refusedAsync("a chosen element that is not a pair", () => Mdoc.deviceResponse(CERTIFY_RECORD,
        [MDL_NAMESPACE], TRANSCRIPT, {}), /pair/);
    await refusedAsync("an algorithm the page does not sign with", () => Mdoc.deviceResponse(CERTIFY_RECORD, SHOWN,
        TRANSCRIPT, { alg: -35 }), /-7 \(ES256\) or -9/);
    await refusedAsync("a record with no key", () => Mdoc.deviceResponse({ ...CERTIFY_RECORD, privateKey: null }, SHOWN,
        TRANSCRIPT, {}), /no signing key/);
    await refusedAsync("a transcript that is not one CBOR item", () => Mdoc.deviceResponse(CERTIFY_RECORD, SHOWN,
        new Uint8Array([0x01, 0x02]), {}), /CBOR/);

    // a query without claims presents the IssuerAuth and no nameSpaces at all (ISO/IEC 18013-5: {
    // "nameSpaces": {ns: [+ IssuerSignedItemBytes]}, so an empty namespace is not a valid encoding)
    const bare = await Mdoc.deviceResponse(CERTIFY_RECORD, [], TRANSCRIPT, {});
    equal("with nothing chosen no nameSpaces key is written", firstDocument(bare.bytes).get("issuerSigned").has("nameSpaces"), false);
    equal("the device signature is still there", deviceSignatureOf(bare.bytes).length, 4);
    check("and it still verifies", verifiesDeviceSignature(bare.bytes, { transcript: TRANSCRIPT }));
});

// 21b. the namespace order the issuer wrote, and two pairs an old-style key would read alike (plan 4.7)
/** `CERTIFY_RECORD`'s shape for a credential built here: its own key, so the page will sign with it. */
const recordOf = (built) => ({ docType: DOC_TYPE, issuerSigned: built.bytes, privateKey: CERTIFY_PRIVATE_KEY,
    publicJwk: CERTIFY_PUBLIC_JWK });
/**
 * Namespaces named `"10"` and `"2"`, in that order: an object's own keys put `"2"` first, and the page writes back the
 * order it read. `elements` is a `Map` here because no plain object can express this order.
 */
const ORDERED_NAMESPACES = buildIssuerSigned({ docType: DOC_TYPE, holder: CERTIFY_PUBLIC_JWK, elements: new Map([
    ["10", { family_name: "Ipsum" }],
    ["2", { family_name: "Ipsum" }]]) });
/**
 * `("a\u0000b", "c")` and `("a", "b\u0000c")`: both read `a\u0000b\u0000c` to a `namespace + "\u0000" +
 * identifier` key, which is what a chosen pair must not be matched by.
 */
const COLLIDING_PAIRS = buildIssuerSigned({ docType: DOC_TYPE, holder: CERTIFY_PUBLIC_JWK, elements: new Map([
    ["a\u0000b", { c: "chosen" }],
    ["a", { "b\u0000c": "other" }]]) });

await section("21b. the issuer's namespace order, and a pair an old-style key would confuse", async () => {
    equal("the credential's own nameSpaces are \"10\" then \"2\", as written",
        [...Mdoc.readIssuerSigned(ORDERED_NAMESPACES.bytes).nameSpaces.keys()], ["10", "2"]);
    const ordered = await Mdoc.deviceResponse(recordOf(ORDERED_NAMESPACES), [["10", "family_name"],
        ["2", "family_name"]], TRANSCRIPT, {});
    equal("the DeviceResponse writes them in the issuer's order, \"10\" then \"2\"",
        [...firstDocument(ordered.bytes).get("issuerSigned").get("nameSpaces").keys()], ["10", "2"]);
    equal("and discloses the two items in that order", ordered.disclosed,
        [["10", "family_name"], ["2", "family_name"]]);
    check("the ordered response's device signature still verifies", verifiesDeviceSignature(ordered.bytes,
        { transcript: TRANSCRIPT }));

    const chosenItem = COLLIDING_PAIRS.items.get("a\u0000b")[0];
    const otherItem = COLLIDING_PAIRS.items.get("a")[0];
    const chosenBytes = COLLIDING_PAIRS.bytes.subarray(chosenItem.start, chosenItem.end);
    const otherBytes = COLLIDING_PAIRS.bytes.subarray(otherItem.start, otherItem.end);
    check("the two elements are different IssuerSignedItemBytes", sameBytes(chosenBytes, otherBytes) === false,
        hex(chosenBytes).slice(0, 40));
    const firstPair = await Mdoc.deviceResponse(recordOf(COLLIDING_PAIRS), [["a\u0000b", "c"]], TRANSCRIPT, {});
    equal("choosing (\"a\\u0000b\", \"c\") discloses exactly that pair", firstPair.disclosed, [["a\u0000b", "c"]]);
    equal("and the response carries exactly its namespace", [...firstDocument(firstPair.bytes).get("issuerSigned")
        .get("nameSpaces").keys()], ["a\u0000b"]);
    check("the pair that joins alike is not in the response", hex(firstPair.bytes).includes(hex(otherBytes)) === false,
        hex(otherBytes).slice(0, 40));
    const secondPair = await Mdoc.deviceResponse(recordOf(COLLIDING_PAIRS), [["a", "b\u0000c"]], TRANSCRIPT, {});
    equal("choosing (\"a\", \"b\\u0000c\") discloses exactly that pair", secondPair.disclosed, [["a", "b\u0000c"]]);
    check("and the other pair is not in the response", hex(secondPair.bytes).includes(hex(chosenBytes)) === false,
        hex(chosenBytes).slice(0, 40));
});

// 22. the algorithm label follows the verifier's deviceauth_alg_values (plan 4.7; HAIP 1.0 section 7)
const RESPONSE_ALG9 = (await Mdoc.deviceResponse(CERTIFY_RECORD, [SHOWN[0], SHOWN[3]], TRANSCRIPT, { alg: -9 })).bytes;
const HOLDER_B_KEY = await webcrypto.subtle.importKey("jwk", HOLDER_B_PRIVATE,
    { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
/**
 * Plan 4.14's "a key from another credential": `mdl-a`'s record holding another holder's private key. The page now
 * refuses to sign with it (the signature it makes does not verify under the record's own public key), so the bytes a
 * verifier must reject are built here: the page's response with the same `Sig_structure` signed by `HOLDER_B` instead.
 */
function reSignedByAnotherKey(response, privateJwk) {
    const signature = deviceSignatureOf(response);
    const raw = sign("sha256", sigStructureOf(signature[0], deviceAuthenticationOf(TRANSCRIPT, DOC_TYPE)),
        { key: createPrivateKey({ key: privateJwk, format: "jwk" }), dsaEncoding: "ieee-p1363" });
    const range = responseSpans(response).ranges.find((entry) => JSON.stringify(entry.path)
        === JSON.stringify(["documents", 0, "deviceSigned", "deviceAuth", "deviceSignature", 3]));
    // the same-width replacement keeps every other byte of the response where it was
    if (raw.length !== 64 || range === undefined || range.end - range.start !== 66) {
        throw new Error(`cannot replace the device signature: ${raw.length} bytes, range ${JSON.stringify(range)}`);
    }
    return cat(response.subarray(0, range.start), bstr(raw), response.subarray(range.end));
}
const OTHER_KEY_RESPONSE = reSignedByAnotherKey(RESPONSE, HOLDER_B_PRIVATE);
await section("22. {alg: -9} writes the ESP256 label and still signs the same payload", async () => {
    const signature = deviceSignatureOf(RESPONSE_ALG9);
    equal("the protected header is {1: -9}: a1 01 28", hex(signature[0]), "a10128");
    const signature7 = deviceSignatureOf(RESPONSE);
    equal("the payload is detached in both", [signature7[2], signature[2]], [null, null]);
    check("the -9 response verifies with this harness's own Sig_structure", verifiesDeviceSignature(RESPONSE_ALG9,
        { transcript: TRANSCRIPT }));
    equal("the algorithm is reported by the builder", (await Mdoc.deviceResponse(CERTIFY_RECORD, [SHOWN[0]], TRANSCRIPT,
        { alg: -9 })).alg, -9);
});

// 23. a key from another credential, and the device signature over a transcript that is not the verifier's
await section("23. key refusals and tampered transcripts", async () => {
    // 4.2 check 3 re-run before signing: the record's key must be the MSO's deviceKey
    await refusedAsync("a record kept with another credential's public key", () => Mdoc.deviceResponse(
        { ...CERTIFY_RECORD, publicJwk: HOLDER_B_JWK }, SHOWN, TRANSCRIPT, {}), /issued to another holder/);
    await refusedAsync("a record whose public key mixes another key's x with this key's y", () => Mdoc.deviceResponse(
        { ...CERTIFY_RECORD, publicJwk: { kty: "EC", crv: "P-256", x: HOLDER_B_JWK.x, y: HOLDER_A_JWK.y } }, SHOWN,
        TRANSCRIPT, {}), /issued to another holder/);
    // and a record whose public key is its own but whose private key belongs to another credential: the deviceKey
    // check passes, so only verifying the signature the page just made can catch it (plan 4.7)
    await refusedAsync("a record holding another credential's private key", () => Mdoc.deviceResponse(
        { ...CERTIFY_RECORD, privateKey: HOLDER_B_KEY }, SHOWN, TRANSCRIPT, {}), /does not verify with the record's own public key/);
    await refusedAsync("a record whose public key claims another curve", () => Mdoc.deviceResponse(
        { ...CERTIFY_RECORD, publicJwk: { ...CERTIFY_PUBLIC_JWK, crv: "P-384" } }, SHOWN, TRANSCRIPT, {}),
        /not an EC P-256 key/);

    check("a device signature from another key does not verify", verifiesDeviceSignature(OTHER_KEY_RESPONSE,
        { transcript: TRANSCRIPT }) === false);
    const signatureRange = responseSpans(RESPONSE).ranges.find((entry) => JSON.stringify(entry.path)
        === JSON.stringify(["documents", 0, "deviceSigned", "deviceAuth", "deviceSignature", 3]));
    check("the other-key sample is the page's own response with only the device signature replaced",
        OTHER_KEY_RESPONSE.length === RESPONSE.length
        && sameBytes(OTHER_KEY_RESPONSE.subarray(0, signatureRange.start), RESPONSE.subarray(0, signatureRange.start))
        && sameBytes(OTHER_KEY_RESPONSE.subarray(signatureRange.end), RESPONSE.subarray(signatureRange.end))
        && !sameBytes(OTHER_KEY_RESPONSE.subarray(signatureRange.start, signatureRange.end),
            RESPONSE.subarray(signatureRange.start, signatureRange.end)));

    // the transcript the verifier computes: each of its inputs is covered by the signature (VP B.2.6.1)
    for (const [label, verifier] of [["client_id", { ...REQUEST, clientId: "x509_san_dns:other.example" }],
        ["nonce", { ...REQUEST, nonce: "another-nonce" }], ["response_uri", { ...REQUEST, responseUri: "https://verifier.example/other" }],
        ["thumbprint", { ...REQUEST, jwkThumbprint: RESPONSE_KEY_THUMBPRINT }]]) {
        const wrong = await Mdoc.oid4vpSessionTranscript(verifier);
        check(`a device signature over a transcript with another ${label} does not verify`,
            verifiesDeviceSignature(RESPONSE, { transcript: wrong }) === false);
    }
    check("nor over another docType", verifiesDeviceSignature(RESPONSE, { transcript: TRANSCRIPT, docType: PID_DOCTYPE }) === false);
});

// 24. the recorded samples the two independent verifiers read (plan 4.14): @owf/mdoc and Multipaz
await section("24. the samples for the independent verifiers", async () => {
    rmSync(SAMPLES, { recursive: true, force: true });
    const thumbprintTranscript = await Mdoc.oid4vpSessionTranscript({ ...REQUEST, jwkThumbprint: RESPONSE_KEY_THUMBPRINT });
    const encrypted = (await Mdoc.deviceResponse(CERTIFY_RECORD, [SHOWN[0], SHOWN[2]], thumbprintTranscript, {})).bytes;
    const alg9 = (await Mdoc.deviceResponse(CERTIFY_RECORD, [SHOWN[0], SHOWN[3]], TRANSCRIPT, { alg: -9 })).bytes;
    const none = (await Mdoc.deviceResponse(CERTIFY_RECORD, [], TRANSCRIPT, {})).bytes;

    // positives: a verifier with these inputs must accept them and read exactly these elements
    writeSample("mdl-a-disclosed", RESPONSE, { transcript: transcriptRecord(REQUEST),
        expected: expectation({ verifier: transcriptRecord(REQUEST), elements: SHOWN }) });
    writeSample("mdl-a-thumbprint", encrypted, {
        transcript: transcriptRecord({ ...REQUEST, thumbprint: RESPONSE_KEY_THUMBPRINT }),
        expected: expectation({ verifier: transcriptRecord({ ...REQUEST, thumbprint: RESPONSE_KEY_THUMBPRINT }),
            elements: [SHOWN[0], SHOWN[2]] }) });
    writeSample("mdl-a-alg9", alg9, { transcript: transcriptRecord(REQUEST),
        expected: expectation({ verifier: transcriptRecord(REQUEST), elements: [SHOWN[0], SHOWN[3]], alg: -9 }) });
    writeSample("mdl-a-no-claims", none, { transcript: transcriptRecord(REQUEST),
        expected: expectation({ verifier: transcriptRecord(REQUEST), elements: [] }) });

    // negatives: the response was signed over something the verifier does not have, or by the wrong key
    for (const [name, verifier, rejectedBy] of [
        ["mdl-a-wrong-client-id", { ...REQUEST, clientId: "x509_san_dns:other.example" }, "deviceSignature"],
        ["mdl-a-wrong-nonce", { ...REQUEST, nonce: "another-nonce" }, "deviceSignature"],
        ["mdl-a-wrong-response-uri", { ...REQUEST, responseUri: "https://verifier.example/other" }, "deviceSignature"],
        ["mdl-a-wrong-thumbprint", { ...REQUEST, jwkThumbprint: RESPONSE_KEY_THUMBPRINT }, "deviceSignature"],
    ]) {
        const wrong = await Mdoc.oid4vpSessionTranscript(verifier);
        const bytes = (await Mdoc.deviceResponse(CERTIFY_RECORD, [SHOWN[0]], wrong, {})).bytes;
        check(`${name}: the wallet signed a transcript the verifier does not have`, verifiesDeviceSignature(bytes,
            { transcript: TRANSCRIPT }) === false);
        writeSample(name, bytes, { transcript: transcriptRecord(verifier),
            expected: expectation({ expect: "rejected", rejectedBy, verifier: transcriptRecord(REQUEST), elements: [] }) });
    }

    // one disclosed item re-encoded (same value, another map key order): the digest no longer covers it
    const item = KEPT.nameSpaces.get(MDL_NAMESPACE).find((entry) => entry.elementIdentifier === "family_name");
    const itemBytes = Cbor.decodeTyped(Cbor.tagged(item.raw).content);
    const reordered = new Map([...Cbor.decodeTyped(itemBytes).entries()].reverse());
    equal("the re-encoded item keeps every member", reordered.size, Cbor.decodeTyped(itemBytes).size);
    const reencoded = Cbor.encode(new Cbor.Tagged(24, Cbor.encode(reordered)));
    check("the re-encoded item is a different byte string", sameBytes(reencoded, item.raw) === false);
    const rebuiltSignature = deviceSignatureOf(RESPONSE);
    const rebuiltDocument = new Map([
        ["docType", DOC_TYPE],
        ["issuerSigned", new Map([
            ["nameSpaces", new Map([[MDL_NAMESPACE, [new Cbor.Raw(reencoded)]]])],
            ["issuerAuth", new Cbor.Raw(KEPT.issuerAuth.raw)],
        ])],
        ["deviceSigned", new Map([
            ["nameSpaces", new Cbor.Tagged(24, Cbor.encode(new Map()))],
            ["deviceAuth", new Map([["deviceSignature", [rebuiltSignature[0], new Map(), null, rebuiltSignature[3]]]])],
        ])],
    ]);
    const rebuilt = Cbor.encode(new Map([["version", "1.0"], ["documents", [rebuiltDocument]], ["status", 0]]));
    check("the re-encoded sample keeps a valid device signature (so only the digest can reject it)",
        verifiesDeviceSignature(rebuilt, { transcript: TRANSCRIPT }));
    equal("its item no longer hashes to the MSO's valueDigest",
        hex(hash("sha256", reencoded)) === hex(KEPT.issuerAuth.mso.get("valueDigests").get(MDL_NAMESPACE).get(item.digestID)), false);
    writeSample("mdl-a-reencoded-item", rebuilt, { transcript: transcriptRecord(REQUEST),
        expected: expectation({ expect: "rejected", rejectedBy: "digest", verifier: transcriptRecord(REQUEST), elements: [] }) });

    // a signature made with another credential's key
    writeSample("mdl-a-other-key", OTHER_KEY_RESPONSE, { transcript: transcriptRecord(REQUEST),
        expected: expectation({ expect: "rejected", rejectedBy: "deviceSignature", verifier: transcriptRecord(REQUEST),
            elements: [] }) });

    const directories = readdirSync(SAMPLES).sort();
    equal("every sample is on disk", directories, ["mdl-a-alg9", "mdl-a-disclosed", "mdl-a-no-claims", "mdl-a-other-key",
        "mdl-a-reencoded-item", "mdl-a-thumbprint", "mdl-a-wrong-client-id", "mdl-a-wrong-nonce", "mdl-a-wrong-response-uri",
        "mdl-a-wrong-thumbprint"]);
    for (const name of directories) {
        for (const file of ["device-response.cbor", "transcript.json", "expected.json", "iaca.pem"]) {
            check(`${name}/${file} is written`, existsSync(resolve(SAMPLES, name, file)));
        }
        const expected = JSON.parse(readFileSync(resolve(SAMPLES, name, "expected.json"), "utf8"));
        check(`${name}: names what it expects`, ["accepted", "rejected"].includes(expected.expect));
        check(`${name}: anchors to the fixture IACA`, sameBytes(new Uint8Array(Buffer.from(readFileSync(resolve(SAMPLES, name,
            "iaca.pem"), "utf8").replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""), "base64")), IACA_DER));
        equal(`${name}: carries the clock the fixtures are valid at`, expected.now, CLOCK);
    }
    check("the samples are the page's own bytes, not a fixture", sameBytes(readFileSync(resolve(SAMPLES, "mdl-a-disclosed",
        "device-response.cbor")), RESPONSE));
});

// --------------------------------------------------------------------------------------------- P5-03c sections
//
// Sections 25-32 are P5-03c. On its branch they were 20-27; they moved up by five when the branch was merged with
// P5-03b, whose sections hold 20-24 (20 to 25, 20b-20d to 25b-25d, 21-27 to 26-32), so a P5-03c commit message or
// review thread written before that merge names them by the old numbers.

await section("25. X.509 certificates, signatures and the verifier's chain (P5-03c)", async () => {
    // The serial comes first, because it is the field a reader is most tempted to fold into a JavaScript number
    // (RFC 5280 4.1.2.2 allows 20 octets, and every fixture and both hosted captures carry more than 2^53). Reaching it
    // through a helper keeps a refusal a named check rather than an abandoned section.
    const serialAt = (name) => {
        try {
            const certificate = X509.parse(fixtureDer(name));
            return [certificate.serialBytes.length, certificate.serialNumber];
        } catch (error) {
            return "threw: " + error.message;
        }
    };
    equal("a 20-octet serial is read whole, its top bit and all", serialAt("other"),
        [20, "C0FFEE00C0FFEE00C0FFEE00C0FFEE00C0FFEE00"]);
    equal("the fixture CA's serial is the 20 random octets OpenSSL writes by default", serialAt("ca")[0], 20);
    equal("and the leaf's is 20 too", serialAt("verifier")[0], 20);
    const leaf = X509.parse(fixtureDer("verifier"));
    equal("the leaf's subject is the fixture's", leaf.subject.text, "C=IN, O=Inji Demo Certify, CN=Wallet Fixture Verifier");
    equal("the leaf's issuer is the test CA", leaf.issuer.text, "C=IN, O=Inji Demo Certify, CN=Wallet Fixture Verifier CA");
    equal("the leaf's validity is read as the certificate wrote it",
        [leaf.notBefore.toISOString(), leaf.notAfter.toISOString()],
        ["2026-01-01T00:00:00.000Z", "2036-01-01T00:00:00.000Z"]);
    equal("its dNSName and URI subject alternative names are read (RFC 5280 4.2.1.6)",
        leaf.sans, { dnsNames: ["verifier.example"], uris: ["https://verifier.example/v1/certify/offer/wallet"] });
    equal("it is a version 3 leaf, not a CA, and can only sign",
        [leaf.version, leaf.ca, leaf.keyUsageText], [3, false, "digitalSignature"]);
    check("its serial is read as hex octets, not as a number",
        /^[0-9A-F]+$/.test(leaf.serialNumber) && leaf.serialNumber.length % 2 === 0
            && leaf.serialNumber.length === leaf.serialBytes.length * 2, leaf.serialNumber);
    equal("its key is the P-256 EC key it carries", leaf.publicKey, { kind: "ec", curve: "P-256" });
    equal("its AKI is the CA's SKI (RFC 5280 4.2.1.1)", hex(leaf.aki), hex(X509.parse(fixtureDer("ca")).ski));
    equal("its own SKI is 20 bytes", leaf.ski.length, 20);
    equal("the CA's basic constraints carry cA and pathLen 2",
        [X509.parse(fixtureDer("ca")).ca, X509.parse(fixtureDer("ca")).pathLength], [true, 2]);
    equal("a CA's keyUsage names keyCertSign", X509.parse(fixtureDer("ca")).keyUsage, ["keyCertSign", "cRLSign"]);
    equal("and only the extensions RFC 5280 defines keep it readable as critical", X509.parse(fixtureDer("ca")).unknownCritical, []);
    equal("the intermediate's pathLen is 0", X509.parse(fixtureDer("intermediate")).pathLength, 0);
    equal("the RSA leaf's key is named by its size", X509.parse(fixtureDer("rsa-leaf")).publicKey, { kind: "rsa", bits: 2048 });

    // each certificate's signature with the next one's key (RFC 5280 6.1.3 (a)(1))
    const issuedBy = async (child, parent) => {
        try {
            return await X509.verifyIssuedBy(X509.parse(fixtureDer(child)), X509.parse(fixtureDer(parent)));
        } catch (error) {
            return "threw: " + error.message;
        }
    };
    equal("the CA's signature on the leaf verifies", await issuedBy("verifier", "ca"), true);
    equal("another leaf under the same CA verifies too", await issuedBy("other", "ca"), true);
    equal("the expired leaf's signature is still the CA's (validity is a separate check)", await issuedBy("expired", "ca"), true);
    equal("the other.example leaf did not sign the verifier leaf", await issuedBy("verifier", "other"), false);
    equal("the impostor CA did not sign the leaf", await issuedBy("verifier", "impostor-ca"), false);
    equal("the intermediate is signed by the CA", await issuedBy("intermediate", "ca"), true);
    equal("the leaf under the intermediate is signed by it", await issuedBy("leaf-under-intermediate", "intermediate"), true);
    equal("the CA did not sign that leaf", await issuedBy("leaf-under-intermediate", "ca"), false);
    equal("the RSA chain verifies", await issuedBy("rsa-leaf", "rsa-ca"), true);
    equal("a certificate signed with RSA-PSS and SHA-256 verifies (RFC 4055 section 3.1)",
        await issuedBy("rsa-pss-leaf", "rsa-ca"), true);
    equal("and the PSS AlgorithmIdentifier's parameters are read, not guessed at",
        X509.parse(fixtureDer("rsa-pss-leaf")).signatureAlgorithm, "1.2.840.113549.1.1.10");
    equal("the P-384 chain verifies", await issuedBy("p384-leaf", "p384-ca"), true);
    equal("the P-521 chain verifies", await issuedBy("p521-leaf", "p521-ca"), true);
    equal("a self-signed certificate verifies with its own key", await issuedBy("self-signed", "self-signed"), true);
    equal("an ECDSA certificate against an RSA key is refused, not answered false",
        /ECDSA certificate is signed by a non-EC key/.test(String(await issuedBy("verifier", "rsa-ca"))), true);

    // validity, and the doubling the check allows for (RFC 5280 6.1.3 (a)(2))
    const stateAt = (name, when, skew) => X509.validityOf(X509.parse(fixtureDer(name)), when, skew);
    equal("the leaf is valid at the harness's instant", stateAt("verifier", NOW, 5 * 60 * 1000), "valid");
    equal("the expired leaf is expired", stateAt("expired", NOW, 5 * 60 * 1000), "expired");
    equal("the future leaf is not valid yet", stateAt("future", NOW, 5 * 60 * 1000), "notYetValid");
    equal("five minutes of skew still accepts a leaf that ended a minute ago",
        stateAt("expired", new Date("2020-01-01T00:01:00Z"), 5 * 60 * 1000), "valid");
    equal("and without the skew it does not", stateAt("expired", new Date("2020-01-01T00:01:00Z"), 0), "expired");

    // the DER reader refuses what is not a certificate, and says why
    const parseRefuses = (label, bytes, fragment) => {
        let message = null;
        try {
            X509.parse(bytes);
        } catch (error) {
            message = error.message;
        }
        check(`${label}: refused`, message !== null && fragment.test(message), String(message));
    };
    parseRefuses("a DER SEQUENCE that is not a Certificate", DUMMY_DER, /three elements/);
    parseRefuses("a truncated certificate", fixtureDer("verifier").subarray(0, 60), /DER|runs past the end/);
    parseRefuses("an indefinite length (BER, not DER)", Uint8Array.of(0x30, 0x80, 0x00, 0x00), /indefinite length is BER/);
    parseRefuses("a certificate whose outer tag is not a SEQUENCE", Uint8Array.of(0x04, 0x01, 0x00), /Certificate/);
    // X.690 section 10.1: the length must be the shortest encoding of its value, so a long form below 128, or one
    // padded in front, is not DER. Both spellings of one certificate would otherwise pass for two different ones.
    parseRefuses("a long-form length below 128", Uint8Array.of(0x30, 0x81, 0x03, 0x02, 0x01, 0x01), /long form/);
    parseRefuses("a length padded with a leading 0x00 octet", Uint8Array.of(0x30, 0x82, 0x00, 0x03, 0x02, 0x01, 0x01),
        /leading 0x00 octet/);

    // an ECDSA signature in DER as the fixed-width r || s WebCrypto verifies (RFC 3279 2.2.3, RFC 7518 3.4)
    equal("the leaf's DER signature converts to 64 bytes on P-256", X509.derEcdsaToRaw(leaf.signatureValue, 32).length, 64);
    let wide = null;
    try {
        X509.derEcdsaToRaw(cat([0x30, 0x46, 0x02, 0x21], new Uint8Array(33).fill(0x7f), [0x02, 0x21], new Uint8Array(33).fill(0x7f)), 32);
    } catch (error) {
        wide = error.message;
    }
    check("a signature integer wider than its curve is refused", /wider than its curve/.test(String(wide)), String(wide));
    const rawRefuses = (label, bytes, fragment) => {
        let message = null;
        try {
            X509.derEcdsaToRaw(new Uint8Array(bytes), 32);
        } catch (error) {
            message = error.message;
        }
        check(`an ECDSA signature ${label}: refused`, message !== null && fragment.test(message), String(message));
    };
    // DER SEQUENCE { INTEGER r, INTEGER s } with 1-octet values, so only the rule under test can refuse them
    rawRefuses("with a trailing octet after the SEQUENCE", [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00],
        /exactly one SEQUENCE/);
    rawRefuses("whose integer is negative", [0x30, 0x06, 0x02, 0x01, 0x81, 0x02, 0x01, 0x01], /negative/);
    rawRefuses("whose integer is padded non-minimally", [0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01], /not minimal/);
    rawRefuses("whose integer is empty", [0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x01], /is empty/);
    rawRefuses("whose integer is zero", [0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01], /is zero/);
    equal("a minimal integer with a 0x00 pad for its top bit is still read",
        hex(X509.derEcdsaToRaw(Uint8Array.of(0x30, 0x07, 0x02, 0x02, 0x00, 0x81, 0x02, 0x01, 0x01), 32)).slice(0, 4), "0000");

    // RFC 5280 4.2 and 6.1.4: what each certificate of a path must be, read from its own extensions. The four
    // `*-variant` certificates carry the CA's own subject name, so each reaches the CA checks instead of the name check.
    const faultOf = (name, position) => X509.certificateFault(X509.parse(fixtureDer(name)), position);
    equal("a genuine CA passes the path checks", faultOf("ca", 1), null);
    check("a certificate that says cA:FALSE cannot issue another", /is not a CA/.test(String(faultOf("nonca", 1))),
        String(faultOf("nonca", 1)));
    check("a CA whose keyUsage omits keyCertSign cannot sign certificates",
        /without keyCertSign/.test(String(faultOf("nokeycertsign", 1))), String(faultOf("nokeycertsign", 1)));
    check("an unknown critical extension ends the path (RFC 5280 4.2 and 6.1.4 (o))",
        /1\.2\.3\.4\.5\.6\.7/.test(String(faultOf("unknown-critical", 1))), String(faultOf("unknown-critical", 1)));
    check("a pathLenConstraint of 0 is refused when a CA follows it", /pathLenConstraint/.test(String(faultOf("tight-pathlen", 2))),
        String(faultOf("tight-pathlen", 2)));
    equal("and a leaf is held to nothing here beyond its own extensions", faultOf("verifier", 0), null);

    // RFC 5280 4.1.2.4 names DirectoryString, which no certificate here writes: the two string types it also allows are
    // reached by rewriting one four-character attribute's tag in place, so every length in the certificate stays the
    // same and only the string type changes (X509.parse does not check signatures).
    const RETYPED = (tag, value) => {
        const bytes = fixtureDer("names").slice();
        const pattern = [0x0c, 0x04, ...Buffer.from("1234")];
        let found = 0;
        for (let at = 0; at + pattern.length <= bytes.length; at++) {
            if (!pattern.every((byte, offset) => bytes[at + offset] === byte)) continue;
            // the fixture is self-signed, so its issuer and subject carry the same four characters: both are rewritten
            bytes[at] = tag;
            bytes.set(value, at + 2);
            found++;
        }
        check("the fixture's four-character CN is found twice in its DER, as issuer and subject", found === 2, String(found));
        return bytes;
    };
    const subjectOf = (bytes) => {
        try {
            return X509.parse(bytes).subject.text;
        } catch (error) {
            return "threw: " + error.message;
        }
    };
    equal("a NumericString attribute is read (tag 18)", subjectOf(RETYPED(18, Buffer.from("1234"))),
        "C=IN, O=Inji Demo Certify, CN=1234");
    equal("a UniversalString attribute is read as UCS-4 (tag 28)",
        subjectOf(RETYPED(28, Buffer.from([0x00, 0x00, 0x00, 0x41]))), "C=IN, O=Inji Demo Certify, CN=A");
    let badString = null;
    try {
        X509.parse(RETYPED(28, Buffer.from([0x00, 0x11, 0x00, 0x00])));
    } catch (error) {
        badString = error.message;
    }
    check("a UniversalString code point beyond Unicode is refused", /beyond Unicode/.test(String(badString)),
        String(badString));

    const fingerprint = await X509.fingerprintSha256(fixtureDer("verifier"));
    equal("the fingerprint is 32 colon-separated uppercase hex pairs", /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/.test(fingerprint), true);
    equal("and it is the DER's own SHA-256", fingerprint.replace(/:/g, ""),
        createHash("sha256").update(fixtureDer("verifier")).digest("hex").toUpperCase());
});

await section("25b. what the page refuses rather than ignores: critical extensions it cannot process, and strict DER", async () => {
    // RFC 5280 section 4.2: "A certificate-using system MUST reject the certificate if it encounters a critical extension
    // it does not recognize or a critical extension that contains information that it cannot process." The page runs
    // no name-constraint or policy processing, so those five extensions are not on the list that lets a critical one by.
    for (const [id, name] of [["2.5.29.30", "nameConstraints"], ["2.5.29.32", "certificatePolicies"],
        ["2.5.29.33", "policyMappings"], ["2.5.29.36", "policyConstraints"], ["2.5.29.54", "inhibitAnyPolicy"]]) {
        equal(`${name} (${id}) is not an extension a critical marking may pass with`, X509.KNOWN_EXTENSIONS.includes(id), false);
    }
    const faultOf = (name, position, chain) => X509.certificateFault(X509.parse(fixtureDer(name)), position,
        chain === undefined ? undefined : chain.map((member) => X509.parse(fixtureDer(member))));
    check("an intermediate with a critical nameConstraints ends the path, naming the extension",
        /2\.5\.29\.30 \(nameConstraints\) critical, and this page does not process it/.test(String(faultOf("nc-intermediate", 1))),
        String(faultOf("nc-intermediate", 1)));
    check("an intermediate with a critical inhibitAnyPolicy ends the path, naming the extension",
        /2\.5\.29\.54 \(inhibitAnyPolicy\)/.test(String(faultOf("iap-intermediate", 1))), String(faultOf("iap-intermediate", 1)));
    // the reproduction: an intermediate permitted only DNS:allowed.example signs a leaf for DNS:verifier.example. Every
    // signature and validity in the chain is good, `openssl verify` refuses it (permitted subtree violation), and so must
    // the page, which cannot apply the constraint
    refusesWith("a chain whose intermediate carries a critical nameConstraints",
        await checkRequestOf(jar(withMembers({}), { x5c: [x5cOf("leaf-under-nc"), x5cOf("nc-intermediate"), x5cOf("ca")] })),
        "R10", /x5c certificate 1 .*nameConstraints\) critical/);
    refusesWith("a chain whose intermediate carries a critical inhibitAnyPolicy",
        await checkRequestOf(jar(withMembers({}), { x5c: [x5cOf("leaf-under-iap"), x5cOf("iap-intermediate"), x5cOf("ca")] })),
        "R10", /x5c certificate 1 .*inhibitAnyPolicy\) critical/);

    // RFC 5280 section 4.2.1.3: the leaf's key signs the request object, so a keyUsage that leaves out digitalSignature
    // forbids exactly that use
    check("a leaf whose keyUsage is keyAgreement only may not sign the request object",
        /keyUsage of \[keyAgreement\] without digitalSignature/.test(String(faultOf("keyagreement-leaf", 0))),
        String(faultOf("keyagreement-leaf", 0)));
    refusesWith("a request object signed by a keyAgreement-only leaf",
        await checkRequestOf(jar(withMembers({}), { x5c: [x5cOf("keyagreement-leaf"), x5cOf("ca")] })), "R10",
        /without digitalSignature/);
    // RFC 5280 section 4.2.1.12: a present extendedKeyUsage is processed, so a leaf whose only purpose is codeSigning may
    // not sign the request object - and section 4.2.1.12 binds the key whether or not the extension is critical ("If the
    // extension is present, then the certificate MUST only be used for one of the purposes indicated"). Criticality only
    // decides whether a reader that cannot process the extension must refuse the certificate (section 4.2), so the
    // non-critical spelling of the same leaf is refused too. The ISO/IEC 18013-5 mdoc reader purpose (Multipaz's leaf)
    // may sign it, critical or not; a leaf with no extendedKeyUsage keeps signing request objects.
    check("a leaf whose critical extendedKeyUsage is codeSigning only may not sign the request object",
        /extendedKeyUsage of \[1\.3\.6\.1\.5\.5\.7\.3\.3\]/.test(String(faultOf("codesign-leaf", 0))),
        String(faultOf("codesign-leaf", 0)));
    refusesWith("a request object signed by a codeSigning-only leaf",
        await checkRequestOf(jar(withMembers({}), { x5c: [x5cOf("codesign-leaf"), x5cOf("ca")] })), "R10",
        /extendedKeyUsage of \[1\.3\.6\.1\.5\.5\.7\.3\.3\]/);
    // the reviewer's reproduction: the same leaf with the extension written without the critical marking. Its DER has
    // two members, extnID and extnValue, where the critical form has three (RFC 5280 section 4.2).
    const extendedKeyUsageMembers = (name) => {
        const der = fixtureDer(name);
        const wrapper = X509.children(der, X509.children(der, X509.element(der, 0))[0])
            .find((field) => field.cls === 2 && field.tag === 3);
        return X509.children(der, X509.children(der, wrapper)[0])
            .filter((extension) => X509.oid(der, X509.children(der, extension)[0]) === "2.5.29.37")
            .map((extension) => X509.children(der, extension).length);
    };
    equal("the new negative really is non-critical, and the older one really is critical",
        [extendedKeyUsageMembers("codesign-noncrit-leaf"), extendedKeyUsageMembers("codesign-leaf")], [[2], [3]]);
    check("a leaf whose NON-critical extendedKeyUsage is codeSigning only may not sign the request object either",
        /an extendedKeyUsage of \[1\.3\.6\.1\.5\.5\.7\.3\.3\]/.test(String(faultOf("codesign-noncrit-leaf", 0))),
        String(faultOf("codesign-noncrit-leaf", 0)));
    refusesWith("a request object signed by a non-critical codeSigning-only leaf",
        await checkRequestOf(jar(withMembers({}), { x5c: [x5cOf("codesign-noncrit-leaf"), x5cOf("ca")] })), "R10",
        /an extendedKeyUsage of \[1\.3\.6\.1\.5\.5\.7\.3\.3\]/);
    equal("a leaf whose critical extendedKeyUsage is the mdoc reader purpose passes this rule",
        String(faultOf("mdocreader-leaf", 0)), "null");
    equal("and a leaf whose NON-critical extendedKeyUsage is the mdoc reader purpose passes it too",
        String(faultOf("mdocreader-noncrit-leaf", 0)), "null");
    equal("the request object a non-critical mdoc reader leaf signs is accepted",
        (await checkRequestOf(jar(withMembers({}), { x5c: [x5cOf("mdocreader-noncrit-leaf"), x5cOf("ca")] }))).ok, true);
    equal("a leaf that carries no extendedKeyUsage at all keeps signing request objects", String(faultOf("verifier", 0)),
        "null");
    equal("and the hosted Multipaz leaf's critical extendedKeyUsage names the mdoc reader purposes",
        X509.parse(new Uint8Array(Buffer.from(JSON.parse(Buffer.from(readFileSync(resolve(HOSTED_DIR, "mp-request.jwt"), "utf8")
            .trim().split(".")[0], "base64url")).x5c[0], "base64"))).extKeyUsage.join(","), "1.0.18013.5.1.6,1.0.23220.4.1.6");
    equal("the hosted EUDI leaf carries no extendedKeyUsage at all, so this rule has nothing to bind there",
        X509.parse(new Uint8Array(Buffer.from(JSON.parse(Buffer.from(readFileSync(resolve(HOSTED_DIR, "eudi-request-get.jwt"),
            "utf8").trim().split(".")[0], "base64url")).x5c[0], "base64"))).extKeyUsage, []);
    // X.690 section 8.19.2: a subidentifier starting with 0x80 is a second spelling of the same OID
    const oidOf = (bytes) => { try { return X509.oid(bytes, X509.element(bytes, 0)); } catch (error) { return "refused: " + error.message; } };
    equal("an OBJECT IDENTIFIER in its fewest octets reads", oidOf(new Uint8Array([0x06, 0x03, 0x55, 0x1d, 0x11])), "2.5.29.17");
    check("an OBJECT IDENTIFIER whose subidentifier starts with 0x80 is refused",
        /not minimal/.test(oidOf(new Uint8Array([0x06, 0x04, 0x55, 0x1d, 0x80, 0x11]))),
        oidOf(new Uint8Array([0x06, 0x04, 0x55, 0x1d, 0x80, 0x11])));
    equal("and both hosted leaves assert digitalSignature, so they pass this rule",
        ["mp-request", "eudi-request-get"].map((name) => {
            const text = readFileSync(resolve(HOSTED_DIR, name + ".jwt"), "utf8").trim();
            const leaf = X509.parse(new Uint8Array(Buffer.from(JSON.parse(Buffer.from(text.split(".")[0], "base64url")).x5c[0], "base64")));
            return X509.certificateFault(leaf, 0, [leaf]);
        }), [null, null]);

    // RFC 5280 section 6.1.4 (l): a self-issued intermediate (issuer and subject the same name, a CA's key rollover) is
    // not counted against a pathLenConstraint. `tight-pathlen` permits 0 intermediates below it.
    equal("a self-issued certificate between the leaf and a pathLen-0 CA does not count against it",
        faultOf("tight-pathlen", 2, ["verifier", "ca", "tight-pathlen"]), null);
    check("an intermediate that is not self-issued still does",
        /pathLenConstraint/.test(String(faultOf("tight-pathlen", 2, ["leaf-under-intermediate", "intermediate", "tight-pathlen"]))),
        String(faultOf("tight-pathlen", 2, ["leaf-under-intermediate", "intermediate", "tight-pathlen"])));

    const issuedBy = async (child, parent) => {
        try {
            return await X509.verifyIssuedBy(child instanceof Uint8Array ? X509.parse(child) : X509.parse(fixtureDer(child)),
                X509.parse(fixtureDer(parent)));
        } catch (error) {
            return "threw: " + error.message;
        }
    };
    // the 2048-bit floor holds for every RSA key that signs, not only the request's own (plan 4.5 R10)
    check("a 2048-bit leaf signed by a 1024-bit CA is refused, not verified",
        /issuing certificate's RSA key is 1024 bits/.test(String(await issuedBy("rsa-leaf-under-small-ca", "rsa-small-ca"))),
        String(await issuedBy("rsa-leaf-under-small-ca", "rsa-small-ca")));
    refusesWith("a request object whose 2048-bit leaf a 1024-bit CA vouches for",
        await checkRequestOf(jar(withMembers({}), { alg: "RS256", keyName: "rsa-leaf",
            x5c: [x5cOf("rsa-leaf-under-small-ca"), x5cOf("rsa-small-ca")] })), "R10", /RSA key is 1024 bits/);
    // RSA-PSS may not bring back the SHA-1 that sha1WithRSAEncryption is refused for
    check("a certificate signed with RSA-PSS over SHA-1 (every parameter at its DEFAULT) is refused",
        /SHA-1/.test(String(await issuedBy("rsa-pss-sha1-leaf", "rsa-ca"))), String(await issuedBy("rsa-pss-sha1-leaf", "rsa-ca")));
    refusesWith("a request object whose leaf is signed with RSA-PSS over SHA-1",
        await checkRequestOf(jar(withMembers({}), { alg: "RS256", keyName: "rsa-pss-leaf",
            x5c: [x5cOf("rsa-pss-sha1-leaf"), x5cOf("rsa-ca")] })), "R10", /SHA-1/);

    // ---- strict DER: each vector rewrites octets of a committed certificate in place, so every length stays the same
    // and only the rule under test can refuse it (X509.parse checks no signature; verifyIssuedBy reads the algorithm
    // before it tries one)
    const tbsFieldsOf = (der) => X509.children(der, X509.children(der, X509.element(der, 0))[0]);
    const extensionsOf = (der) => {
        const wrapper = tbsFieldsOf(der).find((field) => field.cls === 2 && field.tag === 3);
        return X509.children(der, X509.children(der, wrapper)[0]).map((extension) => {
            const parts = X509.children(der, extension);
            return { parts, oid: hex(der.subarray(parts[0].contentStart, parts[0].end)) };
        });
    };
    const rewritten = (name, edit) => {
        const bytes = fixtureDer(name).slice();
        edit(bytes);
        return bytes;
    };
    const parseError = (bytes) => {
        try {
            X509.parse(bytes);
            return null;
        } catch (error) {
            return error.message;
        }
    };
    const parseRefuses = (label, bytes, fragment) => check(`${label}: refused`, fragment.test(String(parseError(bytes))),
        String(parseError(bytes)));
    const BASIC_CONSTRAINTS = "551d13";
    const KEY_USAGE = "551d0f";

    // RFC 5280 section 4.2: one instance of an extension. The leaf's basicConstraints OID is rewritten to keyUsage's,
    // which leaves two keyUsage extensions and no basicConstraints: a reader that keeps the last of two reads a
    // certificate the CA never wrote.
    parseRefuses("an extension that appears twice", rewritten("verifier", (bytes) => {
        const constraints = extensionsOf(bytes).find((extension) => extension.oid === BASIC_CONSTRAINTS);
        bytes[constraints.parts[0].end - 1] = 0x0f;
    }), /2\.5\.29\.15 appears more than once/);
    check("and the vector is what it says: the rewritten certificate names keyUsage twice", (() => {
        const bytes = fixtureDer("verifier").slice();
        const constraints = extensionsOf(bytes).find((extension) => extension.oid === BASIC_CONSTRAINTS);
        bytes[constraints.parts[0].end - 1] = 0x0f;
        return extensionsOf(bytes).filter((extension) => extension.oid === KEY_USAGE).length === 2;
    })());

    // X.690 section 11.1: TRUE is 0xFF. And section 11.5: a component equal to its DEFAULT is not written, so cA FALSE
    // and critical FALSE never appear in DER at all
    const caFlagAt = (bytes) => {
        const value = extensionsOf(bytes).find((extension) => extension.oid === BASIC_CONSTRAINTS).parts.at(-1);
        return X509.children(bytes, X509.element(bytes, value.contentStart))[0].contentStart;
    };
    parseRefuses("basicConstraints cA written as the BOOLEAN 0x01", rewritten("ca", (bytes) => { bytes[caFlagAt(bytes)] = 0x01; }),
        /cA is not the DER BOOLEAN TRUE/);
    parseRefuses("basicConstraints cA written as FALSE", rewritten("ca", (bytes) => { bytes[caFlagAt(bytes)] = 0x00; }),
        /cA is written as FALSE, its DEFAULT/);
    parseRefuses("an extension's critical flag written as FALSE", rewritten("verifier", (bytes) => {
        bytes[extensionsOf(bytes).find((extension) => extension.oid === BASIC_CONSTRAINTS).parts[1].contentStart] = 0x00;
    }), /critical flag is written as FALSE, its DEFAULT/);
    equal("the unrewritten CA still reads as a CA", X509.parse(fixtureDer("ca")).ca, true);

    // RFC 5280 section 4.1.2.1: version 0, 1 or 2; v1 is the DEFAULT, and only v3 carries extensions
    const versionAt = (bytes) => X509.children(bytes, tbsFieldsOf(bytes)[0])[0].contentStart;
    parseRefuses("a version INTEGER of 3", rewritten("verifier", (bytes) => { bytes[versionAt(bytes)] = 0x03; }),
        /defines 0, 1 and 2/);
    parseRefuses("a version written as v1, its DEFAULT", rewritten("verifier", (bytes) => { bytes[versionAt(bytes)] = 0x00; }),
        /written as v1, its DEFAULT/);
    parseRefuses("a version 2 certificate that carries extensions", rewritten("verifier", (bytes) => { bytes[versionAt(bytes)] = 0x01; }),
        /need v3/);

    // RFC 5280 section 4.1.2.5: a time names an instant; month 13 or hour 40 names none, and Date.UTC would quietly
    // move it to another one
    const timeAt = (bytes, which) => X509.children(bytes, tbsFieldsOf(bytes)[4])[which].contentStart;
    const ascii = (bytes, at, text) => bytes.set(Buffer.from(text, "ascii"), at);
    parseRefuses("a UTCTime in month 13", rewritten("verifier", (bytes) => ascii(bytes, timeAt(bytes, 0) + 2, "13")),
        /UTCTime names no instant \(261301000000Z\)/);
    parseRefuses("a UTCTime at hour 40", rewritten("verifier", (bytes) => ascii(bytes, timeAt(bytes, 0) + 6, "40")),
        /UTCTime names no instant/);
    parseRefuses("a UTCTime on 30 February", rewritten("verifier", (bytes) => ascii(bytes, timeAt(bytes, 0) + 2, "0230")),
        /UTCTime names no instant \(260230000000Z\)/);
    const generalized = X509.parse(fixtureDer("generalized-time"));
    equal("a GeneralizedTime notAfter (2051, which RFC 5280 writes so) is read as the instant it names",
        generalized.notAfter.toISOString(), "2051-01-01T00:00:00.000Z");
    parseRefuses("a GeneralizedTime in month 13", rewritten("generalized-time", (bytes) => ascii(bytes, timeAt(bytes, 1) + 4, "13")),
        /GeneralizedTime names no instant \(20511301000000Z\)/);
    parseRefuses("a GeneralizedTime at hour 40", rewritten("generalized-time", (bytes) => ascii(bytes, timeAt(bytes, 1) + 8, "40")),
        /GeneralizedTime names no instant/);
    equal("29 February is a day in a leap year", X509.parse(rewritten("verifier",
        (bytes) => ascii(bytes, timeAt(bytes, 0), "280229"))).notBefore.toISOString(), "2028-02-29T00:00:00.000Z");

    // RFC 5280 section 4.1.2.2: a negative serial is a CA's mistake to be handled gracefully. It is kept, as written, for
    // display, and decides nothing.
    const negative = (() => {
        try {
            return X509.parse(rewritten("verifier", (bytes) => { bytes[tbsFieldsOf(bytes)[1].contentStart] = 0x80; }));
        } catch (error) {
            return "threw: " + error.message;
        }
    })();
    equal("a negative serial is read, kept as its octets and flagged rather than refused",
        typeof negative === "string" ? negative : [negative.serialNegative, negative.serialBytes.length, negative.serialNumber.slice(0, 2)],
        [true, 20, "80"]);
    equal("and a positive one is flagged as such", X509.parse(fixtureDer("verifier")).serialNegative, false);
    parseRefuses("a serial padded with a 0x00 it does not need", rewritten("verifier", (bytes) => {
        bytes[tbsFieldsOf(bytes)[1].contentStart] = 0x00;
    }), /minimal/);

    // X.690 section 8.3.2 for an ECDSA signature's integers: the one pad a top bit needs, never a second
    const rawError = (bytes) => {
        try {
            X509.derEcdsaToRaw(new Uint8Array(bytes), 32);
            return null;
        } catch (error) {
            return error.message;
        }
    };
    check("an ECDSA signature integer with a second 0x00 pad (00 00 80) is refused",
        /not minimal/.test(String(rawError([0x30, 0x08, 0x02, 0x03, 0x00, 0x00, 0x80, 0x02, 0x01, 0x01]))),
        String(rawError([0x30, 0x08, 0x02, 0x03, 0x00, 0x00, 0x80, 0x02, 0x01, 0x01])));
    equal("while the single pad (00 80) still reads as 0x80", hex(X509.derEcdsaToRaw(Uint8Array.of(0x30, 0x07, 0x02, 0x02,
        0x00, 0x80, 0x02, 0x01, 0x01), 32)).slice(62, 64), "80");

    // RFC 4055 section 3.1 under X.690 section 11.5: the PSS parameters' DEFAULTs are not written, and SHA-224 (like
    // SHA-1) is not a digest the page verifies. Each rewrite touches both AlgorithmIdentifiers, the TBS's and the outer
    // one, so the "outer and inner differ" refusal cannot be what answers.
    const pssMembersOf = (bytes) => {
        const outer = X509.children(bytes, X509.element(bytes, 0));
        return [tbsFieldsOf(bytes)[2], outer[1]].map((identifier) =>
            X509.children(bytes, X509.children(bytes, identifier)[1]));
    };
    const pssRewritten = (edit) => rewritten("rsa-pss-leaf", (bytes) => pssMembersOf(bytes).forEach((members) => edit(bytes, members)));
    const SALT = (bytes, members) => members.find((member) => member.tag === 2);
    check("an RSA-PSS trailerField written as 1, its DEFAULT, is refused",
        /trailerField is written as 1, its DEFAULT/.test(String(await issuedBy(pssRewritten((bytes, members) => {
            // [2] saltLength 32 (A2 03 02 01 20) becomes [3] trailerField 1 (A3 03 02 01 01): same length
            bytes.set([0xa3, 0x03, 0x02, 0x01, 0x01], SALT(bytes, members).start);
        }), "rsa-ca"))));
    check("an RSA-PSS saltLength written as 20, its DEFAULT, is refused",
        /saltLength is written as 20, its DEFAULT/.test(String(await issuedBy(pssRewritten((bytes, members) => {
            bytes[SALT(bytes, members).end - 1] = 0x14;
        }), "rsa-ca"))));
    const sha224 = await issuedBy(pssRewritten((bytes, members) => {
        // SHA-256 (2.16.840.1.101.3.4.2.1) becomes SHA-224 (…2.4) in hashAlgorithm and in MGF1's digest alike
        for (let at = members[0].start; at < members[1].end; at++) {
            if (hex(bytes.subarray(at, at + 11)) === "0609608648016503040201") bytes[at + 10] = 0x04;
        }
    }), "rsa-ca");
    check("an RSA-PSS certificate over SHA-224 is refused by name, not answered false",
        /2\.16\.840\.1\.101\.3\.4\.2\.4 is not one this page reads/.test(String(sha224)), String(sha224));
    equal("the unrewritten PSS certificate still verifies", await issuedBy("rsa-pss-leaf", "rsa-ca"), true);

    // X.690 sections 8.6 and 11.2: keyUsage is a named bit list, and DER writes a BIT STRING primitive, with its
    // unused-bit count as the first content octet (0 to 7, and 0 when there is no data octet), its padding bits zero, and
    // its trailing zero bits removed. Every one of those is a second spelling of the same bits, so the BIT STRING is
    // validated before a bit is interpreted. Five committed leaves carry digitalSignature written in a shape DER does not
    // allow and each one is signed by the fixture CA (the check below proves the signature is a real one), so the encoding
    // alone is what the page refuses - the reviewer's reproduction was that all of them validated.
    const keyUsageBitStringOf = (name) => {
        const der = fixtureDer(name);
        const wrapper = tbsFieldsOf(der).find((field) => field.cls === 2 && field.tag === 3);
        const extension = X509.children(der, X509.children(der, wrapper)[0])
            .find((candidate) => X509.oid(der, X509.children(der, candidate)[0]) === "2.5.29.15");
        const extnValue = X509.children(der, extension).at(-1);
        return hex(der.subarray(extnValue.contentStart, extnValue.end));
    };
    equal("the five keyUsage vectors hold the BIT STRINGs they are named for",
        ["keyusage-unused8-leaf", "keyusage-padding-leaf", "keyusage-trailing-zero-leaf", "keyusage-no-count-leaf",
            "keyusage-empty-unused-leaf"].map(keyUsageBitStringOf), ["03020880", "03020781", "0303008000", "0300", "030107"]);
    equal("and the CA really signed every one of them, so only the encoding is wrong",
        ["keyusage-unused8-leaf", "keyusage-padding-leaf", "keyusage-trailing-zero-leaf", "keyusage-no-count-leaf",
            "keyusage-empty-unused-leaf"].map((name) => {
            // the certificate's own signature, checked over the DER the CA signed directly: X509.parse refuses these
            const der = fixtureDer(name);
            const outer = X509.children(der, X509.element(der, 0));
            return verify("sha256", der.subarray(outer[0].start, outer[0].end),
                { key: createPublicKey(pemText("ca")), dsaEncoding: "der" },
                der.subarray(outer[2].contentStart + 1, outer[2].end));
        }), [true, true, true, true, true]);
    parseRefuses("a keyUsage BIT STRING declaring 8 unused bits", fixtureDer("keyusage-unused8-leaf"),
        /keyUsage declares 8 unused bits, and the count is 0 to 7/);
    parseRefuses("a keyUsage BIT STRING whose padding bits are not zero", fixtureDer("keyusage-padding-leaf"),
        /keyUsage names 7 unused bits and its padding bits are not zero/);
    parseRefuses("a keyUsage BIT STRING ending in a zero octet", fixtureDer("keyusage-trailing-zero-leaf"),
        /keyUsage ends in a zero bit/);
    parseRefuses("a keyUsage BIT STRING with no unused-bits octet", fixtureDer("keyusage-no-count-leaf"),
        /keyUsage carries no unused-bits octet/);
    parseRefuses("an empty keyUsage BIT STRING that declares unused bits", fixtureDer("keyusage-empty-unused-leaf"),
        /keyUsage is empty and declares 7 unused bits/);
    // the constructed form is BER, not DER (X.690 section 10.2; section 8.6.1 lets BER choose): the same octets, with
    // the BIT STRING's primitive tag flipped to constructed. `element` refuses it, and the extension it sits in is named.
    parseRefuses("a keyUsage BIT STRING written in the constructed form", rewritten("verifier", (bytes) => {
        const der = fixtureDer("verifier");
        const wrapper = tbsFieldsOf(der).find((field) => field.cls === 2 && field.tag === 3);
        const extension = X509.children(der, X509.children(der, wrapper)[0])
            .find((candidate) => X509.oid(der, X509.children(der, candidate)[0]) === "2.5.29.15");
        bytes[X509.children(der, extension).at(-1).contentStart] = 0x23;
    }), /keyUsage: a BIT STRING is written in the constructed form, and DER writes it primitive \(X\.690 section 10\.2\)/);
    // X.690 section 11.2.2 is about bits, not octets: the last written bit must be set. Two same-length rewrites of the
    // verifier's `03 02 07 80` (digitalSignature, 7 unused): `03 02 00 80` writes the same bit followed by seven zero
    // bits, and `03 02 06 80` writes it followed by one zero bit. Neither final octet is zero, and both are refused.
    const keyUsageRewrite = (unusedBits) => rewritten("verifier", (bytes) => {
        const der = fixtureDer("verifier");
        const wrapper = tbsFieldsOf(der).find((field) => field.cls === 2 && field.tag === 3);
        const extension = X509.children(der, X509.children(der, wrapper)[0])
            .find((candidate) => X509.oid(der, X509.children(der, candidate)[0]) === "2.5.29.15");
        const bitString = X509.children(der, extension).at(-1).contentStart;
        if (hex(bytes.subarray(bitString, bitString + 4)) !== "03020780") throw new Error("verifier keyUsage moved");
        bytes[bitString + 2] = unusedBits;
    });
    parseRefuses("a keyUsage BIT STRING declaring no unused bits whose last seven bits are zero", keyUsageRewrite(0),
        /keyUsage ends in a zero bit/);
    parseRefuses("a keyUsage BIT STRING declaring 6 unused bits whose last written bit is zero", keyUsageRewrite(6),
        /keyUsage ends in a zero bit/);
    equal("and the unrewritten leaf's keyUsage still reads as its one bit",
        [X509.parse(fixtureDer("verifier")).keyUsage, X509.parse(fixtureDer("ca")).keyUsage],
        [["digitalSignature"], ["keyCertSign", "cRLSign"]]);
    for (const name of ["keyusage-unused8-leaf", "keyusage-padding-leaf", "keyusage-trailing-zero-leaf"]) {
        refusesWith(`a request object whose leaf is \`${name}\``,
            await checkRequestOf(jar(withMembers({}), { x5c: [x5cOf(name), x5cOf("ca")] })), "R10",
            /does not parse as an X\.509 certificate: keyUsage/);
    }

    // ---- review round 6: the one form DER allows for each type. A BOOLEAN, an INTEGER, a NULL and an OBJECT IDENTIFIER
    // are primitive in BER already (X.690 sections 8.2.1, 8.3.1, 8.8.1, 8.19.1); a BIT STRING, an OCTET STRING, a
    // character string and a time may be constructed in BER and not in DER (section 10.2); a SEQUENCE is constructed
    // (section 8.9.1); and a context-specific IMPLICIT tag keeps its type's form (sections 8.14.4 and 10.2). Each vector
    // flips one identifier octet's constructed bit, so every length stays the same. The reviewer's reproduction was
    // that a correctly signed request whose leaf carried any of the first eight was accepted (OpenSSL refuses them).
    // The outer signatureValue is outside the TBS, so the CA's signature still verifies with no re-signing; every other
    // vector is signed again by the CA (or by the RSA CA for the NULL), and node:crypto shows that signature is real.
    const keyUsageParts = (der) => extensionsOf(der).find((extension) => extension.oid === KEY_USAGE).parts;
    const flip = (at) => (bytes) => { bytes[at(bytes)] |= 0x20; };
    const unflip = (at) => (bytes) => { bytes[at(bytes)] &= ~0x20; };
    const leafFields = (der) => tbsFieldsOf(der);
    const generalNameAt = (der, tag) => {
        const sanValue = extensionsOf(der).find((extension) => extension.oid === "551d11").parts.at(-1);
        const san = X509.element(der, sanValue.contentStart);
        return X509.children(der, san).find((name) => name.cls === 2 && name.tag === tag).start;
    };
    const akiKeyIdAt = (der) => {
        const akiValue = extensionsOf(der).find((extension) => extension.oid === "551d23").parts.at(-1);
        return X509.children(der, X509.element(der, akiValue.contentStart))[0].start;
    };
    const signatureValueInPlace = rewritten("verifier", (bytes) => {
        bytes[X509.children(fixtureDer("verifier"), X509.element(fixtureDer("verifier"), 0))[2].start] = 0x23;
    });
    const nullFlipped = resigned("rsa-leaf", (bytes, original) => {
        // the NULL parameters of sha256WithRSAEncryption, in the TBS's AlgorithmIdentifier and the outer one alike
        const outer = X509.children(original, X509.element(original, 0));
        for (const identifier of [X509.children(original, outer[0])[2], outer[1]]) {
            bytes[X509.children(original, identifier)[1].start] = 0x25;
        }
    }, "rsa-ca");
    const formVectors = [
        ["the certificate's signatureValue BIT STRING in the constructed form (03 to 23)", signatureValueInPlace,
            /a BIT STRING is written in the constructed form, and DER writes it primitive \(X\.690 section 10\.2\)/],
        ["the serialNumber INTEGER in the constructed form (02 to 22)",
            resigned("verifier", flip((bytes) => leafFields(fixtureDer("verifier"))[1].start)),
            /an INTEGER is written in the constructed form, and DER writes it primitive \(X\.690 section 8\.3\.1\)/],
        ["notBefore's UTCTime in the constructed form (17 to 37)",
            resigned("verifier", flip(() => X509.children(fixtureDer("verifier"), leafFields(fixtureDer("verifier"))[4])[0].start)),
            /a UTCTime is written in the constructed form, and DER writes it primitive \(X\.690 section 10\.2\)/],
        ["keyUsage's critical BOOLEAN in the constructed form (01 to 21)",
            resigned("verifier", flip(() => keyUsageParts(fixtureDer("verifier"))[1].start)),
            /a BOOLEAN is written in the constructed form, and DER writes it primitive \(X\.690 section 8\.2\.1\)/],
        ["keyUsage's extnValue OCTET STRING in the constructed form (04 to 24)",
            resigned("verifier", flip(() => keyUsageParts(fixtureDer("verifier")).at(-1).start)),
            /an OCTET STRING is written in the constructed form, and DER writes it primitive \(X\.690 section 10\.2\)/],
        ["keyUsage's extnID OBJECT IDENTIFIER in the constructed form (06 to 26)",
            resigned("verifier", flip(() => keyUsageParts(fixtureDer("verifier"))[0].start)),
            /an OBJECT IDENTIFIER is written in the constructed form, and DER writes it primitive \(X\.690 section 8\.19\.1\)/],
        ["the subject's countryName PrintableString in the constructed form (13 to 33)",
            resigned("verifier", flip(() => {
                const der = fixtureDer("verifier");
                const firstRdn = X509.children(der, leafFields(der)[5])[0];
                return X509.children(der, X509.children(der, firstRdn)[0])[1].start;
            })),
            /a PrintableString is written in the constructed form, and DER writes it primitive \(X\.690 section 10\.2\)/],
        ["the dNSName [2] IMPLICIT IA5String in the constructed form (82 to A2)",
            resigned("verifier", flip(() => generalNameAt(fixtureDer("verifier"), 2))),
            /a subjectAltName GeneralName \[2\] is written in the constructed form/],
        ["the authorityKeyIdentifier keyIdentifier [0] IMPLICIT OCTET STRING in the constructed form (80 to A0)",
            resigned("verifier", flip(() => akiKeyIdAt(fixtureDer("verifier")))),
            /an authorityKeyIdentifier member \[0\] is written in the constructed form/],
        ["basicConstraints' SEQUENCE in the primitive form (30 to 10)",
            resigned("verifier", unflip(() => {
                const der = fixtureDer("verifier");
                return extensionsOf(der).find((extension) => extension.oid === BASIC_CONSTRAINTS).parts.at(-1).contentStart;
            })),
            /a SEQUENCE is written in the primitive form, and DER writes it constructed \(X\.690 sections 8\.9\.1 and 8\.10\.1\)/],
    ];
    for (const [label, certificate, fragment] of formVectors) {
        if (certificate.signature !== undefined) {
            check(`${label}: the CA really signed the rewritten TBS`, signatureIsReal(certificate));
        }
        parseRefuses(label, certificate, fragment);
        refusesWith(`a request object whose leaf has ${label}`,
            await checkRequestOf(jar(withMembers({}), { x5c: [Buffer.from(certificate).toString("base64"), x5cOf("ca")] })),
            "R10", new RegExp("does not parse as an X\\.509 certificate: .*" + fragment.source));
    }
    check("the NULL vector's RSA CA really signed its rewritten TBS", signatureIsReal(nullFlipped, "rsa-ca"));
    parseRefuses("sha256WithRSAEncryption's NULL parameters in the constructed form (05 to 25)", nullFlipped,
        /a NULL is written in the constructed form, and DER writes it primitive \(X\.690 section 8\.8\.1\)/);
    refusesWith("a request object whose RSA leaf writes its algorithm's NULL in the constructed form",
        await checkRequestOf(jar(withMembers({}), { alg: "RS256", keyName: "rsa-leaf",
            x5c: [Buffer.from(nullFlipped).toString("base64"), x5cOf("rsa-ca")] })), "R10", /a NULL is written in the constructed form/);
    equal("and the unrewritten RSA chain is still accepted, so the NULL is what is refused",
        (await checkRequestOf(jar(withMembers({}), { alg: "RS256", keyName: "rsa-leaf", x5c: [x5cOf("rsa-leaf"), x5cOf("rsa-ca")] }))).ok,
        true);
    // a well-formed BER constructed value - one primitive segment holding exactly what the primitive form would - is
    // still not DER: two CA-signed leaves recorded by make-verifier.sh's round-6 block. OpenSSL 3.6 accepts both (its
    // extension decoder reads BER); the page holds certificates to DER (RFC 5280 section 4.1), as x509_hash requires.
    for (const [name, segment, fragment] of [
        ["constructed-keyusage-leaf", "2304" + "03020780",
            /keyUsage: a BIT STRING is written in the constructed form, and DER writes it primitive \(X\.690 section 10\.2\)/],
        ["constructed-ski-leaf", "2416" + "0414" + "0102030405060708090a0b0c0d0e0f1011121314",
            /subjectKeyIdentifier: an OCTET STRING is written in the constructed form, and DER writes it primitive \(X\.690 section 10\.2\)/]]) {
        const der = fixtureDer(name);
        const outer = X509.children(der, X509.element(der, 0));
        check(`\`${name}\` carries the constructed value it is named for, and the CA really signed it`,
            hex(der).includes(segment) && verify("sha256", der.subarray(outer[0].start, outer[0].end),
                { key: createPublicKey(pemText("ca")), dsaEncoding: "der" }, der.subarray(outer[2].contentStart + 1, outer[2].end)));
        parseRefuses(`\`${name}\``, der, fragment);
        refusesWith(`a request object whose leaf is \`${name}\``,
            await checkRequestOf(jar(withMembers({}), { x5c: [x5cOf(name), x5cOf("ca")] })), "R10", fragment);
    }
});

await section("25c. names are compared by RFC 5280 section 7.1: RDN by RDN, values after RFC 4518 preparation", async () => {
    // RFC 5280 section 4.1.2.4: "Name chaining is performed by matching the issuer distinguished name in one certificate
    // with the subject name in a CA certificate. Rules for comparing distinguished names are specified in Section 7.1",
    // and a certificate whose issuer and subject match by those rules is self-issued. Section 7.1 asks for RFC 4518's
    // string preparation with case folding and insignificant space handling, the same number of RDNs in the same order,
    // and within each RDN the same number of attributes, each matching one of the other's. Comparing the DER instead
    // refused an issuer whose CN was the CA's own text written as a PrintableString (the reviewer's reproduction).
    const attempt = (run) => {
        try {
            return run();
        } catch (error) {
            return "threw: " + error.message;
        }
    };
    const tbsFieldsOf = (der) => X509.children(der, X509.children(der, X509.element(der, 0))[0]);
    const nameOf = (rdns) => X509.readName(nameDer(rdns));
    const same = (left, right) => attempt(() => X509.sameName(nameOf(left), nameOf(right)));
    const ca = CA_RDNS();
    equal("the CA's subject matches itself", same(ca, ca), true);
    equal("O and CN as PrintableString match them as UTF8String", same(CA_RDNS("printable", "printable"), ca), true);
    equal("a BMPString CN matches the UTF8String one", same(CA_RDNS("utf8", "bmp"), ca), true);
    equal("a UniversalString CN matches the UTF8String one", same(CA_RDNS("utf8", "universal"), ca), true);
    equal("case is folded (caseIgnoreMatch)", same(CA_RDNS("utf8", "utf8", "WALLET FIXTURE VERIFIER CA"), ca), true);
    equal("and folded in a PrintableString too", same(CA_RDNS("printable", "printable", "wallet fixture verifier ca"), ca), true);
    equal("leading, trailing and repeated inner spaces are insignificant (RFC 4518 section 2.6.1)",
        same(CA_RDNS("utf8", "utf8", "  Wallet   Fixture Verifier CA  "), ca), true);
    equal("an ASCII TAB and LINE FEED map to SPACE, and a NUL and a DELETE to nothing (RFC 4518 section 2.2)",
        same(CA_RDNS("utf8", "utf8", "Wallet\tFixture\nVeri\u0000fier C\u007fA"), ca), true);
    // review round 7: a NO-BREAK SPACE or a SOFT HYPHEN is not ASCII, so the value holding it is compared exactly (RFC
    // 4518 would map them to SPACE and to nothing; the page refuses that match, see 25d)
    equal("a NO-BREAK SPACE and a SOFT HYPHEN make the value non-ASCII, so it no longer matches (round 7: exact match)",
        same(CA_RDNS("utf8", "utf8", "Wallet\tFixture\u00a0Veri\u00adfier CA"), ca), false);
    equal("a genuinely different CN does not match", same(CA_RDNS("utf8", "utf8", "Wallet Fixture Verifier CB"), ca), false);
    equal("removing an inner space is not insignificant", same(CA_RDNS("utf8", "utf8", "WalletFixture Verifier CA"), ca), false);
    equal("the same text under another attribute type (OU for O) does not match",
        same([[["C", "printable", "IN"]], [["OU", "utf8", "Inji Demo Certify"]], ca[2]], ca), false);
    equal("one RDN holding C and O does not match two RDNs holding them (the RDN boundary is kept)",
        same([[["C", "printable", "IN"], ["O", "utf8", "Inji Demo Certify"]], ca[2]], ca), false);
    equal("nor the other way round", same(ca, [[["C", "printable", "IN"], ["O", "utf8", "Inji Demo Certify"]], ca[2]]), false);
    equal("the same RDNs in another order do not match", same([ca[1], ca[0], ca[2]], ca), false);
    equal("a name with an RDN fewer does not match", same([ca[0], ca[2]], ca), false);
    equal("a value that fails preparation matches nothing, not even its own bytes (RFC 4518 section 2: Undefined)",
        same(CA_RDNS("utf8", "utf8", "Wallet \ue000 CA"), CA_RDNS("utf8", "utf8", "Wallet \ue000 CA")), false);
    equal("a TeletexString is not prepared: it matches only the same TeletexString",
        [same(CA_RDNS("utf8", "teletex"), CA_RDNS("utf8", "teletex")), same(CA_RDNS("utf8", "teletex"), ca)], [true, false]);
    equal("a domainComponent IA5String is a case-insensitive exact match (RFC 5280 section 7.3), with no space folding",
        [same([[["DC", "ia5", "Example"]]], [[["DC", "ia5", "example"]]]), same([[["DC", "ia5", "a b"]]], [[["DC", "ia5", "a  b"]]])],
        [true, false]);
    const prep = (text) => attempt(() => X509.stringPrep(text));
    equal("RFC 4518 section 2.6.1's own example: \"foo bar  \" prepares to \" foo  bar \"", prep("foo bar  "), " foo  bar ");
    equal("an empty value and an all-space value both prepare to two SPACEs", [prep(""), prep("   ")], ["  ", "  "]);
    equal("ASCII is folded A-Z to a-z and nothing else, and its controls are mapped (RFC 4518 section 2.2)",
        [prep("A\u0000B\tC"), prep("Z@[`{~"), prep("\u000b\u000cx\u000d\u001f")], [" ab  c ", " z@[`{~ ", " x "]);
    // review round 7 (GPT, major): RFC 4518 is defined on Unicode 3.2's tables, which a browser does not have, so the
    // page prepares only an all-ASCII value. Until round 6 these were folded and normalized with the browser's Unicode
    // (sharp s and U+1E9E to "ss", final sigma to sigma, MICRO and KELVIN SIGN to mu and k, U+0130 to i with a dot,
    // U+2103 to degree-c, a FULLWIDTH A to a); now none of them is prepared, and 25d shows what each one matches
    equal("a value with a non-ASCII code point is not prepared (round 7)",
        [prep("Stra\u00dfe"), prep("STRA\u1e9eE"), prep("\u03bf\u03b4\u03bf\u03c2"), prep("\u00b5"), prep("\u212a"),
            prep("\u0130"), prep("\u0131"), prep("\u2103"), prep("\uff21"), prep("C\u1d2c"), prep("a\ue000"), prep("a\ufffd")],
        [null, null, null, null, null, null, null, null, null, null, null, null]);

    // end to end, through checkRequest, with certificates the CA really signed
    const viaChain = async (leaf, top, keyName = "verifier") => checkRequestOf(jar(withMembers({}),
        { keyName, x5c: [Buffer.from(leaf).toString("base64"), Buffer.from(top).toString("base64")] }));
    check("`printable-issuer-leaf`'s issuer is not the CA subject's bytes, so only RFC 5280 section 7.1 links them",
        !sameBytes(X509.parse(fixtureDer("printable-issuer-leaf")).issuer.der, X509.parse(fixtureDer("ca")).subject.der));
    equal("`printable-issuer-leaf` (issuer written as PrintableString by OpenSSL) links to `ca` (UTF8String)",
        (await viaChain(fixtureDer("printable-issuer-leaf"), fixtureDer("ca"))).ok, true);
    equal("and `verifier` (issuer UTF8String) links to `ca-printable` (the same key, subject in PrintableString)",
        (await viaChain(fixtureDer("verifier"), fixtureDer("ca-printable"))).ok, true);
    refusesWith("`multivalued-issuer-leaf` (C and O in one RDN) under `ca` (three RDNs)",
        await viaChain(fixtureDer("multivalued-issuer-leaf"), fixtureDer("ca")), "R10", /does not link/);
    equal("while under `ca-multivalued`, whose subject has its RDNs, it links: the grouping alone is refused",
        (await viaChain(fixtureDer("multivalued-issuer-leaf"), fixtureDer("ca-multivalued"))).ok, true);
    // the reviewer's reproduction: the leaf issuer's CN tag flipped from UTF8String to PrintableString in place (the text
    // is ASCII, so both spell the same name) and the TBS signed again by the CA
    const reEncoded = resigned("verifier", (bytes, original) => {
        const issuer = tbsFieldsOf(original)[3];
        const cn = X509.children(original, issuer).at(-1);
        const value = X509.children(original, X509.children(original, cn)[0])[1];
        if (bytes[value.start] !== 0x0c) throw new Error("the verifier's issuer CN is not a UTF8String");
        bytes[value.start] = 0x13;
    });
    check("the reviewer's re-encoded issuer is really signed by the CA", signatureIsReal(reEncoded));
    equal("the reviewer's re-encoded issuer (CN as PrintableString, same text) is accepted",
        (await viaChain(reEncoded, fixtureDer("ca"))).ok, true);
    equal("an issuer in another case links", (await viaChain(withTbsField("verifier", 3,
        nameDer(CA_RDNS("utf8", "utf8", "WALLET FIXTURE VERIFIER CA"))), fixtureDer("ca"))).ok, true);
    equal("an issuer with insignificant spaces links", (await viaChain(withTbsField("verifier", 3,
        nameDer(CA_RDNS("utf8", "utf8", " Wallet  Fixture   Verifier CA "))), fixtureDer("ca"))).ok, true);
    refusesWith("an issuer naming a genuinely different CA (signed by the CA's key all the same)",
        await viaChain(withTbsField("verifier", 3, nameDer(CA_RDNS("utf8", "utf8", "Wallet Fixture Verifier CB"))),
            fixtureDer("ca")), "R10", /does not link/);
    refusesWith("an issuer that groups C and O into one RDN (signed by the CA's key all the same)",
        await viaChain(withTbsField("verifier", 3, nameDer([[["C", "printable", "IN"], ["O", "utf8", "Inji Demo Certify"]],
            [["CN", "utf8", "Wallet Fixture Verifier CA"]]])), fixtureDer("ca")), "R10", /does not link/);
    // self-issued is the same match (RFC 5280 section 4.1.2.4), so a CA whose issuer spells its subject differently is
    // still self-issued, and HAIP's self-signed finding still fires for such a leaf
    equal("`ca-printable` is self-issued", attempt(() => X509.parse(fixtureDer("ca-printable")).selfIssued), true);
    const caReIssued = withTbsField("ca", 3, nameDer(CA_RDNS("printable", "printable")));
    equal("the CA with its issuer re-encoded as PrintableString is still self-issued",
        attempt(() => X509.parse(caReIssued).selfIssued), true);
    const selfReIssued = withTbsField("self-signed", 3, nameDer([[["C", "printable", "IN"]], [["O", "printable", "Inji Demo Certify"]],
        [["CN", "printable", "Wallet Fixture Self-Signed"]]]), "self-signed");
    const selfResult = await checkRequestOf(jar(withMembers({}), { keyName: "self-signed",
        x5c: [Buffer.from(selfReIssued).toString("base64")] }));
    check("a self-signed leaf whose issuer re-encodes its subject still raises HAIP's self-signed finding",
        selfResult.ok === true && selfResult.findings.some((finding) => finding.includes("is self-signed")),
        JSON.stringify(selfResult.ok ? selfResult.findings : selfResult.message));
});

await section("25d. review round 7: non-ASCII values compared exactly, RDN members in DER order, restricted string sets, and DER forms", async () => {
    const attempt = (run) => {
        try {
            return run();
        } catch (error) {
            return "threw: " + error.message;
        }
    };
    const nameOf = (rdns) => X509.readName(nameDer(rdns));
    const same = (left, right) => attempt(() => X509.sameName(nameOf(left), nameOf(right)));
    const cn = (type, text) => [[["CN", type, text]]];
    const ca = CA_RDNS();
    // a Name from raw value octets, for the shapes `nameDer` does not write (a surrogate in a UniversalString, an octet
    // outside a restricted string's set)
    const rawName = (rdns) => X509.readName(derTlv(0x30, Buffer.concat(rdns.map((rdn) => Buffer.from(derTlv(0x31,
        Buffer.concat(rdn.map(([short, tag, value]) => Buffer.from(derTlv(0x30, Buffer.concat([
            Buffer.from(derTlv(0x06, Buffer.from(NAME_OIDS[short], "hex"))), Buffer.from(derTlv(tag, value))])))))))))));
    const sameRaw = (left, right) => attempt(() => X509.sameName(rawName(left), rawName(right)));
    const viaChain = async (leaf, top, keyName = "verifier") => checkRequestOf(jar(withMembers({}),
        { keyName, x5c: [Buffer.from(leaf).toString("base64"), Buffer.from(top).toString("base64")] }));
    /** Whether `signer` really signed the committed certificate `name` (node:crypto, not the page). */
    const signedBy = (name, signer = "ca") => {
        const der = fixtureDer(name);
        const outer = X509.children(der, X509.element(der, 0));
        return verify("sha256", der.subarray(outer[0].start, outer[0].end), { key: createPublicKey(pemText(signer)), dsaEncoding: "der" },
            der.subarray(outer[2].contentStart + 1, outer[2].end));
    };

    // ---- finding 1 (GPT, major): RFC 4518 section 2 is defined on Unicode 3.2's tables, and a browser's NFKC and case
    // folding are a later Unicode's. U+1D2C MODIFIER LETTER CAPITAL A is unassigned in 3.2, so RFC 4518 prohibits it
    // and the comparison is Undefined; the browser's NFKC made it "A", and round 6 linked the issuer "...Verifier C\u1d2c"
    // to the CA "...Verifier CA". U+2F868's NFKC is U+2136A in Unicode 3.2 and U+36FC since 4.0, and round 6 linked it to
    // U+36FC. A value with any non-ASCII code point now matches only exactly the same code points.
    for (const name of ["ca-modifier-letter", "modifier-letter-issuer-leaf", "ca-cjk-compat", "ca-cjk-unified",
        "cjk-compat-issuer-leaf", "unsorted-rdn-issuer-leaf"]) {
        check(`\`${name}\` is signed with the fixture CA's key (node:crypto)`, signedBy(name));
    }
    equal("`modifier-letter-issuer-leaf`'s issuer CN ends in U+1D2C, and `ca`'s in \"A\"",
        [X509.parse(fixtureDer("modifier-letter-issuer-leaf")).issuer.attributes.at(-1).value,
            X509.parse(fixtureDer("ca")).subject.attributes.at(-1).value],
        ["Wallet Fixture Verifier C\u1d2c", "Wallet Fixture Verifier CA"]);
    refusesWith("`modifier-letter-issuer-leaf` (issuer CN \"...C\" U+1D2C) under `ca` (\"...CA\")",
        await viaChain(fixtureDer("modifier-letter-issuer-leaf"), fixtureDer("ca")), "R10", /does not link/);
    equal("while under `ca-modifier-letter`, whose subject is its issuer's exact code points, it links",
        (await viaChain(fixtureDer("modifier-letter-issuer-leaf"), fixtureDer("ca-modifier-letter"))).ok, true);
    equal("`cjk-compat-issuer-leaf`'s issuer CN ends in U+2F868, `ca-cjk-unified`'s in U+36FC (NFKC-equal in a browser)",
        [Array.from(X509.parse(fixtureDer("cjk-compat-issuer-leaf")).issuer.attributes.at(-1).value).at(-1).codePointAt(0),
            Array.from(X509.parse(fixtureDer("ca-cjk-unified")).subject.attributes.at(-1).value).at(-1).codePointAt(0),
            "\u{2f868}".normalize("NFKC") === "\u36fc"],
        [0x2f868, 0x36fc, true]);
    refusesWith("`cjk-compat-issuer-leaf` (U+2F868) under `ca-cjk-unified` (U+36FC)",
        await viaChain(fixtureDer("cjk-compat-issuer-leaf"), fixtureDer("ca-cjk-unified")), "R10", /does not link/);
    equal("while under `ca-cjk-compat` it links", (await viaChain(fixtureDer("cjk-compat-issuer-leaf"), fixtureDer("ca-cjk-compat"))).ok,
        true);
    // RFC 4518 with Unicode 3.2's tables would link U+2F868 to U+2136A; the page refuses that too (it refuses more than
    // RFC 4518, never less): `verifier` with its issuer CN ending in U+2136A, signed by the CA's key, under `ca-cjk-compat`
    const toOld = withTbsField("verifier", 3, nameDer(CA_RDNS("utf8", "utf8", "Wallet Fixture Verifier CA \u{2136a}")));
    check("the U+2136A issuer is really signed by the CA", signatureIsReal(toOld));
    refusesWith("an issuer ending in U+2136A (Unicode 3.2's NFKC of U+2F868) under `ca-cjk-compat`",
        await viaChain(toOld, fixtureDer("ca-cjk-compat")), "R10", /does not link/);
    // the reviewer's own reproduction, built by the harness: `verifier`'s issuer CN "...C" U+1D2C, signed by the CA
    const reviewerModifier = withTbsField("verifier", 3, nameDer(CA_RDNS("utf8", "utf8", "Wallet Fixture Verifier C\u1d2c")));
    check("the reviewer's U+1D2C issuer is really signed by the CA", signatureIsReal(reviewerModifier));
    refusesWith("the reviewer's U+1D2C issuer under `ca`", await viaChain(reviewerModifier, fixtureDer("ca")), "R10", /does not link/);

    // what a non-ASCII value matches now: exactly its own code points, in any of the four prepared string types
    equal("the same non-ASCII code points match across UTF8String, BMPString (UCS-2: the BMP only) and UniversalString",
        [same(cn("utf8", "Stra\u00dfe \u36fc"), cn("bmp", "Stra\u00dfe \u36fc")),
            same(cn("utf8", "Stra\u00dfe \u{2f868}"), cn("universal", "Stra\u00dfe \u{2f868}")),
            same(cn("utf8", "\u{1d2c}"), cn("utf8", "\u{1d2c}"))],
        [true, true, true]);
    equal("U+1D2C does not match A, nor U+2F868 U+36FC or U+2136A",
        [same(cn("utf8", "C\u1d2c"), cn("utf8", "CA")), same(cn("utf8", "\u{2f868}"), cn("utf8", "\u36fc")),
            same(cn("utf8", "\u{2f868}"), cn("utf8", "\u{2136a}"))],
        [false, false, false]);
    // the accepted deviation: names RFC 4518 matches and the page does not (each refuses, none accepts)
    equal("refused although RFC 4518 matches them: sharp s, final sigma, MICRO and KELVIN SIGN, U+2103, FULLWIDTH A",
        [same(cn("utf8", "Stra\u00dfe"), cn("utf8", "STRASSE")),
            same(cn("utf8", "\u039f\u0394\u039f\u03a3"), cn("utf8", "\u03bf\u03b4\u03bf\u03c2")),
            same(cn("utf8", "\u00b5"), cn("utf8", "\u03bc")), same(cn("utf8", "\u212a"), cn("utf8", "k")),
            same(cn("utf8", "\u2103"), cn("utf8", "\u00b0c")), same(cn("utf8", "\uff21"), cn("utf8", "a"))],
        [false, false, false, false, false, false]);
    // U+1E9E is unassigned in Unicode 3.2, so RFC 4518 section 2.4 (RFC 3454 Table A.1) leaves this comparison Undefined
    equal("Stra\u00dfe against STRA\u1e9eE is refused (U+1E9E is unassigned in Unicode 3.2: Undefined under RFC 4518 2.4)",
        same(cn("utf8", "Stra\u00dfe"), cn("utf8", "STRA\u1e9eE")), false);
    equal("refused although RFC 4518 matches them: NFC against NFD, and case or spacing next to a non-ASCII letter",
        [same(cn("utf8", "Caf\u00e9"), cn("utf8", "Cafe\u0301")), same(cn("utf8", "Wallet \u00c4"), cn("utf8", "WALLET \u00c4")),
            same(cn("utf8", "\u00c4  B"), cn("utf8", "\u00c4 B")), same(cn("utf8", " \u00c4"), cn("utf8", "\u00c4"))],
        [false, false, false, false]);
    equal("a UTF8String's leading U+FEFF is a code point of the value, not dropped, so the value is compared exactly",
        [same(cn("utf8", "\ufeffWallet Fixture Verifier CA"), cn("utf8", "Wallet Fixture Verifier CA")),
            attempt(() => nameOf(cn("utf8", "\ufeffCA")).attributes[0].value)],
        [false, "\ufeffCA"]);
    // a non-ASCII value holding a prohibited code point matches nothing, not even itself (RFC 4518 section 2.4: Undefined)
    for (const [label, text] of [["private use U+E000", "a\ue000"], ["U+FFFD", "a\ufffd"], ["unassigned U+0378", "a\u0378"],
        ["the non-character U+FDD0", "a\ufdd0"], ["Table C.8's U+202E RIGHT-TO-LEFT OVERRIDE", "a\u202eb"],
        ["Table C.8's U+0340", "a\u0340"], ["a lone surrogate in a BMPString", "a\ud800"]]) {
        equal(`a value holding ${label} does not match itself`, same(cn(label.includes("BMPString") ? "bmp" : "utf8", text),
            cn(label.includes("BMPString") ? "bmp" : "utf8", text)), false);
    }
    // a BMPString is UCS-2 and a UniversalString UCS-4: two surrogate units are two surrogate code points there, though
    // a JavaScript string joins them into U+1F600
    equal("a BMPString or a UniversalString writing U+D83D U+DE00 matches nothing; UTF-8's U+1F600 matches itself",
        [sameRaw([[["CN", 0x1e, Buffer.from("d83dde00", "hex")]]], [[["CN", 0x1e, Buffer.from("d83dde00", "hex")]]]),
            sameRaw([[["CN", 0x1c, Buffer.from("0000d83d0000de00", "hex")]]], [[["CN", 0x1c, Buffer.from("0000d83d0000de00", "hex")]]]),
            sameRaw([[["CN", 0x1e, Buffer.from("d83dde00", "hex")]]], [[["CN", 0x0c, Buffer.from("\u{1f600}", "utf8")]]]),
            same(cn("utf8", "\u{1f600}"), cn("universal", "\u{1f600}"))],
        [false, false, false, true]);
    // the ASCII side keeps RFC 4518 in full: across types, case and insignificant spaces (25c has more)
    equal("an ASCII value still matches across types, in any case, with insignificant spaces",
        [same(CA_RDNS("printable", "bmp", "  WALLET fixture   Verifier ca"), ca), same(cn("universal", "AbC"), cn("printable", "abc"))],
        [true, true]);

    // ---- finding 3 (Opus, minor): a restricted string holding a character its type does not have matches nothing
    // (X.680 (02/2021) section 41.4 Table 10 PrintableString, 41.2 Table 9 NumericString, 41.1 Table 8 VisibleString).
    // Read as Latin-1, a PrintableString's C9 was "\u00c9" and matched a UTF8String's.
    for (const [label, octet] of [["C9", 0xc9], ["NUL", 0x00], ["@", 0x40], ["DELETE (7F)", 0x7f]]) {
        const bad = [[["CN", 0x13, Buffer.from([0x61, octet, 0x62])]]];
        equal(`a PrintableString holding ${label} matches nothing: not itself, not its UTF8String reading`,
            [sameRaw(bad, bad), sameRaw(bad, [[["CN", 0x0c, Buffer.from("a" + String.fromCharCode(octet) + "b", "utf8")]]])],
            [false, false]);
    }
    equal("every character of PrintableString's set is kept, and matches its UTF8String twin",
        same(cn("printable", "Az09 '()+,-./:=?"), cn("utf8", "aZ09 '()+,-./:=?")), true);
    const latinTop = withTbsField("ca", 5, nameDer(CA_RDNS("utf8", "utf8", "Wallet Fixture Verifier C\u00c9")));
    const latinLeaf = withTbsField("verifier", 3, nameDer(CA_RDNS("utf8", "printable", "Wallet Fixture Verifier C\u00c9")));
    check("the PrintableString-C9 issuer and its UTF-8 CA are both really signed by the CA's key",
        signatureIsReal(latinTop) && signatureIsReal(latinLeaf));
    refusesWith("an issuer CN written as a PrintableString holding C9, under a CA whose CN is the UTF8String \"...C\u00c9\"",
        await viaChain(latinLeaf, latinTop), "R10", /does not link/);
    equal("while the same issuer written as that UTF8String links to it, so the PrintableString alone is refused",
        (await viaChain(withTbsField("verifier", 3, nameDer(CA_RDNS("utf8", "utf8", "Wallet Fixture Verifier C\u00c9"))),
            latinTop)).ok, true);
    equal("a NumericString of digits and SPACE matches itself; one holding a letter matches nothing",
        [same(cn("numeric", "12 34"), cn("numeric", "12 34")), same(cn("numeric", "12a"), cn("numeric", "12a"))], [true, false]);
    equal("a VisibleString of graphic ASCII matches itself; one holding DELETE or C9 matches nothing",
        [same(cn("visible", "a~ b"), cn("visible", "a~ b")), same(cn("visible", "a\u007f"), cn("visible", "a\u007f")),
            sameRaw([[["CN", 0x1a, Buffer.from([0x61, 0xc9])]]], [[["CN", 0x1a, Buffer.from([0x61, 0xc9])]]])],
        [true, false, false]);
    equal("an IA5String with an octet above 0x7F matches nothing; an ASCII one matches case-insensitively",
        [same([[["DC", "ia5", "caf\u00e9"]]], [[["DC", "ia5", "caf\u00e9"]]]), same([[["DC", "ia5", "CAFE"]]], [[["DC", "ia5", "cafe"]]])],
        [false, true]);

    // ---- finding 2 (GPT and Opus, minor): an RDN is a SET OF, and DER writes its members in ascending order of their
    // encodings (X.690 section 11.6). C's member (`30 09 ...`) sorts before O's (`30 18 ...`).
    equal("an RDN written SET { C, O } is read, and SET { O, C } is refused, citing X.690 section 11.6",
        [attempt(() => nameOf([[["C", "printable", "IN"], ["O", "utf8", "Inji Demo Certify"]]]).text),
            /not in DER order.*X\.690 section 11\.6/.test(attempt(() => nameOf([[["O", "utf8", "Inji Demo Certify"], ["C", "printable", "IN"]]])))],
        ["C=IN, O=Inji Demo Certify", true]);
    equal("two equal members are in order (at or after the previous one)",
        attempt(() => nameOf([[["CN", "utf8", "a"], ["CN", "utf8", "a"]]]).text), "CN=a, CN=a");
    equal("members are ordered by their whole encoding, not by type: CN=b before CN=a is refused, CN=a before O=a read",
        [/not in DER order/.test(attempt(() => nameOf([[["CN", "utf8", "b"], ["CN", "utf8", "a"]]]))),
            attempt(() => nameOf([[["CN", "utf8", "a"], ["O", "utf8", "a"]]]).text)],
        [true, "CN=a, O=a"]);
    const unsorted = fixtureDer("unsorted-rdn-issuer-leaf");
    check("`unsorted-rdn-issuer-leaf`'s issuer writes O's member before C's",
        hex(unsorted).includes("3018060355040a0c11496e6a692044656d6f2043657274696679" + "300906035504061302494e"));
    check("`unsorted-rdn-issuer-leaf` is refused by X509.parse for the order alone",
        /RelativeDistinguishedName's members are not in DER order: .*\(X\.690 section 11\.6\)/.test(attempt(() => X509.parse(unsorted))),
        String(attempt(() => X509.parse(unsorted) && "accepted")));
    refusesWith("a request whose leaf is `unsorted-rdn-issuer-leaf`, under `ca-multivalued` (openssl verify accepts it)",
        await viaChain(unsorted, fixtureDer("ca-multivalued")), "R10", /not in DER order.*X\.690 section 11\.6/);
    equal("while `multivalued-issuer-leaf` (SET { C, O }) under `ca-multivalued` still links",
        (await viaChain(fixtureDer("multivalued-issuer-leaf"), fixtureDer("ca-multivalued"))).ok, true);

    // ---- test gaps (Opus): each check below fails when the line it names is mutated
    // sameName: the same number of attributes in each RDN, and each of the other's attributes used once
    equal("an RDN {CN=a} does not match {CN=a, O=b}, though the names have one RDN each (the attribute count)",
        same([[["CN", "utf8", "a"]]], [[["CN", "utf8", "a"], ["O", "utf8", "b"]]]), false);
    equal("{CN=a, CN=a} does not match {CN=a, CN=b} (an attribute of the other RDN pairs once)",
        same([[["CN", "utf8", "a"], ["CN", "utf8", "a"]]], [[["CN", "utf8", "a"], ["CN", "utf8", "b"]]]), false);
    equal("[C=IN] does not match [C=IN][CN=CA], nor the other way round (the names' RDN count)",
        [same([[["C", "printable", "IN"]]], [[["C", "printable", "IN"]], [["CN", "utf8", "CA"]]]),
            same([[["C", "printable", "IN"]], [["CN", "utf8", "CA"]]], [[["C", "printable", "IN"]]])],
        [false, false]);
    // an empty RDN (RFC 5280 section 4.1.2.4: SET SIZE (1..MAX))
    check("a Name holding an empty RDN is refused",
        /RelativeDistinguishedName is empty/.test(attempt(() => X509.readName(new Uint8Array([0x30, 0x02, 0x31, 0x00])))),
        attempt(() => X509.readName(new Uint8Array([0x30, 0x02, 0x31, 0x00]))));
    // every universal type's one DER form (UNIVERSAL_FORMS): the right form is read, the other refused
    const FORMS = [[1, false], [2, false], [3, false], [4, false], [5, false], [6, false], [12, false], [16, true], [17, true],
        [18, false], [19, false], [20, false], [21, false], [22, false], [23, false], [24, false], [25, false], [26, false],
        [27, false], [28, false], [30, false]];
    for (const [tag, constructed] of FORMS) {
        const right = tag | (constructed ? 0x20 : 0);
        const refusal = attempt(() => X509.element(new Uint8Array([right ^ 0x20, 0x00]), 0));
        equal(`universal tag ${tag}: the ${constructed ? "constructed" : "primitive"} form is read, the other refused`,
            [attempt(() => X509.element(new Uint8Array([right, 0x00]), 0).tag),
                new RegExp(`written in the ${constructed ? "primitive" : "constructed"} form, and DER writes it `
                    + `${constructed ? "constructed" : "primitive"}`).test(refusal)],
            [tag, true]);
    }
    // the IMPLICIT and EXPLICIT tags the page reads (X.690 (02/2021) sections 8.14.3 and 8.14.4), each re-signed by the CA
    const withExtension = (name, oidHex, extnValue) => {
        const der = fixtureDer(name);
        const fields = X509.children(der, X509.children(der, X509.element(der, 0))[0]);
        const index = fields.findIndex((field) => field.cls === 2 && field.tag === 3);
        const list = X509.children(der, X509.children(der, fields[index])[0]).map((extension) => {
            const parts = X509.children(der, extension);
            if (hex(der.subarray(parts[0].contentStart, parts[0].end)) !== oidHex) return Buffer.from(der.subarray(extension.start, extension.end));
            return Buffer.from(derTlv(0x30, Buffer.concat([...parts.slice(0, -1).map((part) => Buffer.from(der.subarray(part.start, part.end))),
                Buffer.from(derTlv(0x04, extnValue))])));
        });
        return withTbsField(name, index, derTlv(0xa3, derTlv(0x30, Buffer.concat(list))));
    };
    const withTbsFields = (name, edit) => {
        const original = fixtureDer(name);
        const [tbs, algorithm] = X509.children(original, X509.element(original, 0));
        const fields = X509.children(original, tbs).map((member) => Buffer.from(original.subarray(member.start, member.end)));
        edit(fields);
        return signedWith(derTlv(0x30, Buffer.concat(fields)), original.subarray(algorithm.start, algorithm.end), "ca");
    };
    const parsed = (certificate) => attempt(() => X509.parse(certificate));
    /** What `X509.parse` made of a certificate, as text: the refusal, or "accepted". */
    const outcome = (certificate) => (typeof parsed(certificate) === "object" ? "accepted" : parsed(certificate));
    // selfIssued: byte-identical issuer and subject are the same name even when the value has no match key
    for (const [label, text] of [["'&'", "AT&T Wallet Fixture"], ["'*'", "*.verifier.example"]]) {
        const self = Buffer.from(nameDer([[["O", "printable", text]]]));
        const certificate = withTbsFields("ca", (fields) => { fields[3] = self; fields[5] = self; });
        equal("a CA whose issuer and subject are the same PrintableString bytes holding " + label + " is self-issued",
            attempt(() => X509.parse(certificate).selfIssued), true);
    }
    const directoryName = Buffer.from(derTlv(0xa4, nameDer(CA_RDNS())));
    const sanWith = (tag) => withExtension("verifier", "551d11", derTlv(0x30, Buffer.concat([
        Buffer.from(derTlv(0x82, Buffer.from("verifier.example"))), Buffer.from(derTlv(tag, tag === 0xa4 ? nameDer(CA_RDNS()) : directoryName))])));
    const sanConstructed = sanWith(0xa4);
    check("a subjectAltName with a directoryName [4] (EXPLICIT, so constructed) is read, and the CA really signed it",
        signatureIsReal(sanConstructed) && typeof parsed(sanConstructed) === "object"
            && parsed(sanConstructed).sans.dnsNames.join() === "verifier.example", outcome(sanConstructed));
    equal("and a request whose leaf carries it is accepted", (await viaChain(sanConstructed, fixtureDer("ca"))).ok, true);
    check("a directoryName [4] in the primitive form is refused",
        /a subjectAltName GeneralName \[4\] is written in the primitive form/.test(parsed(sanWith(0x84))), outcome(sanWith(0x84)));
    const keyId = Buffer.from(X509.parse(fixtureDer("verifier")).aki);
    const akiWith = (issuerTag) => withExtension("verifier", "551d23", derTlv(0x30, Buffer.concat([Buffer.from(derTlv(0x80, keyId)),
        Buffer.from(derTlv(issuerTag, directoryName)), Buffer.from(derTlv(0x82, Buffer.from([0x01])))])));
    const akiConstructed = akiWith(0xa1);
    check("an authorityKeyIdentifier with authorityCertIssuer [1] (IMPLICIT GeneralNames, constructed) is read",
        signatureIsReal(akiConstructed) && typeof parsed(akiConstructed) === "object" && sameBytes(parsed(akiConstructed).aki, keyId),
        outcome(akiConstructed));
    equal("and a request whose leaf carries it is accepted", (await viaChain(akiConstructed, fixtureDer("ca"))).ok, true);
    check("an authorityCertIssuer [1] in the primitive form is refused",
        /an authorityKeyIdentifier member \[1\] is written in the primitive form/.test(parsed(akiWith(0x81))), outcome(akiWith(0x81)));
    const akiSet = withExtension("verifier", "551d23", derTlv(0x31, derTlv(0x80, keyId)));
    check("an authorityKeyIdentifier written as a SET rather than a SEQUENCE is refused",
        /authorityKeyIdentifier has the wrong DER tag/.test(parsed(akiSet)), outcome(akiSet));
    // issuerUniqueID [1] IMPLICIT BIT STRING, so primitive (RFC 5280 section 4.1, X.690 sections 8.14.4 and 10.2)
    const uniqueId = (octets) => withTbsFields("verifier", (fields) => fields.splice(7, 0, Buffer.from(octets, "hex")));
    check("an issuerUniqueID [1] in the primitive form is read, and the CA really signed it",
        signatureIsReal(uniqueId("810200ab")) && typeof parsed(uniqueId("810200ab")) === "object", outcome(uniqueId("810200ab")));
    check("an issuerUniqueID [1] in the constructed form is refused",
        /a unique identifier \[1\] is written in the constructed form/.test(parsed(uniqueId("a104030200ab"))),
        outcome(uniqueId("a104030200ab")));
});

await section("26. links: the schemes, the forms and the 8 KiB limit (plan 4.4)", async () => {
    const requestUri = "https://verifier.example/request.jwt/1";
    const query = "client_id=x509_san_dns:verifier.example&request_uri=" + encodeURIComponent(requestUri);
    for (const scheme of ["openid4vp", "haip-vp", "eudi-openid4vp", "mdoc-openid4vp"]) {
        const parsed = Oid4vp.parseLink(`${scheme}://?${query}`);
        equal(`${scheme}: the link is read as a request_uri request`, [parsed.ok, parsed.kind, parsed.scheme,
            parsed.params.requestUri, parsed.params.clientId],
            [true, "request_uri", scheme, requestUri, "x509_san_dns:verifier.example"]);
    }
    const invitation = Oid4vp.parseLink("https://paradym.id/invitation?request_uri=" + encodeURIComponent(requestUri));
    equal("an https invitation link is read, and it names no client_id", [invitation.ok, invitation.kind,
        invitation.params.clientId, invitation.scheme], [true, "request_uri", undefined, "https"]);
    const byValue = Oid4vp.parseLink("openid4vp://?client_id=x509_hash:" + leafHashOf("verifier") + "&request="
        + jar(withMembers({ client_id: "x509_hash:" + leafHashOf("verifier") })));
    equal("a link carrying the request object itself is read as by_value", [byValue.ok, byValue.kind, byValue.params.request.split(".").length],
        [true, "by_value", 3]);
    const pasted = Oid4vp.parseLink(jar(withMembers({})));
    equal("a request object pasted by itself is read as by_value with no scheme", [pasted.ok, pasted.kind, pasted.scheme],
        [true, "by_value", null]);
    equal("request_uri_method=post is accepted and get is the default",
        [Oid4vp.parseLink(`openid4vp://?${query}&request_uri_method=post`).params.requestUriMethod,
            Oid4vp.parseLink(`openid4vp://?${query}`).params.requestUriMethod], ["post", "get"]);
    const redirectClientId = "redirect_uri:https://verifier.example/response";
    const plainLink = Oid4vp.parseLink("openid4vp://?client_id=" + encodeURIComponent(redirectClientId)
        + "&response_uri=" + encodeURIComponent("https://verifier.example/response") + "&nonce=n1");
    equal("a redirect_uri: link's plain parameters are read as a plain request",
        [plainLink.ok, plainLink.kind, plainLink.params.plain.nonce], [true, "plain", "n1"]);
    const extra = Oid4vp.parseLink(`openid4vp://?${query}&flow=qr`);
    check("a link parameter this page does not read is a finding, not a refusal",
        extra.ok === true && extra.findings.some((finding) => finding.includes("\"flow\"")), JSON.stringify(extra.findings));
    // a plain redirect_uri: link is the request itself, so its parameters are read, not "not read"; the ones a request
    // does not define are reported once, by the request check, and the ones it does define are not reported at all
    const plainFull = "openid4vp://?client_id=" + encodeURIComponent(redirectClientId)
        + "&response_uri=" + encodeURIComponent("https://verifier.example/response") + "&nonce=n1&state=s1"
        + "&response_type=vp_token&response_mode=direct_post&dcql_query=" + encodeURIComponent(JSON.stringify({ credentials: [] }));
    const plainRead = Oid4vp.parseLink(plainFull);
    equal("a plain redirect_uri: link raises no link-level \"does not read\" finding for the request's own parameters",
        [plainRead.ok, plainRead.kind, plainRead.findings], [true, "plain", []]);
    const plainChecked = await Oid4vp.checkRequest({ plain: plainRead.params.plain, link: { scheme: plainRead.scheme,
        kind: plainRead.kind, clientId: plainRead.params.clientId, findings: plainRead.findings }, pageUrl: PUBLIC_PAGE, now: NOW });
    equal("and the checked request's only finding is that it is unsigned",
        plainChecked.ok ? plainChecked.findings.map((finding) => finding.split(":")[0]) : plainChecked.message,
        ["this request is unsigned"]);
    const plainExtra = Oid4vp.parseLink(plainFull + "&flow=qr");
    const plainExtraChecked = await Oid4vp.checkRequest({ plain: plainExtra.params.plain, link: { scheme: plainExtra.scheme,
        kind: plainExtra.kind, clientId: plainExtra.params.clientId, findings: plainExtra.findings }, pageUrl: PUBLIC_PAGE, now: NOW });
    equal("a parameter no request defines is reported once, by the request check, and only that one",
        plainExtraChecked.ok ? plainExtraChecked.findings.filter((finding) => finding.includes("does not read")) : plainExtraChecked.message,
        ["the request carries 1 parameter(s) this page does not read: flow."]);

    // the form the hosted Multipaz verifier's begin answer carries: its scheme (`haip-vp://`) with the fragment it built
    // (`://?…`) appended. WHATWG URL parsing refuses it as written, and the captured answer is why it is folded away.
    const multipazBegin = JSON.parse(readFileSync(resolve(HOSTED_DIR, "mp-begin-response.json"), "utf8"));
    check("the begin answer's uri is the doubled-separator form", /^haip-vp:\/\/:\/\/\?/.test(multipazBegin.uri), multipazBegin.uri);
    const doubledLink = Oid4vp.parseLink(multipazBegin.uri);
    equal("and it is read as the haip-vp request_uri link it stands for", [doubledLink.ok, doubledLink.kind, doubledLink.scheme,
        doubledLink.params.clientId, doubledLink.params.requestUri], [true, "request_uri", "haip-vp",
        "x509_san_dns:verifier.multipaz.org", "https://verifier.multipaz.org/verifier/openid4vpRequest?sessionId=kC67qddJ7k_Ut_X9"]);
    equal("with a finding that says so", doubledLink.findings.filter((finding) => /separator is doubled/.test(finding)).length, 1);
    const eudiInit = JSON.parse(readFileSync(resolve(HOSTED_DIR, "eudi-init-get.json"), "utf8"));
    const eudiLink = Oid4vp.parseLink(eudiInit.authorization_request_uri);
    equal("the hosted EUDI init answer's authorization_request_uri is read as it stands",
        [eudiLink.ok, eudiLink.scheme, eudiLink.params.clientId === eudiInit.client_id,
            eudiLink.params.requestUri === eudiInit.request_uri], [true, "haip-vp", true, true]);
    equal("the post form's init answer too", Oid4vp.parseLink(JSON.parse(readFileSync(resolve(HOSTED_DIR, "eudi-init-post.json"),
        "utf8")).authorization_request_uri).params.requestUriMethod, "post");

    const refusesLink = (label, text, fragment) => {
        const result = Oid4vp.parseLink(text);
        check(`${label}: refused`, result.ok === false && fragment.test(String(result.message)),
            result.ok ? "it was accepted" : result.message);
    };
    refusesLink("a link with neither request_uri nor request", "openid4vp://?client_id=x509_san_dns:verifier.example",
        /neither request_uri nor request/);
    refusesLink("a link carrying both request and request_uri",
        "openid4vp://?request=" + jar(withMembers({})) + "&request_uri=" + encodeURIComponent(requestUri),
        /both request and request_uri/);
    refusesLink("a link over 8 KiB", "openid4vp://?request_uri=" + encodeURIComponent("https://verifier.example/" + "a".repeat(9000)),
        /8 KiB limit/);
    refusesLink("a scheme that is not a wallet invocation scheme", "ftp://verifier.example/request",
        /not a wallet invocation scheme/);
    refusesLink("request_uri_method=put", `openid4vp://?${query}&request_uri_method=put`, /accepts get or post/);
    refusesLink("a parameter that appears twice (RFC 6749 section 3.1)", `openid4vp://?${query}&client_id=x509_hash:abc`,
        /more than once/);
    refusesLink("an empty field", "   ", /the field is empty/);
    refusesLink("neither a link nor a request object", "please present your licence", /neither a link nor a request object/);
    refusesLink("a doubled separator on an https link (only the wallet schemes are folded)",
        "https://://?request_uri=" + encodeURIComponent(requestUri), /not a wallet invocation scheme|neither a link/);

    // Plan 4.4's two limits are for two different things: an invocation link is at most 8 KiB, and a request object at
    // most 64 KiB. A standalone compact JWS is a request object, so it is recognised first and held to the 64 KiB limit;
    // applying the link limit to it refused EUDI's captured object (~23 KB), which is the one the paste field exists for.
    const eudiObject = readFileSync(resolve(HOSTED_DIR, "eudi-request-get.jwt"), "utf8").trim();
    check("the captured EUDI request object is over the 8 KiB an invocation link may be", eudiObject.length > 8 * 1024,
        String(eudiObject.length));
    const eudiPastedLink = Oid4vp.parseLink(eudiObject);
    equal("a standalone compact JWS of ~23 KB is read as a request object by value, not refused for its size",
        eudiPastedLink.ok ? [eudiPastedLink.kind, eudiPastedLink.params.request === eudiObject] : eudiPastedLink.message,
        ["by_value", true]);
    refusesLink("a request object over 64 KiB", "a".repeat(64 * 1024) + ".b.c", /request object is 65540 bytes, over the 64 KiB limit/);

});

await section("27. fetching the request object, once (plan 4.4)", async () => {
    const requestUri = "https://verifier.example/request.jwt/1";
    const text = jar(withMembers({}));

    const get = scriptedFetch({ [requestUri]: { status: 200, body: text, contentType: "application/oauth-authz-req+jwt" } });
    const fetched = new Set();
    const answer = await Oid4vp.fetchRequestObject({ requestUri, method: "get", pageUrl: PUBLIC_PAGE, fetched, fetchImpl: get.impl });
    equal("a 200 answer is read", [answer.ok, answer.text, answer.via], [true, text, "direct"]);
    equal("one GET, with the JWT Accept header and redirect: \"error\"",
        [get.calls.length, get.calls[0].method, get.calls[0].headers.Accept, get.calls[0].redirect, get.calls[0].body],
        [1, "GET", "application/oauth-authz-req+jwt", "error", undefined]);
    const again = await Oid4vp.fetchRequestObject({ requestUri, method: "get", pageUrl: PUBLIC_PAGE, fetched, fetchImpl: get.impl });
    equal("a second fetch of the same request_uri is refused and makes no request",
        [again.ok, again.state, get.calls.length], [false, "alreadyFetched", 1]);
    const withFragment = await Oid4vp.fetchRequestObject({ requestUri: requestUri + "#frag", pageUrl: PUBLIC_PAGE, fetched,
        fetchImpl: get.impl });
    equal("the fetched-once set is keyed by the URL without its fragment (RFC 3986 3.5)",
        [withFragment.ok, withFragment.state, get.calls.length], [false, "alreadyFetched", 1]);

    const nonce = "wallet-nonce-".padEnd(43, "x");
    const post = scriptedFetch({ [requestUri]: { status: 200, body: text, contentType: "application/oauth-authz-req+jwt" } });
    const posted = await Oid4vp.fetchRequestObject({ requestUri, method: "post", walletNonce: nonce, pageUrl: PUBLIC_PAGE,
        fetched: new Set(), fetchImpl: post.impl });
    const form = post.calls[0].body;
    equal("a posted request carries wallet_nonce and nothing else, form-encoded",
        [posted.ok, post.calls[0].method, post.calls[0].headers["Content-Type"],
            form instanceof URLSearchParams ? [...form.keys()] : "not a form", form.get("wallet_nonce")],
        [true, "POST", "application/x-www-form-urlencoded", ["wallet_nonce"], nonce]);
    equal("and it still asks for the JWT media type", post.calls[0].headers.Accept, "application/oauth-authz-req+jwt");

    for (const status of [404, 500]) {
        const failing = scriptedFetch({ [requestUri]: { status, body: "no" } });
        const refused = await Oid4vp.fetchRequestObject({ requestUri, pageUrl: PUBLIC_PAGE, fetched: new Set(), fetchImpl: failing.impl });
        check(`a ${status} answer stops the process (VP 5.10.2)`,
            refused.ok === false && new RegExp("answered " + status).test(refused.message), refused.message);
    }
    // a success that is not 200 stops the process too, but it is not an HTTP error, and the message does not call it one
    const noContent = scriptedFetch({ [requestUri]: { status: 204, body: "" } });
    const refused204 = await Oid4vp.fetchRequestObject({ requestUri, pageUrl: PUBLIC_PAGE, fetched: new Set(), fetchImpl: noContent.impl });
    check("a 204 answer stops the process, named as a success that is not 200 rather than as an HTTP error",
        refused204.ok === false && /answered 204, a success that is not 200/.test(refused204.message)
            && !/HTTP error/.test(refused204.message), refused204.message);
    // a byte order mark is not part of a compact JWS (RFC 7515 7.1): it is kept in the text, not silently dropped, so the
    // checks see the bytes the verifier sent and refuse them
    const withBom = scriptedFetch({ [requestUri]: { status: 200, body: "\uFEFF" + text, contentType: "application/oauth-authz-req+jwt" } });
    const bomRead = await Oid4vp.fetchRequestObject({ requestUri, pageUrl: PUBLIC_PAGE, fetched: new Set(), fetchImpl: withBom.impl });
    equal("a body that starts with a UTF-8 byte order mark keeps it in the text it hands on",
        [bomRead.ok, bomRead.ok && bomRead.text.charCodeAt(0), bomRead.ok && bomRead.text.slice(1) === text], [true, 0xfeff, true]);
    refusesWith("and that text is refused by the request checks, not read as the JWS after it",
        await checkRequestOf(bomRead.text), "R1", /not base64url JSON/);
    const redirecting = scriptedFetch({ [requestUri]: "throw" });
    const redirected = await Oid4vp.fetchRequestObject({ requestUri, pageUrl: PUBLIC_PAGE, fetched: new Set(), fetchImpl: redirecting.impl });
    equal("a redirect is an explicit unreachable state, never a fetch of where it points (redirect: \"error\")",
        [redirected.ok, redirected.state], [false, "unreachable"]);
    check("and the state says what to do about a verifier without CORS, offering the paste field",
        /CORS/.test(redirected.message) && /pasted/.test(redirected.message), redirected.message);

    const insecure = scriptedFetch({});
    equal("an http request_uri on an https page is refused before any request",
        [(await Oid4vp.fetchRequestObject({ requestUri: "http://verifier.example/r", pageUrl: PUBLIC_PAGE,
            fetched: new Set(), fetchImpl: insecure.impl })).ok, insecure.calls.length], [false, 0]);
    const local = scriptedFetch({ "http://localhost:8090/request.jwt": { status: 200, body: text, contentType: "application/jwt" } });
    equal("and it is allowed while the page itself is served from localhost",
        (await Oid4vp.fetchRequestObject({ requestUri: "http://localhost:8090/request.jwt", pageUrl: LOCAL_PAGE,
            fetched: new Set(), fetchImpl: local.impl })).ok, true);

    // plan 4.4's request-object limit, which a verifier does not get to decide: Content-Length is checked first, and a
    // body that declares none is read chunk by chunk and abandoned at the cap rather than read whole first
    const declared = scriptedFetch({ [requestUri]: { status: 200, body: "a".repeat(64 * 1024 + 1), contentLength: 64 * 1024 + 1 } });
    const tooLargeDeclared = await Oid4vp.fetchRequestObject({ requestUri, pageUrl: PUBLIC_PAGE, fetched: new Set(),
        fetchImpl: declared.impl });
    check("a declared Content-Length over 64 KiB is refused before a byte of the body is read",
        tooLargeDeclared.ok === false && /64 KiB limit/.test(tooLargeDeclared.message), tooLargeDeclared.message);
    const reading = scriptedFetch({ [requestUri]: { status: 200, body: "a".repeat(64 * 1024 + 1) } });
    const tooLargeStreamed = await Oid4vp.fetchRequestObject({ requestUri, pageUrl: PUBLIC_PAGE, fetched: new Set(), fetchImpl: reading.impl });
    check("a body with no declared length is refused at the cap",
        tooLargeStreamed.ok === false && /64 KiB limit/.test(tooLargeStreamed.message), tooLargeStreamed.message);
    const chunked = scriptedFetch({ [requestUri]: { status: 200, body: ["a".repeat(40 * 1024), "b".repeat(40 * 1024)] } });
    const overChunks = await Oid4vp.fetchRequestObject({ requestUri, pageUrl: PUBLIC_PAGE, fetched: new Set(), fetchImpl: chunked.impl });
    check("the cap counts the whole stream, not one chunk", overChunks.ok === false && /64 KiB limit/.test(overChunks.message),
        overChunks.message);
    check("and no body is ever read through answer.text(), on any of those", declared.counted.textCalls === 0
        && reading.counted.textCalls === 0 && chunked.counted.textCalls === 0 && get.counted.textCalls === 0,
        [declared.counted.textCalls, reading.counted.textCalls, chunked.counted.textCalls, get.counted.textCalls].join(","));
    const notUtf8 = scriptedFetch({ [requestUri]: { status: 200, body: [new Uint8Array([0xff, 0xfe])] } });
    const undecodable = await Oid4vp.fetchRequestObject({ requestUri, pageUrl: PUBLIC_PAGE, fetched: new Set(), fetchImpl: notUtf8.impl });
    check("a body that is not UTF-8 is refused, not decoded leniently", undecodable.ok === false && /not UTF-8/.test(undecodable.message),
        undecodable.message);
});

await section("28. the request checks R1-R11 and the findings (plan 4.5)", async () => {
    const good = await checkRequestOf(jar(withMembers({})));
    equal("the control request passes every check", [good.ok, good.error, good.card.chainLength], [true, null, 1]);
    equal("its card names the client_id and the leaf's subject and issuer",
        [good.card.clientId, good.card.subject.map((a) => a.short).join(","), good.card.issuer.map((a) => a.short).join(",")],
        ["x509_san_dns:verifier.example", "C,O,CN", "C,O,CN"]);
    check("its card carries the leaf's and the topmost certificate's SHA-256",
        good.card.fingerprints.leaf === await X509.fingerprintSha256(fixtureDer("verifier"))
            && good.card.fingerprints.top === good.card.fingerprints.leaf, JSON.stringify(good.card.fingerprints));
    equal("the card shows the response_uri's host", good.card.responseUriHost, "verifier.example");
    equal("a request with aud and state raises no finding about them",
        good.findings.filter((finding) => /no aud|no state/.test(finding)), []);

    // R1 and the limits of plan 4.4
    refusesWith("a request object of 64 KiB + 1", await checkRequestOf("a".repeat(64 * 1024 + 1)), "R1", /64 KiB limit/);
    refusesWith("a request object that is not three parts", await checkRequestOf("only.two"), "R1", /not a compact JWS of three parts/);
    refusesWith("a request object whose payload is not JSON", await checkRequestOf("eyJ0eXAiOiJvYXV0aC1hdXRoei1yZXErand0In0.bm90IGpzb24.sig"),
        "R1", /not base64url JSON/);
    refusesWith("a 6-certificate x5c", await checkRequestOf(jar(withMembers({}), { x5c: new Array(6).fill(x5cOf("verifier")) })),
        "R1", /6 certificates, over the limit of 5/);
    refusesWith("a DCQL query with 21 credential queries",
        await checkRequestOf(jar(withMembers({ dcql_query: { credentials: Array.from({ length: 21 }, (_, index) =>
            ({ id: "q" + index, format: "mso_mdoc", meta: { doctype_value: DOC_TYPE } })) } }))),
        "R1", /21 credential queries, over the limit of 20/);
    refusesWith("a credential query with 101 claims",
        await checkRequestOf(jar(withMembers({ dcql_query: { credentials: [{ id: "q1", format: "mso_mdoc",
            meta: { doctype_value: DOC_TYPE }, claims: new Array(101).fill({ path: [MDL_NAMESPACE, "family_name"] }) }] } }))),
        "R1", /101 claims, over the limit of 100/);
    let deep = {};
    for (let level = 0, cursor = deep; level < 20; level++) { cursor.next = {}; cursor = cursor.next; }
    refusesWith("a request object nested more than 16 levels", await checkRequestOf(jar(withMembers({ extension: deep }))),
        "R1", /over the limit of 16/);
    // plan 4.4's 16 levels hold for the JOSE header as well as the payload (review round 6: an unknown header member
    // nesting 30 objects passed, because only the payload was measured). The page counts the document itself as level
    // 1 and a scalar as a level of its own, so `levels(n)` is a member value n levels deep and puts its document at n + 1.
    const levels = (n) => (n <= 1 ? 0 : { d: levels(n - 1) });
    equal("a JOSE header 16 levels deep (an unknown member 15 deep) is accepted",
        (await checkRequestOf(jar(withMembers({}), { header: { ext: levels(15) } }))).ok, true);
    refusesWith("a JOSE header 17 levels deep", await checkRequestOf(jar(withMembers({}), { header: { ext: levels(16) } })),
        "R1", /JOSE header nests 17 levels, over the limit of 16/);
    let reviewerHeader = 0;
    for (let level = 0; level < 30; level++) reviewerHeader = { a: reviewerHeader };
    refusesWith("the reviewer's correctly signed request with 30 nested objects in an unknown header member",
        await checkRequestOf(jar(withMembers({}), { header: { unknown: reviewerHeader } })), "R1",
        /JOSE header nests 17 levels, over the limit of 16/);
    equal("a payload 16 levels deep (an unknown member 15 deep) is accepted",
        (await checkRequestOf(jar(withMembers({ extension: levels(15) })))).ok, true);
    refusesWith("a payload 17 levels deep", await checkRequestOf(jar(withMembers({ extension: levels(16) }))),
        "R1", /payload nests 17 levels, over the limit of 16/);

    // R2: the JWS type VP section 5 requires
    refusesWith("a request object with no typ", await checkRequestOf(jar(withMembers({}), { header: { typ: undefined } })),
        "R2", /typ is absent/);
    refusesWith("typ JWT", await checkRequestOf(jar(withMembers({}), { header: { typ: "JWT" } })), "R2", /"JWT"/);
    refusesWith("typ in another case", await checkRequestOf(jar(withMembers({}), { header: { typ: "OAUTH-AUTHZ-REQ+JWT" } })),
        "R2", /OAUTH-AUTHZ-REQ\+JWT/);

    // R1: the JWS crit header (RFC 7515 section 4.1.11). This page understands no JWS extension, so a crit ends it, and
    // a crit that is not a non-empty array of names is refused for being that. `crit: ["b64"], b64: false` is RFC 7797's
    // unencoded payload: the signature is then over bytes the payload's meaning does not describe, which is exactly what
    // 4.1.11 exists to prevent a reader from walking into.
    refusesWith("a crit the page does not understand",
        await checkRequestOf(jar(withMembers({}), { header: { crit: ["foo"] } })), "R1", /understands no JWS extension/);
    refusesWith("crit [\"b64\"] with b64:false (RFC 7797)",
        await checkRequestOf(jar(withMembers({}), { header: { crit: ["b64"], b64: false } })), "R1", /\["b64"\]/);
    refusesWith("a crit that is not an array",
        await checkRequestOf(jar(withMembers({}), { header: { crit: "b64" } })), "R1", /non-empty array of header names/);
    refusesWith("an empty crit", await checkRequestOf(jar(withMembers({}), { header: { crit: [] } })), "R1",
        /non-empty array of header names/);
    refusesWith("a crit with a non-string entry",
        await checkRequestOf(jar(withMembers({}), { header: { crit: [1] } })), "R1", /non-empty array of header names/);

    // R3 and R4: the link's and the object's client_id, and the echoed wallet_nonce (VP 5.10.1)
    refusesWith("a link whose client_id differs from the request object's",
        await checkRequestOf(jar(withMembers({})), { link: linkParams({ clientId: "x509_san_dns:other.example" }) }),
        "R3", /must be identical/);
    refusesWith("wallet_nonce missing in the request object",
        await checkRequestOf(jar(withMembers({})), { link: linkParams({ walletNonce: "sent-by-the-wallet" }) }),
        "R4", /carries none/);
    refusesWith("wallet_nonce different in the request object",
        await checkRequestOf(jar(withMembers({ wallet_nonce: "another" })), { link: linkParams({ walletNonce: "sent-by-the-wallet" }) }),
        "R4", /carries "another"/);
    equal("the echoed wallet_nonce is accepted",
        (await checkRequestOf(jar(withMembers({ wallet_nonce: "sent-by-the-wallet" })),
            { link: linkParams({ walletNonce: "sent-by-the-wallet" }) })).ok, true);

    // R5: the audience and the object's own lifetime (VP 5.8, RFC 9101 10.2)
    refusesWith("aud https://other.example", await checkRequestOf(jar(withMembers({ aud: "https://other.example" }))),
        "R5", /static discovery/);
    refusesWith("exp in the past", await checkRequestOf(jar(withMembers({ exp: Math.floor(NOW.getTime() / 1000) - 1 }))),
        "R5", /expired at/);
    refusesWith("iat more than five minutes ahead",
        await checkRequestOf(jar(withMembers({ iat: Math.floor(NOW.getTime() / 1000) + 301 }))), "R5", /more than 5 minutes ahead/);
    equal("iat 299 seconds ahead is accepted, inside the five-minute skew",
        (await checkRequestOf(jar(withMembers({ iat: Math.floor(NOW.getTime() / 1000) + 299 })))).ok, true);
    const noAud = await checkRequestOf(jar(withMembers({ aud: undefined })));
    check("no aud is a finding, not a refusal (Multipaz sends none)",
        noAud.ok === true && noAud.findings.some((finding) => finding.startsWith("no aud")), JSON.stringify(noAud.findings));
    const noState = await checkRequestOf(jar(withMembers({ state: undefined })));
    check("no state is a finding", noState.ok === true && noState.findings.some((finding) => finding.startsWith("no state")),
        JSON.stringify(noState.findings));

    // R6 and R7: the client identifier bound to the certificate, and the JWS signed with its key (VP 5.9.3)
    refusesWith("x509_san_dns:verifier.example signed by the other.example leaf",
        await checkRequestOf(jar(withMembers({}), { keyName: "other" })), "R6",
        /dNSName subject alternative names are \[other.example\]/);
    refusesWith("a tampered JAR signature under x509_san_dns", await checkRequestOf(jar(withMembers({}), { tamper: true })),
        "R6", /does not verify with the leaf certificate's public key/);
    refusesWith("x509_san_dns with no x5c", await checkRequestOf(jar(withMembers({}), { x5c: null })), "R6", /carries no x5c/);
    refusesWith("an x509_san_dns value that is not a DNS name",
        await checkRequestOf(jar(withMembers({ client_id: "x509_san_dns:not a name" })),
            { link: linkParams({ clientId: "x509_san_dns:not a name" }) }), "R6", /is not a DNS name/);
    const otherHash = "x509_hash:" + leafHashOf("other");
    refusesWith("x509_hash of another certificate",
        await checkRequestOf(jar(withMembers({ client_id: otherHash })), { link: linkParams({ clientId: otherHash }) }),
        "R7", /the SHA-256 of the leaf certificate in x5c is/);
    const verifierHash = "x509_hash:" + leafHashOf("verifier");
    refusesWith("a tampered JAR signature under x509_hash",
        await checkRequestOf(jar(withMembers({ client_id: verifierHash }), { tamper: true }),
            { link: linkParams({ clientId: verifierHash }) }), "R7", /does not verify/);
    refusesWith("an x509_hash value that is not 43 characters",
        await checkRequestOf(jar(withMembers({ client_id: "x509_hash:short" })), { link: linkParams({ clientId: "x509_hash:short" }) }),
        "R7", /not the 43-character base64url SHA-256/);

    // R9: the prefixes this wallet refuses (VP 5.9.3, D-P5-03-9)
    for (const [label, clientId, fragment] of [
        ["the origin: prefix", "origin:https://verifier.example", /MUST NOT accept it/],
        ["a signed redirect_uri: request", "redirect_uri:https://verifier.example/response", /cannot be used with a signed request/],
        ["the decentralized_identifier: prefix", "decentralized_identifier:did:web:verifier.example", /not supported by this demo wallet/],
        ["the verifier_attestation: prefix", "verifier_attestation:abc", /not supported by this demo wallet/],
        ["the openid_federation: prefix", "openid_federation:https://verifier.example", /not supported by this demo wallet/],
        ["a pre-registered client_id (no prefix)", "demo-verifier", /pre-registered/],
    ]) {
        refusesWith(label, await checkRequestOf(jar(withMembers({ client_id: clientId })), { link: linkParams({ clientId }) }),
            "R9", fragment);
    }

    // R10: the algorithm, and the chain
    refusesWith("alg: none", await checkRequestOf(jar(withMembers({}), { header: { alg: "none" }, sign: false })),
        "R10", /alg: none is not a signature/);
    refusesWith("alg: ES256K", await checkRequestOf(jar(withMembers({}), { header: { alg: "ES256K" } })), "R10", /verifies ES256/);
    refusesWith("an empty third part under a valid alg", await checkRequestOf(jar(withMembers({}), { sign: false })),
        "R1", /third part is empty/);
    refusesWith("an expired leaf", await checkRequestOf(jar(withMembers({}),
        { keyName: "expired", x5c: [x5cOf("expired"), x5cOf("ca")] })), "R10", /is expired/);
    refusesWith("a leaf that is not valid yet", await checkRequestOf(jar(withMembers({}),
        { keyName: "future", x5c: [x5cOf("future"), x5cOf("ca")] })), "R10", /not valid yet/);
    refusesWith("a chain whose second certificate has the issuer's name and not its key",
        await checkRequestOf(jar(withMembers({}), { x5c: [x5cOf("verifier"), x5cOf("ca-twin")] })), "R10",
        /is not signed by certificate 1/);
    refusesWith("a chain whose second certificate is another CA",
        await checkRequestOf(jar(withMembers({}), { keyName: "leaf-under-intermediate",
            x5c: [x5cOf("leaf-under-intermediate"), x5cOf("ca")] })), "R10", /does not link/);
    refusesWith("a certificate that does not parse",
        await checkRequestOf(jar(withMembers({}), { x5c: [Buffer.from("not a certificate").toString("base64")] })),
        "R10", /does not parse as an X.509 certificate/);
    refusesWith("an x5c entry encoded as base64url",
        await checkRequestOf(jar(withMembers({}), { x5c: ["AAAA-_AA"] })), "R10", /requires base64, not base64url/);
    const chain3 = await checkRequestOf(jar(withMembers({}),
        { keyName: "leaf-under-intermediate", x5c: [x5cOf("leaf-under-intermediate"), x5cOf("intermediate"), x5cOf("ca")] }));
    equal("a three-certificate chain that links is accepted", [chain3.ok, chain3.card.chainLength], [true, 3]);
    equal("its card shows the topmost certificate's fingerprint, which is the CA's",
        chain3.card.fingerprints.top, await X509.fingerprintSha256(fixtureDer("ca")));
    for (const [label, alg, keyName] of [["ES384", "ES384", "p384-leaf"], ["ES512", "ES512", "p521-leaf"],
        ["RS256", "RS256", "rsa-leaf"], ["PS256", "PS256", "rsa-leaf"]]) {
        const signed = await checkRequestOf(jar(withMembers({}), { alg, keyName }));
        equal(`a JAR signed with ${label} verifies with its chain`, signed.ok, true);
    }
    const selfSigned = await checkRequestOf(jar(withMembers({}), { keyName: "self-signed" }));
    check("a self-signed leaf is a finding, not a refusal (HAIP 1.0 section 5)",
        selfSigned.ok === true && selfSigned.findings.some((finding) => finding.includes("is self-signed")),
        JSON.stringify(selfSigned.findings));
    check("and the card labels the chain as one certificate", selfSigned.card.chainLength === 1);

    // R8: the response_uri and the host its prefix permits (VP 5.9.3, 8.2)
    refusesWith("response_uri on other.example under x509_san_dns:verifier.example",
        await checkRequestOf(jar(withMembers({ response_uri: "https://other.example/response" }))),
        "R8", /response_uri is on other.example/);
    refusesWith("response_uri over http on an https page",
        await checkRequestOf(jar(withMembers({ response_uri: "http://verifier.example/response" }))),
        "R8", /http is allowed only while this page is served from localhost/);
    equal("the same response_uri is accepted while the page is served from localhost",
        (await checkRequestOf(jar(withMembers({ response_uri: "http://verifier.example/response" })), { pageUrl: LOCAL_PAGE })).ok,
        true);
    refusesWith("a request object with no response_uri", await checkRequestOf(jar(withMembers({ response_uri: undefined }))),
        "R8", /carries no response_uri/);
    refusesWith("a response_uri with userinfo",
        await checkRequestOf(jar(withMembers({ response_uri: "https://user:secret@verifier.example/response" }))), "R8",
        /user name or password/);

    // R10: the CA requirements of RFC 5280 4.2 and 6.1.4. Each variant below carries the CA's own subject name,
    // so the chain reaches the CA checks rather than the name check, which run before any signature is tried.
    refusesWith("an issuer certificate that says cA:FALSE",
        await checkRequestOf(jar(withMembers({}), { x5c: [x5cOf("verifier"), x5cOf("nonca")] })), "R10", /is not a CA/);
    refusesWith("a CA whose keyUsage omits keyCertSign",
        await checkRequestOf(jar(withMembers({}), { x5c: [x5cOf("verifier"), x5cOf("nokeycertsign")] })), "R10",
        /without keyCertSign/);
    refusesWith("an issuer certificate with an unknown critical extension",
        await checkRequestOf(jar(withMembers({}), { x5c: [x5cOf("verifier"), x5cOf("unknown-critical")] })), "R10",
        /1\.2\.3\.4\.5\.6\.7/);
    refusesWith("a chain one CA longer than the top certificate permits",
        await checkRequestOf(jar(withMembers({}), { keyName: "leaf-under-intermediate",
            x5c: [x5cOf("leaf-under-intermediate"), x5cOf("intermediate"), x5cOf("tight-pathlen")] })), "R10",
        /pathLenConstraint/);
    refusesWith("an RSA leaf under 2048 bits (RFC 7518 3.3)",
        await checkRequestOf(jar(withMembers({}), { alg: "RS256", keyName: "rsa-small-leaf",
            x5c: [x5cOf("rsa-small-leaf"), x5cOf("rsa-small-ca")] })), "R10", /1024 bits; RS256 requires 2048 or more/);
    equal("a leaf certificate signed with RSA-PSS still verifies as a chain link",
        (await checkRequestOf(jar(withMembers({}), { alg: "RS256", keyName: "rsa-pss-leaf",
            x5c: [x5cOf("rsa-pss-leaf"), x5cOf("rsa-ca")] }))).ok, true);

    // R11: the response type and mode this wallet implements (VP 5.6, 8.2)
    refusesWith("response_type=id_token", await checkRequestOf(jar(withMembers({ response_type: "id_token" }))),
        "R11", /section 5.6 has vp_token/);
    refusesWith("response_type absent (VP 5.1 requires it)",
        await checkRequestOf(jar(withMembers({ response_type: undefined }))), "R11", /section 5.1 requires it/);
    refusesWith("response_mode=query", await checkRequestOf(jar(withMembers({ response_mode: "query" }))),
        "R11", /implements direct_post and direct_post.jwt/);
    refusesWith("response_mode absent (VP 8.2 defaults it to fragment)",
        await checkRequestOf(jar(withMembers({ response_mode: undefined }))), "R11", /defaults to fragment/);

    // the findings of plan 4.5: shown, never blocking
    const haipPlain = await checkRequestOf(jar(withMembers({ response_mode: "direct_post" })), { link: linkParams({ scheme: "haip-vp" }) });
    check("a haip-vp link whose request is not direct_post.jwt is a finding",
        haipPlain.ok === true && haipPlain.findings.some((finding) => finding.startsWith("a haip-vp link")),
        JSON.stringify(haipPlain.findings));
    const mediaType = await checkRequestOf(jar(withMembers({})), { contentType: "application/json" });
    check("a request object served as application/json is a finding",
        mediaType.ok === true && mediaType.findings.some((finding) => finding.includes("media type")),
        JSON.stringify(mediaType.findings));
    const genericMedia = await checkRequestOf(jar(withMembers({})), { contentType: "application/jwt" });
    check("application/jwt is a finding too: VP 5.10 names the specific type, and application/jwt is the generic one",
        genericMedia.ok === true
            && genericMedia.findings.some((finding) => finding.includes("media type") && finding.includes("application/jwt")),
        JSON.stringify(genericMedia.findings));
    equal("application/oauth-authz-req+jwt itself raises no media-type finding",
        good.findings.filter((finding) => finding.includes("media type")), []);
    const algValues = await checkRequestOf(jar(withMembers({ client_metadata: { vp_formats_supported:
        { mso_mdoc: { issuerauth_alg_values: [-9] } } } })), { keptIssuerAuthAlgs: [-7] });
    check("issuerauth_alg_values that do not list the held credential's algorithm is a finding",
        algValues.ok === true && algValues.findings.some((finding) => finding.includes("issuerauth_alg_values")),
        JSON.stringify(algValues.findings));
    const requestHost = await checkRequestOf(jar(withMembers({})), { link: linkParams({ requestUri: "https://elsewhere.example/r" }) });
    check("a request_uri on a host that is not the client's DNS name is a finding (VP 15.8.1)",
        requestHost.ok === true && requestHost.findings.some((finding) => finding.startsWith("the request_uri is on")),
        JSON.stringify(requestHost.findings));
    const unknown = await checkRequestOf(jar(withMembers({ presentation_definition: { id: "x" } })));
    check("a request parameter this page does not read is a finding",
        unknown.ok === true && unknown.findings.some((finding) => finding.includes("presentation_definition")),
        JSON.stringify(unknown.findings));
    const missingClientId = await checkRequestOf(jar(withMembers({})), { link: linkParams({ clientId: undefined }) });
    check("a link that named no client_id says so in the findings, and the object's is used",
        missingClientId.ok === true && missingClientId.request.clientId === "x509_san_dns:verifier.example"
            && missingClientId.findings.some((finding) => finding.includes("named no client_id")),
        JSON.stringify(missingClientId.findings));
    const pastedObject = await checkRequestOf(jar(withMembers({})), { link: { scheme: null, kind: "by_value", findings: [] } });
    check("a request object pasted by itself words its no-client_id finding for what happened, not for a link",
        pastedObject.ok === true && pastedObject.findings.some((finding) => finding.startsWith("this request object was pasted"))
            && !pastedObject.findings.some((finding) => finding.includes("the link named no client_id")),
        JSON.stringify(pastedObject.findings));

    // a redirect_uri: request, which cannot be signed, through the plain path
    const redirectClientId = "redirect_uri:https://verifier.example/response";
    const plainParams = { client_id: redirectClientId, response_uri: "https://verifier.example/response", nonce: "n1",
        state: "s1", response_type: "vp_token", response_mode: "direct_post", dcql_query: { credentials: [] } };
    const plain = await Oid4vp.checkRequest({
        plain: plainParams,
        link: linkParams({ clientId: redirectClientId, kind: "plain" }),
        pageUrl: PUBLIC_PAGE,
        now: NOW,
    });
    equal("a redirect_uri: request's plain parameters are accepted, unsigned", [plain.ok, plain.request.signed], [true, false]);
    check("and the findings say the request is unsigned", plain.findings.some((finding) => finding.includes("unsigned")),
        JSON.stringify(plain.findings));
    const plainElsewhere = await Oid4vp.checkRequest({
        plain: Object.assign({}, plainParams, { response_uri: "https://other.example/response" }),
        link: linkParams({ clientId: redirectClientId, kind: "plain" }), pageUrl: PUBLIC_PAGE, now: NOW,
    });
    refusesWith("a redirect_uri: request whose response_uri is not the client_id", plainElsewhere, "R8", /they must be the same URI/);
    // VP 5.9.3: the two are the same URI, not merely the same origin and path
    const plainTrailingSlash = await Oid4vp.checkRequest({
        plain: Object.assign({}, plainParams, { response_uri: "https://verifier.example/response/" }),
        link: linkParams({ clientId: redirectClientId, kind: "plain" }), pageUrl: PUBLIC_PAGE, now: NOW,
    });
    refusesWith("a response_uri that differs from the client_id by one character", plainTrailingSlash, "R8",
        /they must be the same URI/);
    // the limits of plan 4.4 apply to a query string as much as to a payload
    refusesWith("a plain request whose DCQL has 21 credential queries", await Oid4vp.checkRequest({
        plain: Object.assign({}, plainParams, { dcql_query: { credentials: Array.from({ length: 21 }, (_, index) =>
            ({ id: "q" + index, format: "mso_mdoc", meta: { doctype_value: DOC_TYPE } })) } }),
        link: linkParams({ clientId: redirectClientId, kind: "plain" }), pageUrl: PUBLIC_PAGE, now: NOW,
    }), "R1", /21 credential queries/);
    refusesWith("a plain request with no response_type", await Oid4vp.checkRequest({
        plain: Object.assign({}, plainParams, { response_type: undefined }),
        link: linkParams({ clientId: redirectClientId, kind: "plain" }), pageUrl: PUBLIC_PAGE, now: NOW,
    }), "R11", /section 5.1 requires it/);
    const plainWithLinkFindings = await Oid4vp.checkRequest({
        plain: plainParams,
        link: linkParams({ clientId: redirectClientId, kind: "plain", findings: ["the link carried a parameter this page does not read."] }),
        pageUrl: PUBLIC_PAGE, now: NOW,
    });
    check("the link's own findings reach the plain request's panel too",
        plainWithLinkFindings.ok === true
            && plainWithLinkFindings.findings.some((finding) => finding.includes("does not read")),
        JSON.stringify(plainWithLinkFindings.ok ? plainWithLinkFindings.findings : plainWithLinkFindings.message));
});

await section("29. the four error cases, and the button that sends one (plan 4.5, VP 8.5)", async () => {
    const cases = [
        ["no nonce", withMembers({ nonce: undefined }), "invalid_request", /no nonce/],
        ["redirect_uri with direct_post.jwt", withMembers({ redirect_uri: "https://verifier.example/done" }), "invalid_request",
            /redirect_uri together with direct_post.jwt/],
        ["no dcql_query", withMembers({ dcql_query: undefined }), "invalid_request", /carries no dcql_query/],
        ["only a scope", withMembers({ dcql_query: undefined, scope: "org.iso.18013.5.1.mDL" }), "invalid_scope", /only the scope/],
        ["transaction_data", withMembers({ transaction_data: ["a"] }), "invalid_transaction_data", /does not process transaction_data/],
    ];
    for (const [label, members, error, fragment] of cases) {
        const checked = await checkRequestOf(jar(members));
        check(`${label}: the checks pass and the wallet owes an error response`,
            checked.ok === true && checked.error !== null && checked.error.error === error, JSON.stringify(checked.error));
        check(`${label}: the error names the reason`,
            checked.ok === true && fragment.test(checked.error.description), checked.ok ? JSON.stringify(checked.error) : checked.message);
    }

    // and on the page, once per case: the error block with its button, and the form the press sends
    for (const [label, members, error] of cases) {
        const wallet = openWallet(new FakeIndexedDB(), {
            clock: NOW,
            respond: (request) => (request.method === "POST" ? { status: 200, body: "{}" } : undefined),
        });
        check(`${label}: the wallet page's scripts ran`, wallet.scriptError === null,
            wallet.scriptError && String(wallet.scriptError.stack));
        const answered = (request) => request.method === "POST" && request.url === "https://verifier.example/response";
        await waitFor(() => wallet.el("readRequest").disabled === false);
        wallet.el("requestText").value = jar(members);
        await wallet.el("readRequest").fire("click");
        await waitFor(() => wallet.el("verifierCard").hidden === false);
        equal(`${label}: the card is shown, with the error beside it`,
            [wallet.el("verifierCard").hidden, wallet.el("requestError").hidden], [false, false]);
        equal(`${label}: the error block names the error`,
            wallet.el("errorSummary").textContent.startsWith(error + ": "), true);
        equal(`${label}: nothing has been sent to response_uri before the press`, wallet.requests.filter(answered).length, 0);
        await wallet.el("sendError").fire("click");
        const sent = wallet.requests.filter(answered);
        equal(`${label}: the press sends exactly one POST to response_uri`, sent.length, 1);
        equal(`${label}: it carries error, error_description and state as a form`,
            [sent[0].headers["Content-Type"], sent[0].body.get("error"),
                sent[0].body.get("error_description").length > 0, sent[0].body.get("state")],
            ["application/x-www-form-urlencoded", error, true, "state-p503c"]);
        check(`${label}: and the page reports the verifier's answer`, /answered 200/.test(wallet.el("errorStatus").textContent),
            wallet.el("errorStatus").textContent);
        await wallet.el("sendError").fire("click");
        equal(`${label}: a second press sends nothing`, wallet.requests.filter(answered).length, 1);
    }
});

await section("30. the hosted verifiers' captured request objects (plan 4.12)", async () => {
    // The real bytes: captured once by hand from the two hosted verifiers on 2026-11-16 (hosted/PROVENANCE.md), never
    // fetched by a test. They are read under a faked clock at the capture instant, which is inside the leaves' validity.
    const EUDI_AT = new Date("2026-11-16T05:30:33Z");
    const MULTIPAZ_AT = new Date("2026-11-16T05:31:09Z");
    const leafOf = (text) => {
        const header = JSON.parse(Buffer.from(text.split(".")[0], "base64url"));
        return X509.parse(new Uint8Array(Buffer.from(header.x5c[0], "base64")));
    };
    const eudiRequest = readFileSync(resolve(HOSTED_DIR, "eudi-request-get.jwt"), "utf8").trim();
    const eudiLeaf = leafOf(eudiRequest);
    check("the EUDI request object is about 23 KB, as the live one is", eudiRequest.length > 20000 && eudiRequest.length < 30000,
        String(eudiRequest.length));
    // the property the synthetic shapes missed: a 20-octet serial, which no JavaScript number holds
    equal("its leaf carries a 20-octet serial (RFC 5280 4.1.2.2)", [eudiLeaf.serialBytes.length, eudiLeaf.serialNumber],
        [20, "606F16D48D021AC3A3E68F2E44F636AE3B786699"]);
    equal("its leaf's only subject alternative name is a URI, so x509_hash is the prefix that fits it",
        eudiLeaf.sans, { dnsNames: [], uris: ["https://verifier.eudiw.dev"] });
    const eudiHash = "x509_hash:" + createHash("sha256").update(leafOf(eudiRequest).der).digest("base64url");
    check("and the x509_hash the capture names is the SHA-256 of that leaf",
        eudiHash === JSON.parse(readFileSync(resolve(HOSTED_DIR, "eudi-init-get.json"), "utf8")).client_id, eudiHash);
    const eudi = await checkRequestOf(eudiRequest, { link: linkParams({ clientId: eudiHash, scheme: "haip-vp" }), now: EUDI_AT });
    equal("the captured EUDI JAR passes R1-R11 under the clock it was captured at", [eudi.ok, eudi.error], [true, null]);
    equal("its card shows the leaf's subject, issuer and SHA-256", [eudi.card.subject.map((a) => a.short + "=" + a.value).join(", "),
        eudi.card.issuer.map((a) => a.short + "=" + a.value).join(", "), eudi.card.fingerprints.leaf],
        ["CN=Web Verifier (PROD), C=EU, O=NiScy, 2.5.4.97=LEIXG-529900T8BM49AURSDO55",
            "CN=PID Issuer CA 02, O=EUDI Wallet Reference Implementation, C=EU",
            await X509.fingerprintSha256(eudiLeaf.der)]);
    equal("it raises no finding about aud, state, response_mode or its media type",
        eudi.findings.filter((finding) => /no aud|no state|no response_mode|media type/.test(finding)), []);
    check("its verifier_info registration certificate is decoded and shown, labelled unverified",
        eudi.card.verifierInfo !== null && eudi.card.verifierInfo[0].format === "registration_cert"
            && /"name": "Web Verifier \(PROD\)"/.test(eudi.card.verifierInfo[0].text),
        JSON.stringify(eudi.card.verifierInfo && eudi.card.verifierInfo[0] && eudi.card.verifierInfo[0].text.slice(0, 60)));
    equal("and the response mode it names is read from the object", eudi.request.responseMode, "direct_post.jwt");

    const postRequest = readFileSync(resolve(HOSTED_DIR, "eudi-request-post.jwt"), "utf8").trim();
    // the post form was captured two seconds later: its own iat, which PROVENANCE.md records as its capture instant
    const EUDI_POST_AT = new Date("2026-11-16T05:30:35Z");
    equal("the post-form capture's iat is the instant PROVENANCE.md records for it",
        JSON.parse(Buffer.from(postRequest.split(".")[1], "base64url")).iat * 1000, EUDI_POST_AT.getTime());
    const posted = await checkRequestOf(postRequest, { link: linkParams({ clientId: eudiHash, scheme: "haip-vp",
        requestUriMethod: "post", walletNonce: "capture-wallet-nonce-20261116" }), now: EUDI_POST_AT });
    equal("the captured post-form JAR passes R1-R11 with the wallet_nonce it echoes", [posted.ok, posted.request.walletNonce],
        [true, "capture-wallet-nonce-20261116"]);
    const wrongNonce = await checkRequestOf(postRequest, { link: linkParams({ clientId: eudiHash, scheme: "haip-vp",
        requestUriMethod: "post", walletNonce: "another-nonce" }), now: EUDI_POST_AT });
    refusesWith("and R4 refuses it when the wallet sent another nonce", wrongNonce, "R4", /carries "capture-wallet-nonce-20261116"/);

    const multipazRequest = readFileSync(resolve(HOSTED_DIR, "mp-request.jwt"), "utf8").trim();
    const multipazLeaf = leafOf(multipazRequest);
    equal("the Multipaz capture's leaf carries a 13-octet serial and a dNSName SAN",
        [multipazLeaf.serialBytes.length, multipazLeaf.serialNumber, multipazLeaf.sans],
        [13, "0CDDC57CEE96CA929BD70EE9AB", { dnsNames: ["verifier.multipaz.org"], uris: [] }]);
    const multipaz = await checkRequestOf(multipazRequest, { link: linkParams({
        clientId: "x509_san_dns:verifier.multipaz.org", scheme: "haip-vp" }), now: MULTIPAZ_AT });
    equal("the captured Multipaz JAR passes R1-R11 under the clock it was captured at", [multipaz.ok, multipaz.error], [true, null]);
    check("it raises the findings plan 2.1 records: no aud and no state",
        multipaz.findings.some((finding) => finding.startsWith("no aud"))
            && multipaz.findings.some((finding) => finding.startsWith("no state")), JSON.stringify(multipaz.findings));
    equal("its client_id is the x509_san_dns prefix Multipaz sends", multipaz.request.prefix, "x509_san_dns");
    equal("its response_uri is on the client's DNS name", multipaz.card.responseUriHost, "verifier.multipaz.org");
    equal("and its leaf's critical extendedKeyUsage is read as a known extension, not an unknown one",
        multipazLeaf.unknownCritical, []);
    const stale = await checkRequestOf(multipazRequest, { link: linkParams({ clientId: "x509_san_dns:verifier.multipaz.org",
        scheme: "haip-vp" }), now: new Date("2027-06-01T00:00:00Z") });
    refusesWith("the same captured object three months after its leaf expired", stale, "R10", /is expired/);
});

await section("31. an x5chain only in the protected header is refused (ISO 18013-5 9.1.2.4)", async () => {
    // the protected header carries alg and the chain; the unprotected one is empty, so only one bucket has label 33
    const inProtected = shapedMdl({ protectedRaw: cat(head(5, 2), head(0, 1), head(1, 6), head(0, 33), bstr(DUMMY_DER)),
        unprotectedRaw: () => head(5, 0) });
    equal("readIssuerSigned still reads it from either bucket, and records which one it was (P5-03a's deferral)",
        [Mdoc.readIssuerSigned(inProtected.bytes).issuerAuth.x5chainHeader,
            Mdoc.readIssuerSigned(inProtected.bytes).issuerAuth.x5chain.length], ["protected", 1]);
    let refused = null;
    try {
        Mdoc.issuerChain(inProtected.bytes);
    } catch (error) {
        refused = error.message;
    }
    check("issuerChain refuses that placement, naming the clause",
        refused !== null && /unprotected header/.test(refused) && /9\.1\.2\.4/.test(refused), String(refused));
    check("the refusal is about the header, before any certificate is read (the bytes are not a certificate at all)",
        refused !== null && !/DER|runs past|parse/.test(refused), String(refused));
    const inUnprotected = shapedMdl({});
    equal("an unprotected x5chain is returned as the DER it carries",
        Mdoc.issuerChain(inUnprotected.bytes).map(hex), [hex(DUMMY_DER)]);
    equal("and the recorded bucket is the unprotected one",
        Mdoc.readIssuerSigned(inUnprotected.bytes).issuerAuth.x5chainHeader, "unprotected");
    const recorded = readFileSync(resolve(FIXTURES, "mdl-a.issuersigned"));
    equal("Certify's own IssuerSigned puts its chain in the unprotected header, and issuerChain returns it",
        [Mdoc.readIssuerSigned(recorded).issuerAuth.x5chainHeader, Mdoc.issuerChain(recorded).length], ["unprotected", 1]);
});

await section("32. the wallet page takes a request in (plan 4.4, I9)", async () => {
    const requestUri = "https://verifier.example/request.jwt/1";
    const text = jar(withMembers({}));
    const sameDevice = "https://credentials.example/v1/certify/offer/wallet?client_id=x509_san_dns:verifier.example&request_uri="
        + encodeURIComponent(requestUri);
    const wallet = openWallet(new FakeIndexedDB(), {
        clock: NOW,
        pageUrl: sameDevice,
        respond: (request) => (request.url === requestUri
            ? { status: 200, body: text, contentType: "application/oauth-authz-req+jwt" } : undefined),
    });
    check("the wallet page's scripts ran", wallet.scriptError === null, wallet.scriptError && String(wallet.scriptError.stack));
    const read = await waitFor(() => wallet.el("verifierCard").hidden === false);
    check("a same-device invocation is read on load and its card is shown", read, wallet.el("intakeStatus").textContent);
    equal("the page fetched the request object exactly once", wallet.requests.filter((request) => request.url === requestUri).length, 1);
    equal("the address bar was replaced with the bare wallet URL, so a reload cannot fetch again",
        wallet.replacedUrls, ["/v1/certify/offer/wallet"]);
    equal("nothing was sent to response_uri", wallet.requests.filter((request) => request.url === "https://verifier.example/response").length, 0);
    check("the card says there is no trust list (plan section 6, deviation 1)",
        /No trusted list/.test(wallet.el("noTrustList").textContent), wallet.el("noTrustList").textContent);
    equal("the card's table carries the client_id and both names",
        [wallet.el("verifierTable").textContent.includes("x509_san_dns:verifier.example"),
            wallet.el("verifierTable").textContent.includes("Wallet Fixture Verifier"),
            wallet.el("verifierTable").textContent.includes("Wallet Fixture Verifier CA")], [true, true, true]);

    const before = wallet.requests.length;
    wallet.el("requestText").value = "openid4vp://?client_id=x509_san_dns:verifier.example&request_uri="
        + encodeURIComponent(requestUri);
    await wallet.el("readRequest").fire("click");
    check("a second read of the same request_uri says it was already fetched",
        /already fetched/.test(wallet.el("intakeStatus").textContent), wallet.el("intakeStatus").textContent);
    equal("and nothing is requested", wallet.requests.length - before, 0);

    const fragmentUri = "https://verifier.example/request.jwt/2";
    const fromFragment = openWallet(new FakeIndexedDB(), {
        clock: NOW,
        pageUrl: "https://credentials.example/v1/certify/offer/wallet#://?client_id=x509_san_dns:verifier.example&request_uri="
            + encodeURIComponent(fragmentUri),
        respond: (request) => (request.url === fragmentUri
            ? { status: 200, body: text, contentType: "application/oauth-authz-req+jwt" } : undefined),
    });
    const fragmentRead = await waitFor(() => fromFragment.el("verifierCard").hidden === false);
    check("the `#://?…` form Multipaz produces is read the same way", fragmentRead, fromFragment.el("intakeStatus").textContent);
    equal("and its fragment is taken out of the address bar too", fromFragment.replacedUrls, ["/v1/certify/offer/wallet"]);

    // a page served from localhost (a local stack, the CI jobs): its own scheme is http, which is not a wallet invocation
    // scheme, so the invocation is read from its parameters and not from the page's URL
    const localUri = "http://localhost:8090/request.jwt/4";
    const fromLocal = openWallet(new FakeIndexedDB(), {
        clock: NOW,
        pageUrl: LOCAL_PAGE.href + "?client_id=x509_san_dns:verifier.example&request_uri=" + encodeURIComponent(localUri),
        respond: (request) => (request.url === localUri
            ? { status: 200, body: text, contentType: "application/oauth-authz-req+jwt" } : undefined),
    });
    const localRead = await waitFor(() => fromLocal.el("verifierCard").hidden === false);
    check("a same-device invocation of a page served from http://localhost is read and its card shown", localRead,
        fromLocal.el("intakeStatus").textContent);
    equal("its request object was fetched once, and its address bar cleared",
        [fromLocal.requests.filter((request) => request.url === localUri).length, fromLocal.replacedUrls],
        [1, ["/v1/certify/offer/wallet"]]);

    const pasted = openWallet(new FakeIndexedDB(), { clock: NOW });
    await waitFor(() => pasted.el("readRequest").disabled === false);
    pasted.el("requestText").value = jar(withMembers({ client_id: "x509_hash:" + leafHashOf("verifier") }));
    await pasted.el("readRequest").fire("click");
    check("a pasted request object goes through the same checks",
        pasted.el("verifierCard").hidden === false && /x509_hash/.test(pasted.el("verifierTable").textContent),
        pasted.el("intakeStatus").textContent);
    equal("and it makes no request at all", pasted.requests.filter((request) => request.url.startsWith("https://verifier.example")).length, 0);
    pasted.el("requestText").value = jar(withMembers({}), { tamper: true });
    await pasted.el("readRequest").fire("click");
    check("a tampered request object is refused on the page, naming R6", /^R6: /.test(pasted.el("intakeStatus").textContent),
        pasted.el("intakeStatus").textContent);
    equal("and the card is hidden again", pasted.el("verifierCard").hidden, true);
    pasted.el("requestText").value = "present your licence";
    await pasted.el("readRequest").fire("click");
    check("a field that is neither a link nor a request object says so", /neither a link nor a request object/.test(pasted.el("intakeStatus").textContent),
        pasted.el("intakeStatus").textContent);

    // Plan 4.4's size limits through the page's own paste field: a standalone request object is held to the 64 KiB limit
    // and not to an invocation link's 8 KiB, so the captured 23 KB EUDI object is read (under the clock it was captured
    // at, which is what its iat and its leaf's validity mean). A request object over 64 KiB is still refused.
    const EUDI_AT = new Date("2026-11-16T05:30:33Z");
    const captured = readFileSync(resolve(HOSTED_DIR, "eudi-request-get.jwt"), "utf8").trim();
    const eudiPasted = openWallet(new FakeIndexedDB(), { clock: EUDI_AT });
    check("the wallet page's scripts ran for the captured request object's clock", eudiPasted.scriptError === null,
        eudiPasted.scriptError && String(eudiPasted.scriptError.stack));
    await waitFor(() => eudiPasted.el("readRequest").disabled === false);
    eudiPasted.el("requestText").value = captured;
    await eudiPasted.el("readRequest").fire("click");
    check("the captured ~23 KB EUDI request object, pasted, reaches its card instead of being refused for its size",
        eudiPasted.el("verifierCard").hidden === false && /x509_hash/.test(eudiPasted.el("verifierTable").textContent),
        eudiPasted.el("intakeStatus").textContent);
    equal("and pasting it makes no request at all, to the verifier or anywhere else",
        eudiPasted.requests.filter((request) => request.url !== "https://credentials.example/v1/certify/offer/wallet/config").length, 0);
    eudiPasted.el("requestText").value = "a".repeat(64 * 1024) + ".b.c";
    await eudiPasted.el("readRequest").fire("click");
    check("a request object over 64 KiB is refused on the page, naming R1 and the limit",
        /^R1: the request object is 65540 bytes, over the 64 KiB limit/.test(eudiPasted.el("intakeStatus").textContent),
        eudiPasted.el("intakeStatus").textContent);
    equal("and the card is hidden again", eudiPasted.el("verifierCard").hidden, true);

    const plain = openWallet(new FakeIndexedDB(), { clock: NOW });
    await waitFor(() => plain.el("readRequest").disabled === false);
    plain.el("requestText").value = "openid4vp://?client_id=" + encodeURIComponent("redirect_uri:https://verifier.example/response")
        + "&response_uri=" + encodeURIComponent("https://verifier.example/response") + "&nonce=n1&state=s1"
        + "&response_type=vp_token&response_mode=direct_post&dcql_query="
        + encodeURIComponent(JSON.stringify({ credentials: [] }));
    await plain.el("readRequest").fire("click");
    check("a redirect_uri: link's plain parameters reach a card with no certificate",
        plain.el("verifierCard").hidden === false
            && plain.el("verifierTable").textContent.includes("none: this request is not signed"),
        plain.el("intakeStatus").textContent);
    equal("and it is not treated as an error case", plain.el("requestError").hidden, true);

    const off = openWallet(new FakeIndexedDB(), {
        clock: NOW,
        walletConfig: false,
        pageUrl: sameDevice,
    });
    await waitFor(() => off.el("storageStatus").textContent.includes("switched off"));
    equal("with the wallet switched off (I4) the page reads no request at all",
        off.requests.filter((request) => request.url !== "https://credentials.example/v1/certify/offer/wallet/config").length, 0);
    check("and it says so", off.el("storageStatus").textContent.includes("switched off"), off.el("storageStatus").textContent);
    equal("the address bar is left clean all the same, so a reload cannot replay the link", off.replacedUrls,
        ["/v1/certify/offer/wallet"]);
    equal("and the paste field and its button are off together with the switch",
        [off.el("requestText").disabled, off.el("readRequest").disabled], [true, true]);

    // no IndexedDB at all: there is nothing a presentation could take from, but the verifier's same-device invocation is
    // still read, and the address bar is still cleared before anything else (plan 4.4: the request object is single use)
    const noStoreUri = "https://verifier.example/request.jwt/3";
    const noStore = openWallet(undefined, {
        clock: NOW,
        pageUrl: "https://credentials.example/v1/certify/offer/wallet?client_id=x509_san_dns:verifier.example&request_uri="
            + encodeURIComponent(noStoreUri),
        respond: (request) => (request.url === noStoreUri
            ? { status: 200, body: text, contentType: "application/oauth-authz-req+jwt" } : undefined),
    });
    check("the wallet page's scripts ran without a store", noStore.scriptError === null,
        noStore.scriptError && String(noStore.scriptError.stack));
    const readWithoutStore = await waitFor(() => noStore.el("verifierCard").hidden === false);
    check("with IndexedDB unavailable the same-device invocation is still read and its card shown",
        readWithoutStore, noStore.el("intakeStatus").textContent);
    equal("the page said why nothing can be kept", /IndexedDB is unavailable/.test(noStore.el("storageStatus").textContent), true);
    equal("and the invocation left the address bar before the request was fetched", noStore.replacedUrls,
        ["/v1/certify/offer/wallet"]);
    equal("the request object was fetched once, and nothing else was requested",
        noStore.requests.filter((request) => request.url === noStoreUri).length, 1);
    equal("the paste field and its button are off together, as with the switch off",
        [noStore.el("requestText").disabled, noStore.el("readRequest").disabled], [true, true]);
});

} finally {
    const { checks, failures } = counts();
    console.log();
    if (!checks) check("the harness ran at least one check", false);
    if (failures) {
        console.log(`check-offer-wallet: ${failures} of ${counts().checks} checks FAILED`);
    } else {
        console.log(`check-offer-wallet: all ${checks} checks passed`);
    }
    process.exitCode = failures ? 1 : 0;
}
}

export { storageConformance, walletDeleteScenarios };
