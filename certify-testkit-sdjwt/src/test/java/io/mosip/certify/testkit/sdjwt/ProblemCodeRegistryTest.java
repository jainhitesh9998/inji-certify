/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
package io.mosip.certify.testkit.sdjwt;

import io.mosip.certify.testkit.mdoc.AcceptedGaps;
import io.mosip.certify.testkit.mdoc.IndependentMdocVerifier;
import io.mosip.certify.testkit.mdoc.IndependentStatusListVerifier;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The SD-JWT VC gate's problem-code table, held to the N-02a specification (docs/design/21-national-id-and-trust-samples.md
 * section 5.3, "Checks") and to the mDoc gate's, which shares one {@code .gaps} format: the two registries must name
 * disjoint checks so a sidecar line has exactly one owner, and every registered code must be a gap a sidecar may declare
 * but the never-declarable ones ({@link IndependentSdJwtVerifier#NEVER_DECLARABLE}).
 */
class ProblemCodeRegistryTest {

    /** The N-02a check list, transcribed: a code added or dropped without the specification changing fails here. */
    @Test
    void theRegistryIsTheN02aCheckList() {
        List<String> expected = List.of("sdjwt.compact", "sdjwt.header.typ", "sdjwt.header.alg", "sdjwt.x5c",
                "x5c.noSelfSigned", "x5c.leafProfile", "sdjwt.signature", "x5c.anchor", "x5c.san", "sdjwt.disclosures",
                "sdjwt.vct", "cnf", "sdjwt.validity", "sdjwt.status", "sdjwt.kb", "sdjwt.multipaz");
        assertEquals(expected, IndependentSdJwtVerifier.CHECKS);
        assertEquals(expected, List.copyOf(IndependentSdJwtVerifier.PROBLEM_CODES.keySet()),
                "PROBLEM_CODES lists every check in report order");
        IndependentSdJwtVerifier.PROBLEM_CODES.forEach((check, codes) ->
                assertFalse(codes.isEmpty(), check + " reports no code, so no gap could name it"));
    }

    @Test
    void theSpecsChecksAndGapCodesAreAllThere() {
        assertCode("x5c.anchor", "noAnchorSupplied");
        assertCode("cnf", "kidOnly");
        assertCode("x5c.noSelfSigned", "selfSigned:0");
        assertCode("sdjwt.header.alg", "notAllowed");
        assertCode("sdjwt.header.typ", "wrong");
        assertCode("sdjwt.disclosures", "orphan");
        assertCode("sdjwt.disclosures", "duplicateDigest");
        // review round 1: the codes the samples declare and the RFC 9901 7.1 rules, one code each
        assertCode("x5c.san", "noSan");
        assertCode("x5c.leafProfile", "isCa");
        assertCode("x5c.leafProfile", "keyCertSign");
        assertCode("x5c.leafProfile", "noDigitalSignature");
        assertCode("x5c.anchor", "anchorInX5c");
        assertCode("sdjwt.kb", "noCnfJwk");
        assertCode("sdjwt.compact", "whitespace");
        // review round 2: the codes of M-A, m4 and the SAN nit
        assertCode("cnf", "holderKeyUnresolvable");
        assertCode("sdjwt.multipaz", "validateSkipped");
        assertCode("x5c.san", "unreadable");
        // review round 4: userinfo in an http(s) iss (RFC 9110 4.2.4)
        assertCode("x5c.san", "issUserinfo");
        // review round 5: the x5c chain checked without an anchor (RFC 5280 6.1); its profile and validity codes are
        // declarable, the name and signature breaks are not (theNeverDeclarableProblemsAreReportedButCanNeverBeDeclared)
        assertCode("x5c.anchor", "issuerNotCa");
        assertCode("x5c.anchor", "pathLenExceeded");
        assertCode("x5c.anchor", "notValidAt:1");
        assertTrue(!IndependentSdJwtVerifier.isProblemCode("x5c.anchor", "notIssuedBy:0"),
                "review round 5 split notIssuedBy into issuerNameMismatch and issuerSignatureInvalid, never declarable");
        for (String code : List.of("sdAlgNotString", "unknownSdAlg", "sdNotArray", "nonString", "duplicateDisclosure",
                "arrayDisclosureInSd", "objectDisclosureInArray", "illegalName", "claimExists", "weakSalt", "rejected")) {
            assertCode("sdjwt.disclosures", code);
        }
        for (String code : List.of("expired", "nbfFuture", "expBeforeNbf")) {
            assertCode("sdjwt.validity", code);
        }
        // review round 8: a misplaced '...' key (RFC 9901 4.1 item 7, 4.2.4.2) is a shape rule of 7.1, declarable like
        // sdNotArray and illegalName; aka_vcts (SD-JWT VC -28 2.2.2.2) and a status uri that is no RFC 3986 URI
        // (Token Status List -21 6.2) are declarable like vct:notText and status:uriNotHttps
        assertCode("sdjwt.disclosures", "misplacedEllipsis");
        for (String code : List.of("akaVctsNotArray", "akaVctsEmpty", "akaVctsNotText", "akaVctsHasVct")) {
            assertCode("sdjwt.vct", code);
        }
        assertCode("sdjwt.status", "uriInvalid");
        assertTrue(!IndependentSdJwtVerifier.isProblemCode("cnf", "notAJwk"), "an unregistered code never passes");
        assertTrue(!IndependentSdJwtVerifier.isProblemCode("cnf", "notJwk"),
                "review round 3 split notJwk into kidOnly (declarable) and jwkMalformed (never declarable)");
        assertTrue(!IndependentSdJwtVerifier.isProblemCode("x5c.noSelfSigned", "selfSigned:"),
                "a parameterised code without its parameter is refused");
    }

    static void assertCode(String check, String code) {
        assertTrue(IndependentSdJwtVerifier.isProblemCode(check, code), check + ":" + code);
        assertEquals(check + ":" + code, IndependentSdJwtVerifier.noGaps()
                .gap(check, code, "a reason").gaps().keySet().iterator().next(),
                "a sidecar may declare " + check + ":" + code);
    }

    /** One {@code .gaps} sidecar serves both gates, so their check names must not collide. */
    @Test
    void theTwoRegistriesNameDisjointChecks() {
        Set<String> shared = new TreeSet<>(IndependentSdJwtVerifier.CHECKS);
        shared.retainAll(IndependentMdocVerifier.CHECKS);
        assertEquals(Set.of(), shared);
        shared = new TreeSet<>(IndependentSdJwtVerifier.CHECKS);
        shared.retainAll(IndependentStatusListVerifier.CHECKS);
        assertEquals(Set.of(), shared);
    }

    @Test
    void aSidecarIsReadWithThisGateRegistryAndRefusesAnythingElse() {
        AcceptedGaps gaps = IndependentSdJwtVerifier.parseGaps("# a comment\ncnf:kidOnly # the formatter writes cnf.kid; "
                + "N-03\n", "a-sdtwt-sample.gaps");
        assertEquals(Set.of("cnf:kidOnly"), gaps.gaps().keySet());
        assertThrows(IllegalArgumentException.class, () -> IndependentSdJwtVerifier.parseGaps("cnf:notJwk # F3\n",
                "s.gaps"), "the code review round 3 split is gone: a stale sidecar fails loudly");
        assertThrows(IllegalArgumentException.class, () -> IndependentSdJwtVerifier.parseGaps("cnf # N-03\n", "s.gaps"),
                "a bare check name is refused");
        assertThrows(IllegalArgumentException.class, () -> IndependentSdJwtVerifier.parseGaps("cnf:notAJwk # N-03\n",
                "s.gaps"), "an unknown code is refused");
        // one sidecar format for both gates: the merged registry still knows the mDoc checks
        assertEquals(Set.of("mso.docType:mismatch"), IndependentSdJwtVerifier.parseGaps("mso.docType:mismatch # x\n",
                "s.gaps").gaps().keySet());
    }

    /**
     * Review rounds 2 to 4: the problems that mean a rule was never verified, that the bytes were forged or bound to
     * another credential or key (round 4, the coordinator's decision under non-negotiable 2), that {@code cnf} represents
     * more than one key (round 4, RFC 7800 3.1), that the x5c chain is broken or the credential must not be issued (round
     * 5), that a JWS carries a crit this verifier cannot process or a part that is no base64url (round 9, RFC 7515
     * 4.1.11 and 5.2), that a JWS header or payload is no JSON object, that a Disclosure is no array of strings, or that
     * the credential names another audience (round 10: RFC 7515 5.2 step 3, RFC 7519 7.2 step 10, RFC 9901 7.1 step
     * 3.c.ii.1, RFC 7519 4.1.3), or that the sample must not exist, are registered codes the verifier
     * reports, and the gap registry refuses each as a {@code .gaps} line however it is offered: parsed, added, or carried
     * over by {@code plus}.
     */
    @Test
    void theNeverDeclarableProblemsAreReportedButCanNeverBeDeclared() {
        List<String> neverDeclarable = List.of("sdjwt.kb:signatureUnchecked", "sdjwt.kb:noPresentation",
                "sdjwt.kb:notPresentation", "cnf:jwkMalformed", "cnf:privateKey",
                // review round 4, coordinator: a signature that does not verify, a presentation of other bytes or one
                // bound to another key
                "sdjwt.signature:invalid", "sdjwt.kb:signatureInvalid", "sdjwt.kb:notThisCredential",
                "sdjwt.kb:sdHashMismatch", "cnf:notTheHolderKey",
                // review round 4, RFC 7800 3.1: cnf represents more than one proof-of-possession key
                "cnf:keysDisagree", "cnf:multipleMethods",
                // review round 5: an x5c certificate not issued by the next, by name or by signature (RFC 5280 6.1.3)
                "x5c.anchor:issuerNameMismatch", "x5c.anchor:issuerSignatureInvalid",
                // review round 5: _sd_alg below the top level (RFC 9901 4.1.1), a clear claim disclosed, an iss the
                // signing certificate does not bind
                "sdjwt.disclosures:nestedSdAlg", "sdjwt.disclosures:notDisclosable", "x5c.san:issMismatch",
                // review round 9: a crit the verifier cannot process makes the JWS invalid (RFC 7515 4.1.11), and a part
                // that is no unpadded base64url means "the signature or MAC cannot be validated" (5.2)
                "sdjwt.signature:crit", "sdjwt.signature:notBase64url", "sdjwt.kb:crit", "sdjwt.kb:notBase64url",
                // review round 10: a header or payload that is no JSON object (RFC 7515 5.2 step 3, RFC 7519 7.2 step
                // 10), a Disclosure that is no array of a string salt and a string name (RFC 9901 7.1 step 3.c.ii.1, "the
                // SD-JWT MUST be rejected"), and an aud that does not name this verifier (RFC 7519 4.1.3, "the JWT MUST
                // be rejected")
                "sdjwt.signature:notJson", "sdjwt.kb:notJson", "sdjwt.disclosures:notDisclosure",
                "sdjwt.disclosures:saltNotString", "sdjwt.disclosures:nameNotString", "sdjwt.validity:audMismatch");
        for (String key : neverDeclarable) {
            String check = key.substring(0, key.indexOf(':'));
            String code = key.substring(key.indexOf(':') + 1);
            assertTrue(IndependentSdJwtVerifier.isProblemCode(check, code), key + ": the verifier reports it, so it is "
                    + "in the registry");
            IllegalArgumentException parsed = assertThrows(IllegalArgumentException.class, () -> IndependentSdJwtVerifier
                    .parseGaps("cnf:kidOnly # F3\n" + key + " # a reason\n", "s.gaps"), key);
            assertTrue(parsed.getMessage().contains("s.gaps line 2") && parsed.getMessage().contains("can never be a "
                    + ".gaps line"), parsed.getMessage());
            IllegalArgumentException added = assertThrows(IllegalArgumentException.class, () -> IndependentSdJwtVerifier
                    .noGaps().gap(check, code, "a reason"), key);
            assertTrue(added.getMessage().contains("can never be a .gaps line"), added.getMessage());
            assertThrows(IllegalArgumentException.class, () -> IndependentSdJwtVerifier.noGaps().gap("cnf", "kidOnly", "F3")
                    .plus(IndependentSdJwtVerifier.noGaps().gap("sdjwt.kb", "noCnfJwk", "F3"))
                    .gap(check, code, "a reason"), key + ": a list built from others keeps the refusal");
        }
        assertEquals(Set.copyOf(neverDeclarable), IndependentSdJwtVerifier.NEVER_DECLARABLE, "and nothing else");
        // their neighbours stay declarable: only the codes that mean "nobody checked" or "must not ship" are refused
        assertEquals(Set.of("cnf:holderKeyUnresolvable", "cnf:kidOnly", "sdjwt.kb:noCnfJwk", "x5c.san:noSan",
                "x5c.anchor:issuerNotCa"), IndependentSdJwtVerifier.parseGaps("cnf:holderKeyUnresolvable # N-03\n"
                + "cnf:kidOnly # F3\nsdjwt.kb:noCnfJwk # F3\nx5c.san:noSan # N-03\nx5c.anchor:issuerNotCa # r\n", "s.gaps")
                .gaps().keySet());
        // review round 9: an issuer's breach of an RFC 9901 producer rule is declarable, like weakSalt; a padded
        // disclosure is another Disclosure, hashed as sent (4.2.3), not a JWS that cannot be validated. Review round 10:
        // these stay declarable as issuer hygiene (no RFC 9901 7.1 step rejects them: a digest that is no string or a
        // reused salt is a producer rule, 4.2.1 and 4.2.4.1), and so do an aud of the wrong type and an http(s) status
        // uri with userinfo, this gate's own shape rules; saltNotString and nameNotString moved to the set above
        assertEquals(Set.of("sdjwt.compact:notBase64url", "sdjwt.disclosures:notDigest", "sdjwt.disclosures:saltReused",
                "sdjwt.validity:audInvalid", "sdjwt.status:uriUserinfo"),
                IndependentSdJwtVerifier.parseGaps("sdjwt.compact:notBase64url # r\nsdjwt.disclosures:notDigest # r\n"
                        + "sdjwt.disclosures:saltReused # r\nsdjwt.validity:audInvalid # r\n"
                        + "sdjwt.status:uriUserinfo # r\n", "s.gaps").gaps().keySet());
    }

    /** Review round 2, M-A: a never-declarable entry must be a code of the registry it protects, so a typo cannot protect nothing. */
    @Test
    void aNeverDeclarableEntryMustBeARegisteredCode() {
        IllegalArgumentException typo = assertThrows(IllegalArgumentException.class, () -> AcceptedGaps.Registry.of(
                IndependentSdJwtVerifier.PROBLEM_CODES, Set.of("sdjwt.kb:signatureUnchekced")));
        assertTrue(typo.getMessage().contains("sdjwt.kb:signatureUnchekced"), typo.getMessage());
        assertThrows(IllegalArgumentException.class, () -> AcceptedGaps.Registry.of(IndependentSdJwtVerifier.PROBLEM_CODES,
                Set.of("signatureUnchecked")), "a bare code without its check is refused");
        assertThrows(IllegalArgumentException.class, () -> AcceptedGaps.Registry.of(IndependentSdJwtVerifier.PROBLEM_CODES,
                Set.of("mso.docType:mismatch")), "only a code of the extra registry can be marked");
    }

    /**
     * Review round 3, m-d: the never-declarable set travels with the codes ({@link AcceptedGaps.Registry}), so no entry
     * point reads a sidecar under this gate's codes without it. The verifier's registry owns its checks: a registry of
     * the same codes with a smaller set, or one that redefines one of its checks, is refused, and the equal one is the
     * verifier's own. No public {@code AcceptedGaps} method takes a bare code table any more.
     */
    @Test
    void aRegistryCannotBeHandedOverWithoutItsNeverDeclarableSet() {
        AcceptedGaps.Registry registry = IndependentSdJwtVerifier.GAP_REGISTRY;
        assertEquals(IndependentSdJwtVerifier.PROBLEM_CODES, registry.codes());
        assertEquals(IndependentSdJwtVerifier.NEVER_DECLARABLE, registry.neverDeclarable());
        IllegalArgumentException empty = assertThrows(IllegalArgumentException.class, () -> AcceptedGaps.Registry.of(
                IndependentSdJwtVerifier.PROBLEM_CODES, Set.of()));
        assertTrue(empty.getMessage().contains("cannot redefine another's checks or drop a never-declarable problem"),
                empty.getMessage());
        assertThrows(IllegalArgumentException.class, () -> AcceptedGaps.Registry.of(IndependentSdJwtVerifier.PROBLEM_CODES,
                Set.of("sdjwt.kb:signatureUnchecked")), "a subset of the set is refused too");
        assertThrows(IllegalArgumentException.class, () -> AcceptedGaps.Registry.of(Map.of("sdjwt.kb",
                List.of("signatureUnchecked", "noCnfJwk")), Set.of()), "a hand-made table over one of the gate's checks");
        assertTrue(registry == AcceptedGaps.Registry.of(IndependentSdJwtVerifier.PROBLEM_CODES,
                IndependentSdJwtVerifier.NEVER_DECLARABLE), "the equal registry is the verifier's own");
        assertThrows(IllegalArgumentException.class, () -> AcceptedGaps.parse("sdjwt.kb:signatureUnchecked # x\n",
                "s.gaps", AcceptedGaps.Registry.of(IndependentSdJwtVerifier.PROBLEM_CODES,
                        IndependentSdJwtVerifier.NEVER_DECLARABLE)));
        List<String> bareTables = Arrays.stream(AcceptedGaps.class.getMethods())
                .filter(method -> Modifier.isStatic(method.getModifiers()))
                .filter(method -> Arrays.asList(method.getParameterTypes()).contains(Map.class))
                .map(method -> method.getName() + Arrays.toString(method.getParameterTypes())).toList();
        assertEquals(List.of(), bareTables, "an AcceptedGaps entry point that takes a bare code table would let a caller "
                + "leave the never-declarable set behind");
    }

    /** Review round 1, m7: a second registry may add checks, never redefine one the mDoc gate owns. */
    @Test
    void anExtraRegistryThatOverlapsTheMdocChecksIsRefused() {
        IllegalArgumentException overlap = assertThrows(IllegalArgumentException.class, () -> AcceptedGaps.Registry.of(
                Map.of("mso.docType", List.of("anything"), "sdjwt.kb", List.of("noCnfJwk")), Set.of()));
        assertTrue(overlap.getMessage().contains("[mso.docType]"), overlap.getMessage());
        assertThrows(IllegalArgumentException.class, () -> AcceptedGaps.Registry.of(Map.of("statusList.mso",
                List.of("x")), Set.of()), "the status list's checks belong to the mDoc gate too");
        Map<String, List<String>> sdJwtWithDocType = new LinkedHashMap<>(IndependentSdJwtVerifier.PROBLEM_CODES);
        sdJwtWithDocType.put("mso.docType", List.of("mismatch", "lenient"));
        assertThrows(IllegalArgumentException.class, () -> AcceptedGaps.Registry.of(sdJwtWithDocType,
                IndependentSdJwtVerifier.NEVER_DECLARABLE),
                "an overlapping registry could otherwise widen what an mDoc sidecar may declare");
    }

    /** Review round 1, m7: the public Gap constructor holds a gap to the mDoc registries, as it did before N-02a. */
    @Test
    void thePublicGapConstructorStillValidatesAgainstTheMdocRegistry() {
        assertEquals("mso.docType:mismatch", new AcceptedGaps.Gap("mso.docType", "mismatch", "a reason").key());
        assertThrows(IllegalArgumentException.class, () -> new AcceptedGaps.Gap("sdjwt.kb", "noCnfJwk", "a reason"),
                "an SD-JWT check is not one the public constructor knows: it is made through the sidecar's registry");
        assertThrows(IllegalArgumentException.class, () -> new AcceptedGaps.Gap("mso.docType", "notACode", "a reason"));
        assertThrows(IllegalArgumentException.class, () -> new AcceptedGaps.Gap("mso.docType", "mismatch", " "));
        assertThrows(IllegalArgumentException.class, () -> new AcceptedGaps.Gap("statusList.list", "unreadable", "r"),
                "only the malformed MSO reference is a declarable status-list gap");
        assertThrows(IllegalArgumentException.class, () -> new AcceptedGaps.Gap(null, "mismatch", "a reason"));
    }
}
