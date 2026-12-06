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
        assertCode("x5c.san", "issMismatch");
        assertCode("cnf", "notJwk");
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
        assertCode("sdjwt.kb", "noPresentation");
        assertCode("sdjwt.compact", "whitespace");
        // review round 2: the codes of M-A, m4 and the SAN nit
        assertCode("cnf", "holderKeyUnresolvable");
        assertCode("sdjwt.multipaz", "validateSkipped");
        assertCode("x5c.san", "unreadable");
        for (String code : List.of("sdAlgNotString", "unknownSdAlg", "sdNotArray", "nonString", "duplicateDisclosure",
                "arrayDisclosureInSd", "objectDisclosureInArray", "illegalName", "claimExists", "notDisclosable",
                "weakSalt", "rejected")) {
            assertCode("sdjwt.disclosures", code);
        }
        for (String code : List.of("expired", "nbfFuture", "expBeforeNbf")) {
            assertCode("sdjwt.validity", code);
        }
        assertTrue(!IndependentSdJwtVerifier.isProblemCode("cnf", "notAJwk"), "an unregistered code never passes");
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
        AcceptedGaps gaps = IndependentSdJwtVerifier.parseGaps("# a comment\ncnf:notJwk # the formatter writes cnf.kid; "
                + "N-03\n", "a-sdtwt-sample.gaps");
        assertEquals(Set.of("cnf:notJwk"), gaps.gaps().keySet());
        assertThrows(IllegalArgumentException.class, () -> IndependentSdJwtVerifier.parseGaps("cnf # N-03\n", "s.gaps"),
                "a bare check name is refused");
        assertThrows(IllegalArgumentException.class, () -> IndependentSdJwtVerifier.parseGaps("cnf:notAJwk # N-03\n",
                "s.gaps"), "an unknown code is refused");
        // one sidecar format for both gates: the merged registry still knows the mDoc checks
        assertEquals(Set.of("mso.docType:mismatch"), IndependentSdJwtVerifier.parseGaps("mso.docType:mismatch # x\n",
                "s.gaps").gaps().keySet());
    }

    /**
     * Review round 2, M-A: a presentation whose KB-JWT signature no key could check is reported as
     * {@code sdjwt.kb:signatureUnchecked}, a registered code the verifier reports, and the gap registry refuses it as a
     * {@code .gaps} line however it is offered: parsed, added, or carried over by {@code plus}.
     */
    @Test
    void signatureUncheckedIsReportedButCanNeverBeDeclared() {
        assertEquals(Set.of("sdjwt.kb:signatureUnchecked"), IndependentSdJwtVerifier.NEVER_DECLARABLE);
        assertTrue(IndependentSdJwtVerifier.isProblemCode("sdjwt.kb", "signatureUnchecked"),
                "the verifier reports it, so it is in the registry");
        IllegalArgumentException parsed = assertThrows(IllegalArgumentException.class, () -> IndependentSdJwtVerifier
                .parseGaps("cnf:notJwk # F3\nsdjwt.kb:signatureUnchecked # the formatter writes a bare kid\n", "s.gaps"));
        assertTrue(parsed.getMessage().contains("s.gaps line 2") && parsed.getMessage().contains("can never be a .gaps line"),
                parsed.getMessage());
        IllegalArgumentException added = assertThrows(IllegalArgumentException.class, () -> IndependentSdJwtVerifier
                .noGaps().gap("sdjwt.kb", "signatureUnchecked", "a reason"));
        assertTrue(added.getMessage().contains("can never be a .gaps line"), added.getMessage());
        assertThrows(IllegalArgumentException.class, () -> IndependentSdJwtVerifier.noGaps().gap("cnf", "notJwk", "F3")
                .plus(IndependentSdJwtVerifier.noGaps().gap("sdjwt.kb", "noCnfJwk", "F3"))
                .gap("sdjwt.kb", "signatureUnchecked", "a reason"), "a list built from others keeps the refusal");
        // its neighbours stay declarable: only the code that means "nobody checked" is refused
        assertEquals(Set.of("cnf:holderKeyUnresolvable", "sdjwt.kb:noCnfJwk"), IndependentSdJwtVerifier.parseGaps(
                "cnf:holderKeyUnresolvable # N-03\nsdjwt.kb:noCnfJwk # F3\n", "s.gaps").gaps().keySet());
    }

    /** Review round 2, M-A: a never-declarable entry must be a code of the registry it protects, so a typo cannot protect nothing. */
    @Test
    void aNeverDeclarableEntryMustBeARegisteredCode() {
        IllegalArgumentException typo = assertThrows(IllegalArgumentException.class, () -> AcceptedGaps.none(
                IndependentSdJwtVerifier.PROBLEM_CODES, Set.of("sdjwt.kb:signatureUnchekced")));
        assertTrue(typo.getMessage().contains("sdjwt.kb:signatureUnchekced"), typo.getMessage());
        assertThrows(IllegalArgumentException.class, () -> AcceptedGaps.none(IndependentSdJwtVerifier.PROBLEM_CODES,
                Set.of("signatureUnchecked")), "a bare code without its check is refused");
        assertThrows(IllegalArgumentException.class, () -> AcceptedGaps.none(IndependentSdJwtVerifier.PROBLEM_CODES,
                Set.of("mso.docType:mismatch")), "only a code of the extra registry can be marked");
    }

    /** Review round 1, m7: a second registry may add checks, never redefine one the mDoc gate owns. */
    @Test
    void anExtraRegistryThatOverlapsTheMdocChecksIsRefused() {
        IllegalArgumentException overlap = assertThrows(IllegalArgumentException.class, () -> AcceptedGaps.none(
                Map.of("mso.docType", List.of("anything"), "sdjwt.kb", List.of("noCnfJwk")), Set.of()));
        assertTrue(overlap.getMessage().contains("[mso.docType]"), overlap.getMessage());
        assertThrows(IllegalArgumentException.class, () -> AcceptedGaps.none(Map.of("statusList.mso", List.of("x")),
                Set.of()), "the status list's checks belong to the mDoc gate too");
        Map<String, List<String>> sdJwtWithDocType = new LinkedHashMap<>(IndependentSdJwtVerifier.PROBLEM_CODES);
        sdJwtWithDocType.put("mso.docType", List.of("mismatch", "lenient"));
        assertThrows(IllegalArgumentException.class, () -> AcceptedGaps.parse("mso.docType:lenient # x\n", "s.gaps",
                sdJwtWithDocType, Set.of()), "an overlapping registry could otherwise widen what an mDoc sidecar may declare");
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
