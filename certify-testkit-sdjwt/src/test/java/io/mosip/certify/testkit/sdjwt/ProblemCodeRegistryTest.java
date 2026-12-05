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

import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The SD-JWT VC gate's problem-code table, held to the N-02a specification (docs/design/21-national-id-and-trust-samples.md
 * section 5.3, "Checks") and to the mDoc gate's, which shares one {@code .gaps} format: the two registries must name
 * disjoint checks so a sidecar line has exactly one owner, and every registered code must be a gap a sidecar may declare.
 */
class ProblemCodeRegistryTest {

    /** The N-02a check list, transcribed: a code added or dropped without the specification changing fails here. */
    @Test
    void theRegistryIsTheN02aCheckList() {
        List<String> expected = List.of("sdjwt.compact", "sdjwt.header.typ", "sdjwt.header.alg", "sdjwt.x5c",
                "x5c.noSelfSigned", "sdjwt.signature", "x5c.anchor", "x5c.san", "sdjwt.disclosures", "sdjwt.vct", "cnf",
                "sdjwt.validity", "sdjwt.status", "sdjwt.kb");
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
        assertTrue(!IndependentSdJwtVerifier.isProblemCode("cnf", "notAJwk"), "an unregistered code never passes");
        assertTrue(!IndependentSdJwtVerifier.isProblemCode("x5c.noSelfSigned", "selfSigned:"),
                "a parameterised code without its parameter is refused");
    }

    static void assertCode(String check, String code) {
        assertTrue(IndependentSdJwtVerifier.isProblemCode(check, code), check + ":" + code);
        assertEquals(check + ":" + code, AcceptedGaps.none(IndependentSdJwtVerifier.PROBLEM_CODES)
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
        AcceptedGaps gaps = AcceptedGaps.parse("# a comment\ncnf:notJwk # the formatter writes cnf.kid; N-03\n",
                "a-sdtwt-sample.gaps", IndependentSdJwtVerifier.PROBLEM_CODES);
        assertEquals(Set.of("cnf:notJwk"), gaps.gaps().keySet());
        assertThrows(IllegalArgumentException.class, () -> AcceptedGaps.parse("cnf # N-03\n", "s.gaps",
                IndependentSdJwtVerifier.PROBLEM_CODES), "a bare check name is refused");
        assertThrows(IllegalArgumentException.class, () -> AcceptedGaps.parse("cnf:notAJwk # N-03\n", "s.gaps",
                IndependentSdJwtVerifier.PROBLEM_CODES), "an unknown code is refused");
        // one sidecar format for both gates: the merged registry still knows the mDoc checks
        assertEquals(Set.of("mso.docType:mismatch"), AcceptedGaps.parse("mso.docType:mismatch # x\n", "s.gaps",
                IndependentSdJwtVerifier.PROBLEM_CODES).gaps().keySet());
    }
}
