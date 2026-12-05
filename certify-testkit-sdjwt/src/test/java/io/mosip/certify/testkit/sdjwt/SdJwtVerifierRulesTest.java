/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
package io.mosip.certify.testkit.sdjwt;

import io.mosip.certify.testkit.mdoc.VerificationReport;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Each rule the {@link IndependentSdJwtVerifier} applies, with a credential that passes it and the mutations that must
 * fail on their own code. The fixtures are signed by the test with a key and a CA it owns, so a check can be made to fail
 * in isolation — the product's own samples never break a rule they declare as fixed.
 */
class SdJwtVerifierRulesTest {

    private final Instant at = Instant.now();

    @Test
    void aFixtureCredentialPassesEveryCheck() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        VerificationReport report = verify(fixture, fixture.credential(), Optional.of(fixture.ca), Options.strict());
        report.assertAllPassed();
        assertEquals(IndependentSdJwtVerifier.CHECKS,
                report.checks().stream().map(VerificationReport.Check::name).toList());
        assertTrue(report.check(IndependentSdJwtVerifier.CHECK_CNF).message().contains("cnf.jwk"),
                report.check(IndependentSdJwtVerifier.CHECK_CNF).message());
        assertTrue(report.check(IndependentSdJwtVerifier.CHECK_SAN).message().contains("URI SAN"),
                report.check(IndependentSdJwtVerifier.CHECK_SAN).message());
    }

    // ---- header --------------------------------------------------------------------------------------------------

    @Test
    void theTypTheSurfaceDeclaresIsHeldExactly() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String draft13 = fixture.credential(header -> header.put("typ", "vc+sd-jwt"), null);
        assertEquals(List.of(), codes(fixture, draft13, Optional.of(fixture.ca), Options.strict("vc+sd-jwt")));
        assertEquals(List.of("sdjwt.header.typ:wrong"), failures(fixture, draft13, Options.strict()),
                "a vc+sd-jwt typ on an /oid4vci-style surface is the 0.14.0 alias leaking through");
        assertFailures(fixture, SdJwtFixture.withHeader(fixture.credential(), header -> header.remove("typ")),
                Options.strict(), "sdjwt.header.typ:missing");
    }

    @Test
    void theAlgorithmAllowListRefusesNoneAndTheHmacFamily() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        for (String alg : List.of("none", "HS256", "RS256")) {
            String credential = SdJwtFixture.withHeader(fixture.credential(), header -> header.put("alg", alg));
            assertFailures(fixture, credential, Options.strict(), "sdjwt.header.alg:notAllowed");
        }
        assertFailures(fixture, SdJwtFixture.withHeader(fixture.credential(), header -> header.remove("alg")),
                Options.strict(), "sdjwt.header.alg:missing");
    }

    // ---- x5c, signature and chain ---------------------------------------------------------------------------------

    @Test
    void theX5cMustBeThereAndCarryTheLeafThatSigned() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        assertFailures(fixture, SdJwtFixture.withHeader(fixture.credential(), header -> header.remove("x5c")),
                Options.strict(), "sdjwt.x5c:missing");
        SdJwtFixture other = new SdJwtFixture();
        String foreign = SdJwtFixture.sign(null, new JSONObject().put("iss", SdJwtFixture.ISS),
                other.issuerKey, fixture.leaf);
        String credential = fixture.credential(null, null);
        String tampered = foreign + credential.substring(credential.indexOf('~'));
        assertFailures(fixture, tampered, Options.strict(), "sdjwt.signature:invalid");
    }

    @Test
    void noSelfSignedCertificateMayBeInX5c() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        // the CA as the leaf: x5c carries the anchor itself
        String credential = SdJwtFixture.sign(null, base(fixture),
                fixture.caKey, fixture.ca) + "~" + fixture.disclosure + "~";
        assertFailures(fixture, credential, Options.strict(), "x5c.noSelfSigned:selfSigned:0");
        // a leaf and its anchor together
        String withAnchor = SdJwtFixture.sign(header -> header.put("x5c",
                new JSONArray().put(SdJwtFixture.certificateBase64(fixture.leaf))
                        .put(SdJwtFixture.certificateBase64(fixture.ca))),
                base(fixture), fixture.issuerKey, fixture.leaf) + "~" + fixture.disclosure + "~";
        assertEquals(List.of("x5c.noSelfSigned:selfSigned:1"), failures(fixture, withAnchor, Options.strict()),
                "the anchor in x5c is HAIP's defect and nothing else: the chain check drops the anchor before validating");
    }

    @Test
    void theChainMustReachTheSuppliedAnchor() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String credential = fixture.credential();
        assertEquals(List.of("x5c.anchor:noAnchorSupplied"),
                failures(verify(fixture, credential, Optional.empty(), Options.strict())));
        // a foreign anchor: the leaf is not issued by it, and PKIX says so too (its own code, same check)
        assertEquals(List.of("x5c.anchor:notAnchored", "x5c.anchor:pkix:INVALID_SIGNATURE"),
                codes(fixture, credential, Optional.of(new SdJwtFixture().ca), Options.strict()));
    }

    @Test
    void issMustBeANameTheLeafCarries() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String elsewhere = fixture.credential(null, body -> body.put("iss", "https://other.example.org"));
        assertEquals(List.of("x5c.san:issMismatch"), failures(fixture, elsewhere, Options.strict()));
        String noIss = fixture.credential(null, body -> body.remove("iss"));
        assertEquals(List.of("x5c.san:noIss"), failures(fixture, noIss, Options.strict()));
    }

    @Test
    void aCnThatNamesAHostMustMatchIssAsASanWould() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        java.security.KeyPair key = SdJwtFixture.keyPair();
        java.security.cert.X509Certificate cnLeaf = SdJwtFixture.certificate(key, "CN=www.example.com",
                fixture.caKey, false, null, null);
        String credential = SdJwtFixture.sign(null, base(fixture), key, cnLeaf) + "~" + fixture.disclosure + "~";
        assertEquals(List.of("x5c.san:issMismatch"), failures(fixture, credential, Options.strict()),
                "keymanager's CN=www.example.com does not name the issuer identifier it signs for");
    }

    // ---- disclosures ---------------------------------------------------------------------------------------------

    @Test
    void everyDisclosureNeedsExactlyOneSdDigest() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String orphan = fixture.credential(null, body -> body.put("_sd", new JSONArray()));
        assertEquals(List.of("sdjwt.disclosures:orphan"), failures(fixture, orphan, Options.strict()));
        String duplicate = fixture.credential(null, body -> body.put("_sd",
                new JSONArray().put(fixture.disclosureDigest).put(fixture.disclosureDigest)));
        assertEquals(List.of("sdjwt.disclosures:duplicateDigest"), failures(fixture, duplicate, Options.strict()));
        String unknownAlg = fixture.credential(null, body -> body.put("_sd_alg", "sha-1"));
        assertFailures(fixture, unknownAlg, Options.strict(), "sdjwt.disclosures:unknownSdAlg");
        String notADisclosure = fixture.credential() + "bm90LWEtZGlzY2xvc3VyZQ~";
        assertEquals(List.of("sdjwt.disclosures:notDisclosure"), failures(fixture, notADisclosure, Options.strict()));
    }

    // ---- claims --------------------------------------------------------------------------------------------------

    @Test
    void vctCnfAndHolderBinding() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        assertEquals(List.of("sdjwt.vct:missing"),
                failures(fixture, fixture.credential(null, body -> body.remove("vct")), Options.strict()));
        assertEquals(List.of("cnf:missing"),
                failures(fixture, fixture.credential(null, body -> body.remove("cnf")), Options.strict()));
        String holderDid = "did:jwk:" + SdJwtFixture.base64Url(
                fixture.holder.toPublicJWK().toJSONString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
        assertEquals(List.of("cnf:notJwk"), failures(fixture, fixture.credential(null,
                body -> body.put("cnf", new JSONObject().put("kid", holderDid))), Options.strict()),
                "the did:jwk names the holder, so the only defect is that cnf carries no JWK");
        SdJwtFixture other = new SdJwtFixture();
        assertEquals(List.of("cnf:notTheHolderKey"),
                failures(fixture, fixture.credential(null, body -> body.put("cnf", new JSONObject()
                        .put("jwk", new JSONObject(other.holder.toPublicJWK().toJSONString())))), Options.strict()));
    }

    @Test
    void iatAndExpWhenPresentAreSane() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        long future = at.plus(2, ChronoUnit.HOURS).getEpochSecond();
        assertEquals(List.of("sdjwt.validity:iatFuture"),
                failures(fixture, fixture.credential(null, body -> body.put("iat", future)), Options.strict()));
        assertEquals(List.of("sdjwt.validity:expBeforeIat"), failures(fixture, fixture.credential(null, body -> {
            body.put("iat", at.getEpochSecond());
            body.put("exp", at.minus(60, ChronoUnit.SECONDS).getEpochSecond());
        }), Options.strict()));
        assertEquals(List.of(), failures(fixture, fixture.credential(null, body -> {
            body.put("iat", at.getEpochSecond());
            body.put("exp", at.plus(365, ChronoUnit.DAYS).getEpochSecond());
        }), Options.strict()));
    }

    @Test
    void aStatusEntryIsHeldToIdxAndAnHttpsUri() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        assertEquals(List.of("sdjwt.status:uriNotHttps"), failures(fixture, fixture.credential(null, body -> body.put(
                "status", new JSONObject().put("status_list", new JSONObject().put("idx", 3)
                        .put("uri", "http://issuer.example.org/status/1")))), Options.strict()));
        assertEquals(List.of("sdjwt.status:idxNegative"), failures(fixture, fixture.credential(null, body -> body.put(
                "status", new JSONObject().put("status_list", new JSONObject().put("idx", -1)
                        .put("uri", "https://issuer.example.org/status/1")))), Options.strict()));
        assertEquals(List.of("sdjwt.status:noStatusList"),
                failures(fixture, fixture.credential(null, body -> body.put("status", new JSONObject())), Options.strict()));
        assertEquals(List.of(), failures(fixture, fixture.credential(null, body -> body.put("status",
                new JSONObject().put("status_list", new JSONObject().put("idx", 3)
                        .put("uri", "https://issuer.example.org/status/1")))), Options.strict()));
    }

    // ---- the KB-JWT ----------------------------------------------------------------------------------------------

    @Test
    void theKbJwtRoundTripIsAcceptedByMultipazAndRefusesAWrongNonceAudienceOrSdHash() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String credential = fixture.credential();
        String nonce = "a-fresh-nonce";
        String audience = "https://verifier.example.org";
        String presentation = fixture.presented(credential, nonce, audience, at);
        IndependentSdJwtVerifier verifier = new IndependentSdJwtVerifier();
        VerificationReport accepted = verifier.verifyKb(presentation, fixture.holder, nonce, audience, at);
        accepted.assertAllPassed();

        // a wrong nonce, audience or sd_hash is refused by the harness and by Multipaz's own SdJwtKb.verify: the
        // credential carries cnf.jwk, so the second opinion runs
        assertCode(verifier.verifyKb(presentation, fixture.holder, "another-nonce", audience, at), "nonceMismatch",
                "multipaz");
        assertCode(verifier.verifyKb(presentation, fixture.holder, nonce, "https://other.example.org", at),
                "audMismatch", "multipaz");
        String tampered = presentation.replace("~" + fixture.disclosure + "~", "~~");
        assertCode(verifier.verifyKb(tampered, fixture.holder, nonce, audience, at), "sdHashMismatch");
        String foreign = IndependentSdJwtVerifier.present(credential, new SdJwtFixture().holder, nonce, audience, at);
        assertCode(verifier.verifyKb(foreign, fixture.holder, nonce, audience, at), "signatureInvalid");
    }

    // ---- helpers -------------------------------------------------------------------------------------------------

    static JSONObject base(SdJwtFixture fixture) {
        return new JSONObject()
                .put("iss", SdJwtFixture.ISS)
                .put("vct", SdJwtFixture.VCT)
                .put("cnf", new JSONObject().put("jwk", new JSONObject(fixture.holder.toPublicJWK().toJSONString())))
                .put("_sd", new JSONArray().put(fixture.disclosureDigest));
    }

    static VerificationReport verify(SdJwtFixture fixture, String credential,
                                     Optional<java.security.cert.X509Certificate> anchor, Options options) {
        return new IndependentSdJwtVerifier().verify(credential, fixture.holder, anchor, Instant.now(), options);
    }

    /** {@code codes} must all be failures; other checks may fail too when the mutation is wider than one rule. */
    static void assertFailures(SdJwtFixture fixture, String credential, Options options, String... codes) {
        List<String> reported = failures(fixture, credential, options);
        for (String code : codes) {
            assertTrue(reported.contains(code), "expected " + code + " in " + reported);
        }
    }

    static List<String> failures(SdJwtFixture fixture, String credential, Options options) {
        return failures(verify(fixture, credential, Optional.of(fixture.ca), options));
    }

    static List<String> codes(SdJwtFixture fixture, String credential,
                              Optional<java.security.cert.X509Certificate> anchor, Options options) {
        return failures(verify(fixture, credential, anchor, options));
    }

    static List<String> failures(VerificationReport report) {
        return report.failures().stream()
                .flatMap(check -> check.codes().stream().map(code -> check.name() + ":" + code)).toList();
    }

    /** {@code codes} must all be reported, and the check must have failed: the defect and nothing hidden. */
    static void assertCode(VerificationReport report, String... codes) {
        List<String> reported = failures(report);
        for (String code : codes) {
            assertTrue(reported.contains(IndependentSdJwtVerifier.CHECK_KB + ":" + code),
                    "expected " + IndependentSdJwtVerifier.CHECK_KB + ":" + code + " in " + reported);
        }
    }

    static Set<String> checkNames(VerificationReport report) {
        return report.checks().stream().map(VerificationReport.Check::name)
                .collect(java.util.stream.Collectors.toUnmodifiableSet());
    }
}
