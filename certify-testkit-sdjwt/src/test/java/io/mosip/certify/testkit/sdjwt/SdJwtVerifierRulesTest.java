/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
package io.mosip.certify.testkit.sdjwt;

import com.nimbusds.jose.jwk.JWK;
import io.mosip.certify.testkit.mdoc.VerificationReport;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;

import static io.mosip.certify.testkit.sdjwt.IndependentSdJwtVerifier.CHECK_DISCLOSURES;
import static io.mosip.certify.testkit.sdjwt.IndependentSdJwtVerifier.CHECK_KB;
import static io.mosip.certify.testkit.sdjwt.IndependentSdJwtVerifier.CHECK_LEAF_PROFILE;
import static io.mosip.certify.testkit.sdjwt.IndependentSdJwtVerifier.CHECK_MULTIPAZ;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Each rule the {@link IndependentSdJwtVerifier} applies, with a credential that passes it and the mutations that must
 * fail on their own code. The fixtures are signed by the test with a key and a CA it owns, and each is presented with a
 * KB-JWT its holder signed, so a check can be made to fail in isolation — the product's own samples never break a rule
 * they declare as fixed. Failures are compared as sorted {@code check:code} lists: the defect, and nothing hidden.
 */
class SdJwtVerifierRulesTest {

    private final Instant at = Instant.now().truncatedTo(ChronoUnit.SECONDS);
    private final IndependentSdJwtVerifier verifier = new IndependentSdJwtVerifier();

    @Test
    void aFixtureCredentialPassesEveryCheck() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        VerificationReport report = verify(fixture, fixture.credential(), Optional.of(fixture.ca), Options.strict());
        report.assertAllPassed();
        assertEquals(IndependentSdJwtVerifier.CHECKS,
                report.checks().stream().map(VerificationReport.Check::name).toList());
        assertMessage(report, IndependentSdJwtVerifier.CHECK_CNF, "cnf.jwk");
        assertMessage(report, IndependentSdJwtVerifier.CHECK_SAN, "URI SAN");
        assertMessage(report, CHECK_KB, "Multipaz SdJwtKb.verify accepts it against cnf.jwk");
        assertMessage(report, CHECK_LEAF_PROFILE, "Multipaz validateVc agrees");
        assertMessage(report, CHECK_MULTIPAZ, "reported 0 finding(s)");
    }

    // ---- header --------------------------------------------------------------------------------------------------

    @Test
    void theTypTheSurfaceDeclaresIsHeldExactly() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String draft13 = fixture.credential(header -> header.put("typ", "vc+sd-jwt"), null);
        assertEquals(List.of(), failures(fixture, draft13, Options.strict("vc+sd-jwt")));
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

    @Test
    void surroundingWhitespaceIsReportedAndMultipazReadsTheBytesAsReceived() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        assertFailures(fixture, fixture.credential() + "\n", Options.strict(), "sdjwt.compact:whitespace",
                "sdjwt.compact:notCompact");
    }

    // ---- x5c, leaf profile, signature and chain -------------------------------------------------------------------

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
        String credential = SdJwtFixture.sign(null, base(fixture), fixture.caKey, fixture.ca) + "~" + fixture.disclosure + "~";
        assertFailures(fixture, credential, Options.strict(), "x5c.noSelfSigned:selfSigned:0", "x5c.anchor:anchorInX5c",
                "x5c.anchor:onlyAnchor");
        // a leaf and its anchor together
        String withAnchor = SdJwtFixture.sign(header -> header.put("x5c",
                new JSONArray().put(SdJwtFixture.certificateBase64(fixture.leaf))
                        .put(SdJwtFixture.certificateBase64(fixture.ca))),
                base(fixture), fixture.issuerKey, fixture.leaf) + "~" + fixture.disclosure + "~";
        assertEquals(List.of("x5c.anchor:anchorInX5c", "x5c.noSelfSigned:selfSigned:1"),
                failures(fixture, withAnchor, Options.strict()),
                "HAIP's defect twice over (a self-signed certificate, the anchor itself) and nothing else: the chain "
                        + "check still validates the rest");
    }

    /** Review round 1, m2: an anchor in x5c that is not self-signed (an intermediate trusted directly) is still reported. */
    @Test
    void anAnchorInX5cIsReportedEvenWhenItIsNotSelfSigned() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        KeyPair intermediateKey = SdJwtFixture.keyPair();
        X509Certificate intermediate = SdJwtFixture.issue(intermediateKey, "CN=Fixture Intermediate", fixture.caKey,
                "CN=Fixture CA", builder -> {
                    builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(0));
                    builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign));
                });
        KeyPair leafKey = SdJwtFixture.keyPair();
        X509Certificate leaf = SdJwtFixture.issue(leafKey, "CN=Fixture Issuer", intermediateKey, "CN=Fixture Intermediate",
                builder -> {
                    builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
                    SdJwtFixture.sans(builder, null, SdJwtFixture.ISS);
                });
        String credential = SdJwtFixture.sign(header -> header.put("x5c", new JSONArray()
                        .put(SdJwtFixture.certificateBase64(leaf)).put(SdJwtFixture.certificateBase64(intermediate))),
                base(fixture), leafKey, leaf) + "~" + fixture.disclosure + "~";
        assertEquals(List.of("x5c.anchor:anchorInX5c"), codes(fixture, credential, Optional.of(intermediate)));
        assertEquals(List.of(), codes(fixture, credential, Optional.of(fixture.ca)),
                "the same x5c anchored at the root carries no anchor: the intermediate is part of the path");
    }

    @Test
    void theChainMustReachTheSuppliedAnchor() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String credential = fixture.credential();
        assertEquals(List.of("x5c.anchor:noAnchorSupplied"), codes(fixture, credential, Optional.empty()));
        // a foreign anchor: the leaf is not issued by it, and PKIX says so too (its own code, same check)
        assertEquals(List.of("x5c.anchor:notAnchored", "x5c.anchor:pkix:INVALID_SIGNATURE"),
                codes(fixture, credential, Optional.of(new SdJwtFixture().ca)));
    }

    /** Review round 1, M4: the signing leaf is an end entity; the JDK decides and Multipaz's validate agrees. */
    @Test
    void theSigningLeafIsAnEndEntity() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        VerificationReport ca = verify(fixture, leafCredential(fixture, builder -> {
            builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(1));
            builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature | KeyUsage.keyCertSign));
        }), Optional.of(fixture.ca), Options.strict());
        assertEquals(List.of("x5c.leafProfile:isCa", "x5c.leafProfile:keyCertSign"), failures(ca),
                "keymanager's signing certificate: CA:TRUE pathlen 1, digitalSignature and keyCertSign");
        // the JDK reading decides (its RFC clause), and Multipaz's finding under the same code agrees
        ca.check(CHECK_LEAF_PROFILE).problems().forEach(problem -> {
            assertTrue(problem.message().contains("isCa".equals(problem.code()) ? "RFC 5280 4.2.1.9" : "RFC 5280 4.2.1.3"),
                    "the JDK check reports it: " + problem.message());
            assertTrue(problem.message().contains("Multipaz validateVc: WARNING: Issuer certificate in 'x5c'"),
                    "Multipaz agrees: " + problem.message());
        });
        VerificationReport noSignatureUse = verify(fixture, leafCredential(fixture, builder ->
                builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyAgreement))),
                Optional.of(fixture.ca), Options.strict());
        assertEquals(List.of("x5c.leafProfile:noDigitalSignature"), failures(noSignatureUse));
        assertTrue(noSignatureUse.check(CHECK_LEAF_PROFILE).problems().get(0).message().contains("Multipaz validateVc: "
                + "ERROR"), noSignatureUse.check(CHECK_LEAF_PROFILE).toString());
    }

    /**
     * Review round 1, M4: the x509-file signer encodes CA:FALSE as an empty basicConstraints SEQUENCE (valid DER), which
     * Multipaz 0.102.0 cannot read. Only its second opinion is skipped, with the reason; the JDK still decides.
     */
    @Test
    void anEmptyBasicConstraintsSequenceSkipsOnlyTheMultipazSecondOpinion() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        VerificationReport report = verify(fixture, leafCredential(fixture, builder -> {
            builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
            builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
        }), Optional.of(fixture.ca), Options.strict());
        report.assertAllPassed();
        assertMessage(report, CHECK_LEAF_PROFILE, "the Multipaz second opinion is skipped");
        assertMessage(report, CHECK_MULTIPAZ, "the Multipaz second opinion is skipped: Multipaz SdJwt.validateVc throws NoSuchElementException");
        VerificationReport certSign = verify(fixture, leafCredential(fixture, builder -> {
            builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
            builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature | KeyUsage.keyCertSign));
        }), Optional.of(fixture.ca), Options.strict());
        assertEquals(List.of("x5c.leafProfile:keyCertSign"), failures(certSign),
                "the JDK reading is authoritative when Multipaz cannot give its opinion");
    }

    // ---- iss and the leaf's names --------------------------------------------------------------------------------

    @Test
    void issMustBeANameTheLeafCarries() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String elsewhere = fixture.credential(null, body -> body.put("iss", "https://other.example.org"));
        assertEquals(List.of("x5c.san:issMismatch"), failures(fixture, elsewhere, Options.strict()));
        String noIss = fixture.credential(null, body -> body.remove("iss"));
        assertEquals(List.of("x5c.san:noIss"), failures(fixture, noIss, Options.strict()));
    }

    /** Review round 1, m1: with a URI SAN present, iss must equal one exactly; a dNSName host match only counts without one. */
    @Test
    void aUriSanMustEqualIssExactlyEvenWhenTheHostMatches() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String oid4vci = "https://issuer.example.org/oid4vci";
        X509Certificate both = SdJwtFixture.certificate(fixture.issuerKey, "CN=Fixture Issuer", fixture.caKey, false,
                "issuer.example.org", oid4vci);
        assertEquals(List.of("x5c.san:issMismatch"), sanCodes(fixture, both, "https://issuer.example.org/other"));
        assertEquals(List.of(), sanCodes(fixture, both, oid4vci));
        X509Certificate dnsOnly = SdJwtFixture.certificate(fixture.issuerKey, "CN=Fixture Issuer", fixture.caKey, false,
                "issuer.example.org", null);
        assertEquals(List.of(), sanCodes(fixture, dnsOnly, "https://issuer.example.org/other"),
                "without a URI SAN, the dNSName SAN covers every iss on its host");
        assertEquals(List.of("x5c.san:issMismatch"), sanCodes(fixture, dnsOnly, "https://elsewhere.example.org/other"));
    }

    /** Review round 1, M2: a leaf with no SAN covers no iss, whatever its subject CN says. */
    @Test
    void aLeafWithoutASanCoversNoIss() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        for (String subject : List.of("CN=Inji Certify sdjwt-es256", "CN=www.example.com", "CN=issuer.example.org")) {
            X509Certificate noSan = SdJwtFixture.certificate(fixture.issuerKey, subject, fixture.caKey, false, null, null);
            assertEquals(List.of("x5c.san:noSan"), sanCodes(fixture, noSan, SdJwtFixture.ISS), subject);
        }
    }

    // ---- disclosures (RFC 9901 7.1) ------------------------------------------------------------------------------

    @Test
    void everyDisclosureNeedsExactlyOneDigest() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String orphan = fixture.credential(null, body -> body.put("_sd", new JSONArray()));
        assertEquals(List.of("sdjwt.disclosures:orphan"), failures(fixture, orphan, Options.strict()));
        String duplicate = fixture.credential(null, body -> body.put("_sd",
                new JSONArray().put(fixture.disclosureDigest).put(fixture.disclosureDigest)));
        assertEquals(List.of("sdjwt.disclosures:duplicateDigest"), failures(fixture, duplicate, Options.strict()));
        String sentTwice = fixture.credential() + fixture.disclosure + "~";
        assertEquals(List.of("sdjwt.disclosures:duplicateDisclosure"), failures(fixture, sentTwice, Options.strict()));
        String notADisclosure = fixture.credential() + "bm90LWEtZGlzY2xvc3VyZQ~";
        assertEquals(List.of("sdjwt.disclosures:notDisclosure"), failures(fixture, notADisclosure, Options.strict()));
    }

    /** Review round 1, M3: array elements and disclosures inside disclosed values are processed, and verify clean. */
    @Test
    void arrayElementsAndRecursiveDisclosuresVerify() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String france = SdJwtFixture.arrayDisclosure("FR", "FR");
        String city = SdJwtFixture.disclosure("city", "Bengaluru");
        String address = SdJwtFixture.disclosure("address", new JSONObject()
                .put("_sd", new JSONArray().put(SdJwtFixture.digest(city))).put("country", "IN"));
        String credential = fixture.issue(fixture.claims()
                .put("nationalities", new JSONArray().put(new JSONObject().put("...", SdJwtFixture.digest(france))).put("DE"))
                .put("_sd", new JSONArray().put(SdJwtFixture.digest(address))), france, address, city);
        VerificationReport report = verify(fixture, credential, Optional.of(fixture.ca), Options.strict());
        report.assertAllPassed();
        assertMessage(report, CHECK_DISCLOSURES, "3 disclosure(s)");
        assertMessage(report, CHECK_DISCLOSURES, "address");
        assertMessage(report, CHECK_DISCLOSURES, "nationalities");
    }

    /** Review round 1, M3: each RFC 9901 7.1 rule has its own code, and Multipaz's processing refuses what it refuses. */
    @Test
    void eachRfc9901ProcessingRuleHasItsOwnCode() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String name = fixture.disclosure;
        String digest = fixture.disclosureDigest;
        String element = SdJwtFixture.arrayDisclosure("FR", "FR");
        String city = SdJwtFixture.disclosure("city", "Bengaluru");
        String address = SdJwtFixture.disclosure("address", new JSONObject().put("_sd",
                new JSONArray().put(SdJwtFixture.digest(city))));

        assertDisclosures(fixture, List.of("sdNotArray", "orphan", "rejected"),
                fixture.issue(fixture.claims().put("_sd", digest), name),
                "_sd must be an array: a digest in a string addresses nothing, so its disclosure is an orphan too");
        assertDisclosures(fixture, List.of("nonString"),
                fixture.issue(fixture.claims().put("_sd", new JSONArray().put(digest).put(5)), name), "an _sd entry");
        assertDisclosures(fixture, List.of("nonString"), fixture.issue(fixture.claims()
                .put("nationalities", new JSONArray().put(new JSONObject().put("...", 5)))), "a '...' entry");
        String twice = fixture.issue(fixture.claims().put("_sd", new JSONArray()
                .put(SdJwtFixture.digest(address)).put(SdJwtFixture.digest(city))), address, city);
        assertDisclosures(fixture, List.of("duplicateDigest"), twice,
                "a digest inside a disclosed value counts as an appearance too");
        assertProblem(verify(fixture, twice, Optional.of(fixture.ca), Options.strict()), CHECK_DISCLOSURES,
                "duplicateDigest", "appears more than once", "the verifier's own recursive walk finds it");
        String withheldParent = fixture.issue(fixture.claims().put("_sd", new JSONArray()
                .put(SdJwtFixture.digest(address))), city);
        assertDisclosures(fixture, List.of("orphan"), withheldParent,
                "city is referenced only from address, which was withheld");
        assertProblem(verify(fixture, withheldParent, Optional.of(fixture.ca), Options.strict()), CHECK_DISCLOSURES,
                "orphan", "is referenced by no _sd or '...' entry", "the verifier's own walk finds it");
        assertDisclosures(fixture, List.of("arrayDisclosureInSd", "rejected"), fixture.issue(fixture.claims()
                .put("_sd", new JSONArray().put(SdJwtFixture.digest(element))), element), "an array element in _sd");
        assertDisclosures(fixture, List.of("objectDisclosureInArray"), fixture.issue(fixture.claims()
                .put("nationalities", new JSONArray().put(new JSONObject().put("...", digest))), name),
                "an object property in '...'");
        String dots = SdJwtFixture.disclosure("...", "x");
        assertDisclosures(fixture, List.of("illegalName", "rejected"), fixture.issue(fixture.claims()
                .put("_sd", new JSONArray().put(SdJwtFixture.digest(dots))), dots), "a disclosure named '...'");
        String sd = SdJwtFixture.disclosure("_sd", "x");
        assertDisclosures(fixture, List.of("illegalName", "claimExists", "rejected"), fixture.issue(fixture.claims()
                .put("_sd", new JSONArray().put(SdJwtFixture.digest(sd))), sd),
                "a disclosure named _sd: its containing object carries _sd in the clear, so Multipaz also reports the "
                        + "collision");
        String dateOfBirth = SdJwtFixture.disclosure("dateOfBirth", "1990-01-01");
        String inTheClear = fixture.issue(fixture.claims().put("dateOfBirth", "1990-01-01")
                .put("_sd", new JSONArray().put(SdJwtFixture.digest(dateOfBirth))), dateOfBirth);
        assertDisclosures(fixture, List.of("claimExists", "rejected"), inTheClear, "a disclosed name already in the clear");
        assertProblem(verify(fixture, inTheClear, Optional.of(fixture.ca), Options.strict()), CHECK_DISCLOSURES,
                "claimExists", "already exists in its object (RFC 9901 7.1)",
                "the verifier's own walk finds it, so it is found when Multipaz's validateVc cannot run");
        String nbf = SdJwtFixture.disclosure("nbf", at.getEpochSecond());
        assertDisclosures(fixture, List.of("notDisclosable"), fixture.issue(fixture.claims()
                .put("_sd", new JSONArray().put(SdJwtFixture.digest(nbf))), nbf), "SD-JWT VC keeps nbf in the clear");
        String weak = SdJwtFixture.base64Url("[\"short\",\"fullName\",\"x\"]".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        assertDisclosures(fixture, List.of("weakSalt"), fixture.issue(fixture.claims()
                .put("_sd", new JSONArray().put(SdJwtFixture.digest(weak))), weak),
                "a Multipaz-only finding counts: the salt carries under 128 bits");
    }

    /** Review round 1, m5: an unusable _sd_alg is reported, and nothing is ever computed under a sha-256 stand-in. */
    @Test
    void anUnusableSdAlgNeverFallsBackToSha256() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String sha1 = fixture.issue(fixture.claims().put("_sd_alg", "sha-1")
                .put("_sd", new JSONArray().put(SdJwtFixture.digest(fixture.disclosure, "SHA-1"))), fixture.disclosure);
        // the holder made sd_hash with sha-256: accepting it would be the fallback
        String sha256 = SdJwtFixture.digest(sha1, "SHA-256");
        IndependentSdJwtVerifier.KeyBinding sha256Presentation = SdJwtFixture.present(fixture.credential(),
                fixture.holder, at, null, claims -> claims.put("sd_hash", sha256));
        String kbJwt = sha256Presentation.presentation().substring(sha256Presentation.presentation().lastIndexOf('~') + 1);
        VerificationReport report = verifier.verify(sha1, fixture.holder, Optional.of(fixture.ca), Optional.of(
                new IndependentSdJwtVerifier.KeyBinding(sha1 + kbJwt, SdJwtFixture.NONCE, SdJwtFixture.AUDIENCE)), at,
                Options.strict());
        assertEquals(List.of("unknownSdAlg"), report.check(CHECK_DISCLOSURES).codes(),
                "Multipaz's orphan, computed under its sha-256 fallback, is not counted");
        assertTrue(report.check(CHECK_KB).codes().contains("unknownSdAlg"), report.check(CHECK_KB).toString());
        assertTrue(!report.check(CHECK_KB).codes().contains("sdHashMismatch"), "no sd_hash is computed at all");
        String notString = fixture.credential(null, body -> body.put("_sd_alg", 256));
        assertEquals(List.of("sdAlgNotString"), verify(fixture, notString, Optional.of(fixture.ca),
                Options.strict()).check(CHECK_DISCLOSURES).codes(),
                "a number is no hash name: nothing is digested, so no orphan or Multipaz finding is computed either");
    }

    // ---- claims --------------------------------------------------------------------------------------------------

    @Test
    void vctCnfAndHolderBinding() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        assertEquals(List.of("sdjwt.vct:missing"),
                failures(fixture, fixture.credential(null, body -> body.remove("vct")), Options.strict()));
        assertEquals(List.of("cnf:missing", "sdjwt.kb:noCnfJwk"),
                failures(fixture, fixture.credential(null, body -> body.remove("cnf")), Options.strict()));
        String holderDid = "did:jwk:" + SdJwtFixture.base64Url(
                fixture.holder.toPublicJWK().toJSONString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
        assertEquals(List.of("cnf:notJwk", "sdjwt.kb:noCnfJwk"), failures(fixture, fixture.credential(null,
                body -> body.put("cnf", new JSONObject().put("kid", holderDid))), Options.strict()),
                "the did:jwk names the holder, so the only defects are that cnf carries no JWK and the binding cannot be "
                        + "verified the standard way");
        SdJwtFixture other = new SdJwtFixture();
        assertEquals(List.of("cnf:notTheHolderKey", "sdjwt.kb:multipaz", "sdjwt.kb:signatureInvalid"),
                failures(fixture, fixture.credential(null, body -> body.put("cnf", new JSONObject()
                        .put("jwk", new JSONObject(other.holder.toPublicJWK().toJSONString())))), Options.strict()),
                "cnf.jwk names another key, so the holder's presentation does not verify against it");
    }

    /** Review round 1, m4: validity is held at the verification time, nbf included. */
    @Test
    void validityIsHeldAtTheVerificationTime() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        long now = at.getEpochSecond();
        assertEquals(List.of("sdjwt.validity:iatFuture"),
                failures(fixture, fixture.credential(null, body -> body.put("iat", now + 7200)), Options.strict()));
        assertEquals(List.of("sdjwt.validity:expBeforeIat", "sdjwt.validity:expired"),
                failures(fixture, fixture.credential(null, body -> body.put("iat", now).put("exp", now - 60)), Options.strict()));
        VerificationReport expired = verify(fixture, fixture.credential(null, body -> body.put("iat", now - 3600)
                .put("exp", now - 60)), Optional.of(fixture.ca), Options.strict());
        assertEquals(List.of("sdjwt.validity:expired"), failures(expired));
        assertProblem(expired, IndependentSdJwtVerifier.CHECK_VALIDITY, "expired", "is not after the verification time",
                "the verifier's own reading at the verification time, not only Multipaz's");
        assertEquals(List.of("sdjwt.validity:nbfFuture"),
                failures(fixture, fixture.credential(null, body -> body.put("nbf", now + 7200)), Options.strict()));
        assertEquals(List.of("sdjwt.validity:expBeforeNbf", "sdjwt.validity:nbfFuture"), failures(fixture,
                fixture.credential(null, body -> body.put("nbf", now + 7200).put("exp", now + 3600)), Options.strict()));
        assertEquals(List.of(), failures(fixture, fixture.credential(null, body ->
                body.put("iat", now).put("nbf", now).put("exp", now + 365 * 86400L)), Options.strict()));
    }

    @Test
    void aStatusEntryIsHeldToIdxAndAnHttpsUri() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        assertEquals(List.of("sdjwt.status:uriNotHttps"), failures(fixture, fixture.credential(null, body -> body.put(
                "status", new JSONObject().put("status_list", new JSONObject().put("idx", 3)
                        .put("uri", "http://issuer.example.org/status/1")))), Options.strict()));
        assertFailures(fixture, fixture.credential(null, body -> body.put("status", new JSONObject().put("status_list",
                new JSONObject().put("idx", -1).put("uri", "https://issuer.example.org/status/1")))), Options.strict(),
                "sdjwt.status:idxNegative");
        assertFailures(fixture, fixture.credential(null, body -> body.put("status", new JSONObject())), Options.strict(),
                "sdjwt.status:noStatusList");
        assertEquals(List.of(), failures(fixture, fixture.credential(null, body -> body.put("status",
                new JSONObject().put("status_list", new JSONObject().put("idx", 3)
                        .put("uri", "https://issuer.example.org/status/1")))), Options.strict()));
    }

    // ---- the key binding (RFC 9901 4.3, 7.3) ---------------------------------------------------------------------

    /**
     * Review round 1, M1: the presentation is verified against the credential's cnf.jwk. A KB-JWT another key signed is
     * refused by the harness and by Multipaz's SdJwtKb.verify; the harness never signs with a key of its own.
     */
    @Test
    void theKeyBindingIsVerifiedAgainstCnfJwk() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String credential = fixture.credential();
        SdJwtFixture other = new SdJwtFixture();
        IndependentSdJwtVerifier.KeyBinding foreign = SdJwtFixture.present(credential, other.holder, at, null, null);
        assertEquals(List.of("multipaz", "signatureInvalid"), kbCodes(fixture, credential, foreign, Options.strict()));
        assertEquals(List.of("sdjwt.kb:noPresentation"), failures(verifier.verify(credential, fixture.holder,
                Optional.of(fixture.ca), Optional.empty(), at, Options.strict())), "no presentation is never a pass");
    }

    /** Review round 1, M1: a credential that binds no cnf.jwk never passes the key binding. */
    @Test
    void aCredentialWithoutCnfJwkNeverPassesTheKeyBinding() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String holderDid = "did:jwk:" + SdJwtFixture.base64Url(
                fixture.holder.toPublicJWK().toJSONString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
        String credential = fixture.credential(null, body -> body.put("cnf", new JSONObject().put("kid", holderDid)));
        assertEquals(List.of("noCnfJwk"), kbCodes(fixture, credential, fixture.present(credential, at), Options.strict()));
        assertEquals(List.of("noCnfJwk", "signatureInvalid"), kbCodes(fixture, credential,
                SdJwtFixture.present(credential, new SdJwtFixture().holder, at, null, null), Options.strict()),
                "the KB-JWT signature is still checked under the did:jwk");
    }

    @Test
    void thePresentationAnswersThisSessionAndThisCredential() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String credential = fixture.credential();
        IndependentSdJwtVerifier.KeyBinding good = fixture.present(credential, at);
        assertEquals(List.of(), kbCodes(fixture, credential, good, Options.strict()));
        assertEquals(List.of("multipaz", "nonceMismatch"), kbCodes(fixture, credential,
                new IndependentSdJwtVerifier.KeyBinding(good.presentation(), "another-nonce", good.audience()), Options.strict()));
        assertEquals(List.of("audMismatch", "multipaz"), kbCodes(fixture, credential,
                new IndependentSdJwtVerifier.KeyBinding(good.presentation(), good.nonce(), "https://other.example.org"),
                Options.strict()));
        assertEquals(List.of("multipaz", "sdHashMismatch"), kbCodes(fixture, credential, SdJwtFixture.present(credential,
                fixture.holder, at, null, claims -> claims.put("sd_hash", "AAAA")), Options.strict()));
        assertEquals(List.of("typ"), kbCodes(fixture, credential, SdJwtFixture.present(credential, fixture.holder, at,
                header -> header.put("typ", "JWT"), null), Options.strict()));
        String another = fixture.credential(null, body -> body.put("dateOfBirth", "2000-01-01"));
        assertEquals(List.of("notThisCredential"), kbCodes(fixture, credential, fixture.present(another, at),
                Options.strict()), "a presentation of other bytes says nothing about this credential");
    }

    /** Review round 1, m4: the KB-JWT iat window, and an aud array that names the verifier. */
    @Test
    void theKbJwtIatWindowAndAnAudArray() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String credential = fixture.credential();
        IndependentSdJwtVerifier.KeyBinding stale = SdJwtFixture.present(credential, fixture.holder,
                at.minus(10, ChronoUnit.MINUTES), null, null);
        assertEquals(List.of("iatTooOld", "multipaz"), kbCodes(fixture, credential, stale, Options.strict()));
        assertEquals(List.of(), kbCodes(fixture, credential, stale, Options.strict().withKbMaxAge(Duration.ofMinutes(15))),
                "the window is the verifier's to configure");
        assertEquals(List.of("iatFuture", "multipaz"), kbCodes(fixture, credential, SdJwtFixture.present(credential,
                fixture.holder, at.plus(10, ChronoUnit.MINUTES), null, null), Options.strict()));
        IndependentSdJwtVerifier.KeyBinding audArray = SdJwtFixture.present(credential, fixture.holder, at, null,
                claims -> claims.put("aud", new JSONArray().put("https://someone.example.org").put(SdJwtFixture.AUDIENCE)));
        VerificationReport accepted = verifier.verify(credential, fixture.holder, Optional.of(fixture.ca),
                Optional.of(audArray), at, Options.strict());
        accepted.assertAllPassed();
        assertMessage(accepted, CHECK_KB, "reads aud only as a string");
        assertEquals(List.of("audMismatch"), kbCodes(fixture, credential, SdJwtFixture.present(credential, fixture.holder,
                at, null, claims -> claims.put("aud", new JSONArray().put("https://someone.example.org")
                        .put("https://else.example.org"))), Options.strict()),
                "an array without this verifier (two members: Nimbus writes a one-member aud as a string)");
    }

    // ---- helpers -------------------------------------------------------------------------------------------------

    static JSONObject base(SdJwtFixture fixture) {
        return new JSONObject()
                .put("iss", SdJwtFixture.ISS)
                .put("vct", SdJwtFixture.VCT)
                .put("cnf", new JSONObject().put("jwk", new JSONObject(fixture.holder.toPublicJWK().toJSONString())))
                .put("_sd", new JSONArray().put(fixture.disclosureDigest));
    }

    /** The fixture credential signed by a fresh leaf with {@code extensions} and a URI SAN equal to iss. */
    static String leafCredential(SdJwtFixture fixture, SdJwtFixture.Extensions extensions) throws Exception {
        KeyPair key = SdJwtFixture.keyPair();
        X509Certificate leaf = SdJwtFixture.issue(key, "CN=Fixture Issuer", fixture.caKey, "CN=Fixture CA", builder -> {
            extensions.add(builder);
            SdJwtFixture.sans(builder, null, SdJwtFixture.ISS);
        });
        return SdJwtFixture.sign(null, base(fixture), key, leaf) + "~" + fixture.disclosure + "~";
    }

    /** The x5c.san codes for {@code iss} under {@code leaf} (signed by its key, the fixture's issuer key). */
    List<String> sanCodes(SdJwtFixture fixture, X509Certificate leaf, String iss) throws Exception {
        String credential = SdJwtFixture.sign(null, base(fixture).put("iss", iss), fixture.issuerKey, leaf) + "~"
                + fixture.disclosure + "~";
        return verify(fixture, credential, Optional.of(fixture.ca), Options.strict())
                .check(IndependentSdJwtVerifier.CHECK_SAN).codes().stream().map(code -> "x5c.san:" + code).toList();
    }

    /** Every check on {@code credential}, presented by the fixture holder when the credential can be presented at all. */
    VerificationReport verify(SdJwtFixture fixture, String credential, Optional<X509Certificate> anchor, Options options) {
        Optional<IndependentSdJwtVerifier.KeyBinding> presentation;
        try {
            presentation = Optional.of(fixture.present(credential, at));
        } catch (Exception e) {
            presentation = Optional.empty(); // the credential cannot be presented: sdjwt.kb says so
        }
        return verifier.verify(credential, fixture.holder, anchor, presentation, at, options);
    }

    List<String> kbCodes(SdJwtFixture fixture, String credential, IndependentSdJwtVerifier.KeyBinding presentation,
                         Options options) {
        return verifier.verify(credential, fixture.holder, Optional.of(fixture.ca), Optional.of(presentation), at, options)
                .check(CHECK_KB).codes().stream().sorted().toList();
    }

    void assertDisclosures(SdJwtFixture fixture, List<String> expected, String credential, String why) {
        VerificationReport report = verify(fixture, credential, Optional.of(fixture.ca), Options.strict());
        assertEquals(expected.stream().map(code -> CHECK_DISCLOSURES + ":" + code).sorted().toList(), failures(report),
                why + System.lineSeparator() + report);
    }

    /** {@code codes} must all be failures; other checks may fail too when the mutation is wider than one rule. */
    void assertFailures(SdJwtFixture fixture, String credential, Options options, String... codes) {
        List<String> reported = failures(fixture, credential, options);
        for (String code : codes) {
            assertTrue(reported.contains(code), "expected " + code + " in " + reported);
        }
    }

    List<String> failures(SdJwtFixture fixture, String credential, Options options) {
        return failures(verify(fixture, credential, Optional.of(fixture.ca), options));
    }

    List<String> codes(SdJwtFixture fixture, String credential, Optional<X509Certificate> anchor) {
        return failures(verify(fixture, credential, anchor, Options.strict()));
    }

    static List<String> failures(VerificationReport report) {
        return report.failures().stream()
                .flatMap(check -> check.codes().stream().map(code -> check.name() + ":" + code)).sorted().toList();
    }

    static void assertProblem(VerificationReport report, String check, String code, String fragment, String why) {
        String message = report.check(check).problems().stream().filter(problem -> problem.code().equals(code))
                .map(VerificationReport.Problem::message).findFirst().orElse("");
        assertTrue(message.contains(fragment), why + ": " + check + ":" + code + " should say \"" + fragment + "\": "
                + message);
    }

    static void assertMessage(VerificationReport report, String check, String fragment) {
        String message = report.check(check).message();
        assertTrue(message != null && message.contains(fragment), check + " should say \"" + fragment + "\": " + message);
    }

    @SuppressWarnings("unused")
    private static JWK publicOf(JWK key) {
        return key.toPublicJWK();
    }
}
