/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
package io.mosip.certify.testkit.sdjwt;

import com.nimbusds.jose.jwk.JWK;
import io.mosip.certify.testkit.mdoc.AcceptedGaps;
import io.mosip.certify.testkit.mdoc.VerificationReport;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static io.mosip.certify.testkit.sdjwt.IndependentSdJwtVerifier.CHECK_DISCLOSURES;
import static io.mosip.certify.testkit.sdjwt.IndependentSdJwtVerifier.CHECK_KB;
import static io.mosip.certify.testkit.sdjwt.IndependentSdJwtVerifier.CHECK_LEAF_PROFILE;
import static io.mosip.certify.testkit.sdjwt.IndependentSdJwtVerifier.CHECK_MULTIPAZ;
import static io.mosip.certify.testkit.sdjwt.IndependentSdJwtVerifier.CHECK_SIGNATURE;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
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
        assertMessage(report, CHECK_KB, "Multipaz SdJwtKb.verify accepts it");
        assertMessage(report, CHECK_KB, "and the issuer JWS under the x5c leaf key");
        assertMessage(report, CHECK_SIGNATURE, "SdJwt.verify with the leaf key");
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
     * Multipaz 0.102.0 cannot read. Only its second opinion is skipped; the JDK still decides. Review round 2, m4: the
     * skip is the declarable {@code sdjwt.multipaz:validateSkipped}, never an invisible pass, so a sample declares it and
     * the "no longer reported" rule removes the line once Multipaz reads the leaf.
     */
    @Test
    void anEmptyBasicConstraintsSequenceSkipsOnlyTheMultipazSecondOpinion() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        VerificationReport report = verify(fixture, leafCredential(fixture, builder -> {
            builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
            builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
        }), Optional.of(fixture.ca), Options.strict());
        assertEquals(List.of("sdjwt.multipaz:validateSkipped"), failures(report), report.toString());
        assertMessage(report, CHECK_LEAF_PROFILE, "the Multipaz second opinion is skipped");
        assertProblem(report, CHECK_MULTIPAZ, "validateSkipped", "Multipaz SdJwt.validateVc throws NoSuchElementException",
                "the reason travels with the code");
        IndependentSdJwtVerifier.noGaps().gap(CHECK_MULTIPAZ, "validateSkipped", "x509-file: Multipaz cannot read the leaf")
                .assertMatches(report, "empty-basic-constraints");
        VerificationReport certSign = verify(fixture, leafCredential(fixture, builder -> {
            builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
            builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature | KeyUsage.keyCertSign));
        }), Optional.of(fixture.ca), Options.strict());
        assertEquals(List.of("sdjwt.multipaz:validateSkipped", "x5c.leafProfile:keyCertSign"), failures(certSign),
                "the JDK reading is authoritative when Multipaz cannot give its opinion");
        VerificationReport readable = verify(fixture, fixture.credential(), Optional.of(fixture.ca), Options.strict());
        AssertionError stale = assertThrows(AssertionError.class, () -> IndependentSdJwtVerifier.noGaps()
                .gap(CHECK_MULTIPAZ, "validateSkipped", "declared, but Multipaz reads this leaf")
                .assertMatches(readable, "s"));
        assertTrue(stale.getMessage().contains("gap no longer present, remove sdjwt.multipaz:validateSkipped"),
                stale.getMessage());
    }

    // ---- iss and the leaf's names --------------------------------------------------------------------------------

    @Test
    void issMustBeANameTheLeafCarries() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String elsewhere = fixture.credential(null, body -> body.put("iss", "https://other.example.org"));
        assertEquals(List.of("x5c.san:issMismatch"), failures(fixture, elsewhere, Options.strict()));
        JSONObject numeric = base(fixture).put("iss", 5);
        String notAString = SdJwtFixture.signRaw(numeric.toString(), fixture.issuerKey, fixture.leaf) + "~"
                + fixture.disclosure + "~";
        assertTrue(failures(fixture, notAString, Options.strict()).contains("x5c.san:issMismatch"),
                "an iss that is not a string is no absent iss");
    }

    /**
     * Review round 3, nit: {@code "iss": null} is a present member, not an absent one. A JSON null is no StringOrURI
     * (RFC 7519 4.1.1), so it is {@code issMismatch}, never the OPTIONAL pass an absent {@code iss} gets.
     */
    @Test
    void aNullIssIsPresentAndNotAStringOrUri() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String nullIss = SdJwtFixture.signRaw(base(fixture).put("iss", JSONObject.NULL).toString(), fixture.issuerKey,
                fixture.leaf) + "~" + fixture.disclosure + "~";
        VerificationReport report = verify(fixture, nullIss, Optional.of(fixture.ca), Options.strict());
        assertEquals(List.of("x5c.san:issMismatch"), failures(report), report.toString());
        assertProblem(report, IndependentSdJwtVerifier.CHECK_SAN, "issMismatch", "iss is null",
                "the null is named, not read as an absent iss");
    }

    /**
     * Review round 2, m1: SD-JWT VC -28 2.2.2.3 makes iss OPTIONAL and, with x5c, the issuer is the leaf's subject (2.5):
     * an absent iss passes, Multipaz's "missing 'iss'" finding included, unless the verifier's policy demands one.
     */
    @Test
    void anAbsentIssPassesUnlessThePolicyRequiresIt() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String noIss = fixture.credential(null, body -> body.remove("iss"));
        VerificationReport optional = verify(fixture, noIss, Optional.of(fixture.ca), Options.strict());
        assertEquals(List.of(), failures(optional));
        assertMessage(optional, IndependentSdJwtVerifier.CHECK_SAN, "OPTIONAL (SD-JWT VC -28 2.2.2.3)");
        assertMessage(optional, IndependentSdJwtVerifier.CHECK_SAN, "CN=Fixture Issuer");
        VerificationReport required = verify(fixture, noIss, Optional.of(fixture.ca), Options.strict().withIssRequired());
        assertEquals(List.of("x5c.san:noIss"), failures(required));
        assertProblem(required, IndependentSdJwtVerifier.CHECK_SAN, "noIss", "policy requires one",
                "the verifier's own check reports it, not only Multipaz's finding");
        assertEquals(List.of(), failures(fixture, fixture.credential(), Options.strict().withIssRequired()),
                "a present iss under the leaf's URI SAN passes the stricter policy too");
    }

    /**
     * Review round 3, MA-2: the owner's decision D-N15 (and -08 3.5, doc 21 R3): a present {@code iss} is bound by a URI
     * SAN exactly equal to it <i>or</i>, for an https {@code iss}, by a dNSName SAN equal to its host. Either form
     * suffices, whatever the other SANs say; a leaf whose SANs match neither way is {@code issMismatch}.
     */
    @Test
    void issIsBoundByAUriSanOrByTheDnsNameOfAnHttpsIss() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String oid4vci = "https://issuer.example.org/oid4vci";
        X509Certificate both = SdJwtFixture.certificate(fixture.issuerKey, "CN=Fixture Issuer", fixture.caKey, false,
                "issuer.example.org", oid4vci);
        assertEquals(List.of(), sanCodes(fixture, both, oid4vci), "the URI SAN equals iss");
        assertEquals(List.of(), sanCodes(fixture, both, "https://issuer.example.org/other"),
                "the URI SAN differs from iss, and the dNSName equals the host of the https iss: D-N15 accepts either");
        assertEquals(List.of("x5c.san:issMismatch"), sanCodes(fixture, both, "https://elsewhere.example.org/oid4vci"),
                "neither the URI SAN nor the dNSName matches");
        X509Certificate dnsOnly = SdJwtFixture.certificate(fixture.issuerKey, "CN=Fixture Issuer", fixture.caKey, false,
                "issuer.example.org", null);
        assertEquals(List.of(), sanCodes(fixture, dnsOnly, "https://issuer.example.org/other"),
                "the dNSName SAN covers every https iss on its host");
        assertEquals(List.of("x5c.san:issMismatch"), sanCodes(fixture, dnsOnly, "https://elsewhere.example.org/other"));
        // review round 2, m3: a dNSName binds only an https iss, with a URI SAN beside it or not
        assertEquals(List.of("x5c.san:issMismatch"), sanCodes(fixture, dnsOnly, "http://issuer.example.org/other"),
                "an http iss on the dNSName host is not covered");
        assertEquals(List.of("x5c.san:issMismatch"), sanCodes(fixture, both, "http://issuer.example.org/oid4vci"));
        assertEquals(List.of("x5c.san:issMismatch"), sanCodes(fixture, dnsOnly, "dns:issuer.example.org"));
        X509Certificate uriOnly = SdJwtFixture.certificate(fixture.issuerKey, "CN=Fixture Issuer", fixture.caKey, false,
                null, oid4vci);
        assertEquals(List.of("x5c.san:issMismatch"), sanCodes(fixture, uriOnly, "https://issuer.example.org/oid4vci/"),
                "a URI SAN matches iss exactly, not by prefix");
    }

    /** Review round 2, nit: a SAN extension the JDK cannot parse is reported as unreadable, not as a mismatch or no SAN. */
    @Test
    void anUnreadableSanIsReportedAsSuch() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        X509Certificate garbled = SdJwtFixture.issue(fixture.issuerKey, "CN=Fixture Issuer", fixture.caKey, "CN=Fixture CA",
                builder -> {
                    builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
                    builder.addExtension(Extension.subjectAlternativeName, false, new DERUTF8String("not GeneralNames"));
                });
        assertEquals(List.of("x5c.san:unreadable"), sanCodes(fixture, garbled, SdJwtFixture.ISS));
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

    /**
     * Review round 2, m5: every claim SD-JWT VC -28 2.2.2.3 says "MUST NOT be included in Disclosures" is refused when a
     * top-level disclosure carries it, with the verifier's own finding (whatever Multipaz's validateVc says). A claim
     * already in the clear is the claimExists defect, so each case discloses a name the payload does not carry.
     */
    @Test
    void everyClaimSdJwtVcKeepsInTheClearIsNotDisclosable() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        List<String> checked = new ArrayList<>();
        for (Object[] claim : new Object[][] {{"iss", SdJwtFixture.ISS}, {"nbf", at.getEpochSecond()},
                {"exp", at.getEpochSecond() + 86400}, {"cnf", new JSONObject().put("jwk",
                        new JSONObject(fixture.holder.toPublicJWK().toJSONString()))}, {"vct", SdJwtFixture.VCT},
                {"vct#integrity", "sha256-WjQ0x3uMEkKJW4kSnrkNbCpqsHL5IOpSrHB0ry/ZKGU="},
                {"aka_vcts", new JSONArray().put("https://issuer.example.org/vct/older")},
                {"status", new JSONObject().put("status_list", new JSONObject().put("idx", 1)
                        .put("uri", "https://issuer.example.org/status/1"))}}) {
            String name = (String) claim[0];
            String disclosure = SdJwtFixture.disclosure(name, claim[1]);
            JSONObject payload = fixture.claims();
            payload.remove(name);
            String credential = fixture.issue(payload.put("_sd", new JSONArray().put(SdJwtFixture.digest(disclosure))),
                    disclosure);
            VerificationReport report = verify(fixture, credential, Optional.of(fixture.ca), Options.strict());
            assertProblem(report, CHECK_DISCLOSURES, "notDisclosable", "the credential discloses " + name + " selectively",
                    name + " is one of -28 2.2.2.3's clear claims");
            checked.add(name);
        }
        assertEquals(IndependentSdJwtVerifier.NOT_DISCLOSABLE, Set.copyOf(checked),
                "the test covers exactly the verifier's list, which is -28 2.2.2.3's");
        for (String name : List.of("vct#integrity", "aka_vcts")) {
            String disclosure = SdJwtFixture.disclosure(name, "x");
            assertEquals(List.of("sdjwt.disclosures:notDisclosable"), failures(fixture, fixture.issue(fixture.claims()
                    .put("_sd", new JSONArray().put(SdJwtFixture.digest(disclosure))), disclosure), Options.strict()),
                    name + " disclosed is that defect and nothing else");
        }
        for (String name : List.of("sub", "iat")) {
            String disclosure = SdJwtFixture.disclosure(name, "sub".equals(name) ? "holder-1" : at.getEpochSecond());
            assertEquals(List.of(), failures(fixture, fixture.issue(fixture.claims()
                    .put("_sd", new JSONArray().put(SdJwtFixture.digest(disclosure))), disclosure), Options.strict()),
                    name + " MAY be selectively disclosed (-28 2.2.2.3)");
        }
    }

    /**
     * Review round 3, m-b: -28 2.2.2.3 keeps the clear claims "including any of their subclaims" out of Disclosures, so a
     * disclosure anywhere under one is {@code notDisclosable}: {@code status.status_list}, {@code cnf.jwk}, an
     * {@code aka_vcts} element. A subclaim of a claim that may be disclosed (an address's city) stays allowed.
     */
    @Test
    void aClaimKeptInTheClearKeepsItsSubclaimsInTheClear() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String statusList = SdJwtFixture.disclosure("status_list", new JSONObject().put("idx", 1)
                .put("uri", "https://issuer.example.org/status/1"));
        VerificationReport status = verify(fixture, fixture.issue(fixture.claims().put("status", new JSONObject()
                .put("_sd", new JSONArray().put(SdJwtFixture.digest(statusList)))), statusList), Optional.of(fixture.ca),
                Options.strict());
        assertProblem(status, CHECK_DISCLOSURES, "notDisclosable", "the disclosure of status_list is inside status,",
                "status.status_list disclosed");
        assertEquals(List.of("sdjwt.disclosures:notDisclosable"), failures(status).stream()
                .filter(code -> code.startsWith(CHECK_DISCLOSURES)).toList(), status.toString());

        String jwk = SdJwtFixture.disclosure("jwk", new JSONObject(fixture.holder.toPublicJWK().toJSONString()));
        JSONObject cnfPayload = fixture.claims().put("cnf", new JSONObject()
                .put("_sd", new JSONArray().put(SdJwtFixture.digest(jwk))));
        VerificationReport cnf = verify(fixture, fixture.issue(cnfPayload, jwk), Optional.of(fixture.ca), Options.strict());
        assertProblem(cnf, CHECK_DISCLOSURES, "notDisclosable", "the disclosure of jwk is inside cnf,", "cnf.jwk disclosed");
        assertEquals(List.of("cnf:holderKeyUnresolvable", "sdjwt.disclosures:notDisclosable", "sdjwt.kb:noCnfJwk",
                "sdjwt.kb:signatureUnchecked"), failures(cnf),
                "a disclosed cnf.jwk is no bound key: the clear cnf names none" + System.lineSeparator() + cnf);

        String older = SdJwtFixture.arrayDisclosure("older", "https://issuer.example.org/vct/older");
        VerificationReport aka = verify(fixture, fixture.issue(fixture.claims().put("aka_vcts", new JSONArray()
                .put(new JSONObject().put("...", SdJwtFixture.digest(older)))), older), Optional.of(fixture.ca),
                Options.strict());
        assertEquals(List.of("sdjwt.disclosures:notDisclosable"), failures(aka), aka.toString());
        assertProblem(aka, CHECK_DISCLOSURES, "notDisclosable", "the disclosure of an array element is inside aka_vcts,",
                "an aka_vcts element disclosed");

        String city = SdJwtFixture.disclosure("city", "Bengaluru");
        assertEquals(List.of(), failures(fixture, fixture.issue(fixture.claims().put("address", new JSONObject()
                .put("_sd", new JSONArray().put(SdJwtFixture.digest(city)))), city), Options.strict()),
                "a subclaim of a claim that may be disclosed may be disclosed too");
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
        assertEquals(List.of("cnf:missing", "sdjwt.kb:noCnfJwk", "sdjwt.kb:signatureUnchecked"),
                failures(fixture, fixture.credential(null, body -> body.remove("cnf")), Options.strict()),
                "with no cnf there is no holder key, so the presentation's signature is unchecked");
        String holderDid = "did:jwk:" + SdJwtFixture.base64Url(
                fixture.holder.toPublicJWK().toJSONString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
        VerificationReport kidOnly = verify(fixture, fixture.credential(null,
                body -> body.put("cnf", new JSONObject().put("kid", holderDid))), Optional.of(fixture.ca), Options.strict());
        assertEquals(List.of("cnf:kidOnly", "sdjwt.kb:noCnfJwk"), failures(kidOnly),
                "the did:jwk names the holder, so the only defects are that cnf binds through a kid alone and the "
                        + "binding cannot be verified the standard way");
        assertProblem(kidOnly, IndependentSdJwtVerifier.CHECK_CNF, "kidOnly", "binds the holder only through the kid",
                "the verifier's own reading reports it, not only Multipaz's finding: the x509-file sample, whose "
                        + "validateVc is skipped, depends on it");
        String privateDid = "did:jwk:" + SdJwtFixture.base64Url(fixture.holder.toJSONString().getBytes(StandardCharsets.UTF_8));
        assertEquals(List.of("cnf:kidOnly", "cnf:privateKey", "sdjwt.kb:noCnfJwk"), failures(fixture, fixture.credential(
                null, body -> body.put("cnf", new JSONObject().put("kid", privateDid))), Options.strict()),
                "review round 2: a did:jwk that encodes the private key is refused like a private cnf.jwk");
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

    /**
     * Review round 2, M-A: a cnf.kid that is no did:jwk names no key the verifier can resolve, so nobody checks the
     * presentation's signature. That is {@code cnf:holderKeyUnresolvable} and {@code sdjwt.kb:signatureUnchecked}, and the
     * second can never be declared: the keymanager samples' gap set (SdJwtSampleWriter.KEYMANAGER_GAPS, whose binding
     * lines are {@code cnf:kidOnly} and {@code sdjwt.kb:noCnfJwk}) does not cover a presentation another holder signed.
     */
    @Test
    void aKidThatIsNoDidJwkLeavesThePresentationUncheckedAndThatIsNeverAccepted() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String credential = fixture.credential(null, body -> body.put("cnf", new JSONObject().put("kid", "holder-key-1")));
        IndependentSdJwtVerifier.KeyBinding foreign = SdJwtFixture.present(credential, new SdJwtFixture().holder, at,
                null, null);
        VerificationReport report = verifier.verify(credential, fixture.holder, Optional.of(fixture.ca),
                Optional.of(foreign), at, Options.strict());
        List<String> expected = List.of("cnf:holderKeyUnresolvable", "cnf:kidOnly", "sdjwt.kb:noCnfJwk",
                "sdjwt.kb:signatureUnchecked");
        assertEquals(expected, failures(report), report.toString());
        assertProblem(report, CHECK_KB, "signatureUnchecked", "nobody checked the KB-JWT's signature", "the reason");
        AcceptedGaps keymanager = keymanagerGaps();
        AssertionError underKeymanager = assertThrows(AssertionError.class, () -> keymanager.assertMatches(report, "kid"));
        assertTrue(underKeymanager.getMessage().contains("not an accepted gap of kid: sdjwt.kb:signatureUnchecked"),
                underKeymanager.getMessage());
        AcceptedGaps everythingElse = IndependentSdJwtVerifier.parseGaps("cnf:kidOnly # F3\n"
                + "cnf:holderKeyUnresolvable # a bare kid\n"
                + "sdjwt.kb:noCnfJwk # F3\n", "everything-else.gaps");
        AssertionError alone = assertThrows(AssertionError.class, () -> everythingElse.assertMatches(report, "kid"));
        assertEquals(1, alone.getMessage().lines().filter(line -> line.contains("not an accepted gap")).count(),
                alone.getMessage());
        assertTrue(alone.getMessage().contains("not an accepted gap of kid: sdjwt.kb:signatureUnchecked"),
                alone.getMessage());
        // the holder's own signature changes nothing: unchecked is unchecked
        assertEquals(expected, failures(verifier.verify(credential, fixture.holder, Optional.of(fixture.ca),
                Optional.of(fixture.present(credential, at)), at, Options.strict())));
        // a did:jwk that does not decode resolves no key either; a cnf with neither jwk nor kid is not kid-only
        String undecodable = fixture.credential(null, body -> body.put("cnf",
                new JSONObject().put("kid", "did:jwk:bm90LWEtandr")));
        assertEquals(expected, failures(verifier.verify(undecodable, fixture.holder, Optional.of(fixture.ca),
                Optional.of(SdJwtFixture.present(undecodable, new SdJwtFixture().holder, at, null, null)), at,
                Options.strict())));
        String neither = fixture.credential(null, body -> body.put("cnf", new JSONObject().put("x5t#S256", "AAAA")));
        assertEquals(List.of("cnf:holderKeyUnresolvable", "sdjwt.kb:noCnfJwk", "sdjwt.kb:signatureUnchecked"),
                failures(verifier.verify(neither, fixture.holder, Optional.of(fixture.ca), Optional.of(
                        SdJwtFixture.present(neither, new SdJwtFixture().holder, at, null, null)), at, Options.strict())));
    }

    /**
     * Review round 3, MA-1: a {@code cnf.jwk} that is present but no JWK binds no key, and the kid beside it is never
     * consulted. The repro: {@code cnf} carries {@code {"kty":"EC"}} next to another holder's {@code did:jwk}, and that
     * other holder signs the presentation. Falling back to the kid verified it under the unvetted key and reported only
     * {@code cnf:notJwk} and {@code sdjwt.kb:noCnfJwk}, which the keymanager gap lines accepted. Now the KB-JWT is
     * unchecked, and both {@code cnf:jwkMalformed} and {@code sdjwt.kb:signatureUnchecked} are never declarable.
     */
    @Test
    void aMalformedCnfJwkNeverFallsBackToTheKid() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        SdJwtFixture other = new SdJwtFixture();
        String otherDid = "did:jwk:" + SdJwtFixture.base64Url(
                other.holder.toPublicJWK().toJSONString().getBytes(StandardCharsets.UTF_8));
        String credential = fixture.credential(null, body -> body.put("cnf", new JSONObject()
                .put("jwk", new JSONObject().put("kty", "EC")).put("kid", otherDid)));
        VerificationReport report = verifier.verify(credential, fixture.holder, Optional.of(fixture.ca),
                Optional.of(SdJwtFixture.present(credential, other.holder, at, null, null)), at, Options.strict());
        List<String> expected = List.of("cnf:jwkMalformed", "sdjwt.kb:noCnfJwk", "sdjwt.kb:signatureUnchecked");
        assertEquals(expected, failures(report), report.toString());
        assertProblem(report, IndependentSdJwtVerifier.CHECK_CNF, "jwkMalformed", "is not consulted",
                "the kid beside the broken jwk is named and ignored");
        assertProblem(report, IndependentSdJwtVerifier.CHECK_CNF, "jwkMalformed", "Multipaz validateVc: ",
                "Multipaz's 'Failed to parse public key from cnf.jwk' agrees under the same code");
        AssertionError underKeymanager = assertThrows(AssertionError.class, () -> keymanagerGaps()
                .assertMatches(report, "malformed-jwk"));
        assertTrue(underKeymanager.getMessage().contains("not an accepted gap of malformed-jwk: cnf:jwkMalformed")
                && underKeymanager.getMessage().contains("not an accepted gap of malformed-jwk: sdjwt.kb:signatureUnchecked"),
                underKeymanager.getMessage());
        IllegalArgumentException declared = assertThrows(IllegalArgumentException.class, () -> IndependentSdJwtVerifier
                .parseGaps("cnf:jwkMalformed # a broken jwk\n", "s.gaps"));
        assertTrue(declared.getMessage().contains("can never be a .gaps line"), declared.getMessage());
        // the holder's own signature changes nothing: no key is bound, so nothing was checked
        assertEquals(expected, failures(verifier.verify(credential, fixture.holder, Optional.of(fixture.ca),
                Optional.of(fixture.present(credential, at)), at, Options.strict())));
        // every unreadable jwk value, with the other holder's kid beside it, binds no key
        for (Object jwk : List.of(JSONObject.NULL, new JSONObject(), new JSONObject().put("kty", "EC").put("crv", "P-256"),
                new JSONArray())) {
            String broken = fixture.credential(null, body -> body.put("cnf", new JSONObject().put("jwk", jwk)
                    .put("kid", otherDid)));
            List<String> reported = failures(verifier.verify(broken, fixture.holder, Optional.of(fixture.ca),
                    Optional.of(SdJwtFixture.present(broken, other.holder, at, null, null)), at, Options.strict()));
            assertTrue(reported.containsAll(expected) && !reported.contains("cnf:kidOnly"), jwk + ": " + reported);
        }
        // without any jwk member the did:jwk is the bound key: the other holder's presentation verifies under it, and
        // cnf says it is not the holder key the issuance proof carried
        String kidOnly = fixture.credential(null, body -> body.put("cnf", new JSONObject().put("kid", otherDid)));
        assertEquals(List.of("cnf:kidOnly", "cnf:notTheHolderKey", "sdjwt.kb:noCnfJwk"), failures(verifier.verify(kidOnly,
                fixture.holder, Optional.of(fixture.ca), Optional.of(SdJwtFixture.present(kidOnly, other.holder, at, null,
                        null)), at, Options.strict())));
    }

    /** The binding lines and the issuer-certificate lines the keymanager samples declare (SdJwtSampleWriter.KEYMANAGER_GAPS). */
    static AcceptedGaps keymanagerGaps() {
        return IndependentSdJwtVerifier.parseGaps("x5c.anchor:noAnchorSupplied # G13\n"
                + "x5c.leafProfile:isCa # keymanager CA:TRUE\n"
                + "x5c.leafProfile:keyCertSign # keymanager keyCertSign\n"
                + "x5c.san:noSan # no SAN\n"
                + "cnf:kidOnly # F3\n"
                + "sdjwt.kb:noCnfJwk # F3\n", "keymanager.gaps");
    }

    /**
     * Review round 2, m6: Multipaz {@code SdJwt.verify} is given the x5c leaf key, so it checks the issuer signature and
     * processes the disclosures in one call, and refuses a flipped signature itself. The defect is reported once:
     * the disclosures still process, and {@code SdJwtKb.verify} is not handed the key of a signature that failed.
     */
    @Test
    void multipazSdJwtVerifyChecksTheIssuerSignatureUnderTheLeafKey() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String flipped = flipSignature(fixture.credential());
        VerificationReport report = verify(fixture, flipped, Optional.of(fixture.ca), Options.strict());
        assertEquals(List.of("sdjwt.signature:invalid"), failures(report), report.toString());
        assertProblem(report, CHECK_SIGNATURE, "invalid", "Multipaz SdJwt.verify, given the x5c leaf key, refuses",
                "SdJwt.verify itself refuses the signature");
        assertProblem(report, CHECK_SIGNATURE, "invalid", "Multipaz JsonWebSignature.verify rejects",
                "and so does the JWS check on its own");
        assertMessage(report, CHECK_DISCLOSURES, "Multipaz SdJwt.verify discloses");
        assertMessage(report, CHECK_KB, "no issuer key: the issuer signature did not verify");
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

    /** One bit of the issuer's signature flipped. */
    static String flipSignature(String credential) {
        int tilde = credential.indexOf('~');
        String jws = credential.substring(0, tilde);
        int dot = jws.lastIndexOf('.');
        byte[] signature = Base64.getUrlDecoder().decode(jws.substring(dot + 1));
        signature[signature.length / 2] ^= 0x01;
        return jws.substring(0, dot + 1) + Base64.getUrlEncoder().withoutPadding().encodeToString(signature)
                + credential.substring(tilde);
    }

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
