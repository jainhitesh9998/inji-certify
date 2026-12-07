/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
package io.mosip.certify.testkit.sdjwt;

import com.nimbusds.jose.jwk.JWK;
import io.mosip.certify.testkit.mdoc.AcceptedGaps;
import io.mosip.certify.testkit.mdoc.VerificationReport;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralSubtree;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.NameConstraints;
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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static io.mosip.certify.testkit.sdjwt.IndependentSdJwtVerifier.CHECK_DISCLOSURES;
import static io.mosip.certify.testkit.sdjwt.IndependentSdJwtVerifier.CHECK_KB;
import static io.mosip.certify.testkit.sdjwt.IndependentSdJwtVerifier.CHECK_LEAF_PROFILE;
import static io.mosip.certify.testkit.sdjwt.IndependentSdJwtVerifier.CHECK_MULTIPAZ;
import static io.mosip.certify.testkit.sdjwt.IndependentSdJwtVerifier.CHECK_SIGNATURE;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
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

    /**
     * Review round 5, major 2 (GPT-6.1 Sol's reproduction): {@code x5c = [the signing leaf, an unrelated leaf]} with no
     * anchor supplied reported only {@code x5c.anchor:noAnchorSupplied}, which every keymanager sample declares, because
     * the chain was looked at only once an anchor was given. The chain's own defects are found without one, under their
     * own codes, and the name and signature breaks are never declarable.
     */
    @Test
    void noAnchorDoesNotHideAnUnrelatedCertificateInTheChain() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        SdJwtFixture unrelated = new SdJwtFixture();
        JSONArray chain = new JSONArray().put(SdJwtFixture.certificateBase64(fixture.leaf))
                .put(SdJwtFixture.certificateBase64(unrelated.leaf));
        String credential = SdJwtFixture.sign(header -> header.put("x5c", chain), fixture.claims(), fixture.issuerKey,
                fixture.leaf) + "~";
        VerificationReport report = verifier.verify(credential, fixture.holder.toPublicJWK(), Optional.empty(),
                Optional.of(fixture.present(credential, at)), at, Options.strict());
        // review round 6: the JDK's path processing runs without an anchor too, and gives the anchored run's code
        assertEquals(List.of("x5c.anchor:issuerNameMismatch", "x5c.anchor:issuerNotCa",
                "x5c.anchor:issuerSignatureInvalid", "x5c.anchor:noAnchorSupplied", "x5c.anchor:pkix:INVALID_KEY_USAGE"),
                failures(report), report.toString());
        AcceptedGaps noAnchor = IndependentSdJwtVerifier.parseGaps(
                "x5c.anchor:noAnchorSupplied # existing keymanager gap\n", "current.gaps");
        AssertionError hidden = assertThrows(AssertionError.class, () -> noAnchor.assertMatches(report, "unrelated-chain"),
                "No anchor should not hide a broken adjacent issuer signature");
        assertTrue(hidden.getMessage().contains("not an accepted gap of unrelated-chain: x5c.anchor:issuerSignatureInvalid")
                && hidden.getMessage().contains("not an accepted gap of unrelated-chain: x5c.anchor:issuerNameMismatch"),
                hidden.getMessage());
        assertThrows(AssertionError.class, () -> keymanagerGaps().assertMatches(report, "unrelated-chain"));
        // with the anchor the chain defects keep their codes, beside the anchor's own
        List<String> anchored = codes(fixture, credential, Optional.of(fixture.ca));
        assertTrue(anchored.containsAll(List.of("x5c.anchor:issuerNameMismatch", "x5c.anchor:issuerNotCa",
                "x5c.anchor:issuerSignatureInvalid", "x5c.anchor:notAnchored", "x5c.anchor:pkix:INVALID_KEY_USAGE")),
                anchored.toString());
    }

    /**
     * Review round 5, major 2: each RFC 5280 6.1 rule over adjacent {@code x5c} certificates has its own code, found with
     * no anchor supplied. A sound two-certificate chain reports {@code noAnchorSupplied} alone, and anchors cleanly.
     */
    @Test
    void eachChainRuleHasItsOwnCodeWithoutAnAnchor() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        KeyPair intermediateKey = SdJwtFixture.keyPair();
        X509Certificate intermediate = intermediate(intermediateKey, "CN=Fixture Intermediate", fixture.caKey,
                "CN=Fixture CA", 0);
        KeyPair leafKey = SdJwtFixture.keyPair();
        X509Certificate leaf = chainLeaf(leafKey, intermediateKey, "CN=Fixture Intermediate");
        assertEquals(List.of("x5c.anchor:noAnchorSupplied"), chainCodes(fixture, leafKey, Optional.empty(), at, leaf,
                intermediate), "a sound chain");
        assertEquals(List.of(), chainCodes(fixture, leafKey, Optional.of(fixture.ca), at, leaf, intermediate),
                "which anchors");

        // RFC 5280 6.1.3 (a)(1): the names chain, but another key signed (an impostor named like the issuer)
        X509Certificate impostor = intermediate(SdJwtFixture.keyPair(), "CN=Fixture Intermediate", SdJwtFixture.keyPair(),
                "CN=Elsewhere", 0);
        assertEquals(List.of("x5c.anchor:issuerSignatureInvalid", "x5c.anchor:noAnchorSupplied",
                "x5c.anchor:pkix:INVALID_SIGNATURE"), chainCodes(fixture, leafKey, Optional.empty(), at, leaf, impostor),
                "review round 6: the JDK's path processing runs without an anchor too");
        // (a)(4): the issuer's key signed, but the leaf names another issuer
        X509Certificate misnamed = chainLeaf(leafKey, intermediateKey, "CN=Somebody Else");
        assertEquals(List.of("x5c.anchor:issuerNameMismatch", "x5c.anchor:noAnchorSupplied",
                "x5c.anchor:pkix:NAME_CHAINING"), chainCodes(fixture, leafKey, Optional.empty(), at, misnamed, intermediate));
        assertAnchoredAlsoReports(fixture, leafKey, "x5c.anchor:pkix:NAME_CHAINING", misnamed, intermediate);

        // 6.1.4 (k): an issuer without basicConstraints cA TRUE; (n): one whose keyUsage omits keyCertSign
        X509Certificate noBasicConstraints = SdJwtFixture.issue(intermediateKey, "CN=Fixture Intermediate", fixture.caKey,
                "CN=Fixture CA", builder -> builder.addExtension(Extension.keyUsage, true,
                        new KeyUsage(KeyUsage.keyCertSign)));
        VerificationReport notCa = chainReport(fixture, leafKey, Optional.empty(), at, leaf, noBasicConstraints);
        assertEquals(List.of("x5c.anchor:issuerNotCa", "x5c.anchor:noAnchorSupplied", "x5c.anchor:pkix:NOT_CA_CERT"),
                failures(notCa), notCa.toString());
        assertAnchoredAlsoReports(fixture, leafKey, "x5c.anchor:pkix:NOT_CA_CERT", leaf, noBasicConstraints);
        assertProblem(notCa, IndependentSdJwtVerifier.CHECK_ANCHOR, "issuerNotCa", "6.1.4 (k)", "cA");
        X509Certificate noCertSign = SdJwtFixture.issue(intermediateKey, "CN=Fixture Intermediate", fixture.caKey,
                "CN=Fixture CA", builder -> {
                    builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(0));
                    builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
                });
        VerificationReport noSign = chainReport(fixture, leafKey, Optional.empty(), at, leaf, noCertSign);
        assertEquals(List.of("x5c.anchor:issuerNotCa", "x5c.anchor:noAnchorSupplied", "x5c.anchor:pkix:INVALID_KEY_USAGE"),
                failures(noSign), noSign.toString());
        assertAnchoredAlsoReports(fixture, leafKey, "x5c.anchor:pkix:INVALID_KEY_USAGE", leaf, noCertSign);
        assertProblem(noSign, IndependentSdJwtVerifier.CHECK_ANCHOR, "issuerNotCa", "6.1.4 (n)", "keyCertSign");

        // (l), (m): a second intermediate below one whose pathLenConstraint is 0
        KeyPair secondKey = SdJwtFixture.keyPair();
        X509Certificate second = intermediate(secondKey, "CN=Fixture Intermediate 2", intermediateKey,
                "CN=Fixture Intermediate", 0);
        X509Certificate deepLeaf = chainLeaf(leafKey, secondKey, "CN=Fixture Intermediate 2");
        assertEquals(List.of("x5c.anchor:noAnchorSupplied", "x5c.anchor:pathLenExceeded", "x5c.anchor:pkix:PATH_TOO_LONG"),
                chainCodes(fixture, leafKey, Optional.empty(), at, deepLeaf, second, intermediate));
        assertAnchoredAlsoReports(fixture, leafKey, "x5c.anchor:pkix:PATH_TOO_LONG", deepLeaf, second, intermediate);
        X509Certificate roomier = intermediate(intermediateKey, "CN=Fixture Intermediate", fixture.caKey, "CN=Fixture CA", 1);
        assertEquals(List.of("x5c.anchor:noAnchorSupplied"),
                chainCodes(fixture, leafKey, Optional.empty(), at, deepLeaf, second, roomier), "pathLenConstraint 1 admits it");

        // 6.1.3 (a)(2): every x5c certificate is valid at the verification time, anchor or not
        Instant later = at.plus(800, ChronoUnit.DAYS);
        assertEquals(List.of("x5c.anchor:noAnchorSupplied", "x5c.anchor:notValidAt:0", "x5c.anchor:notValidAt:1",
                "x5c.anchor:pkix:EXPIRED"), chainCodes(fixture, leafKey, Optional.empty(), later, leaf, intermediate));
        assertTrue(chainCodes(fixture, leafKey, Optional.of(fixture.ca), later, leaf, intermediate)
                .contains("x5c.anchor:pkix:EXPIRED"), "the anchored run's code");

        // the profile and validity codes are declarable, like the leaf's; the break of the chain itself is not
        assertEquals(Set.of("x5c.anchor:issuerNotCa", "x5c.anchor:pathLenExceeded", "x5c.anchor:notValidAt:1"),
                IndependentSdJwtVerifier.parseGaps("x5c.anchor:issuerNotCa # r\nx5c.anchor:pathLenExceeded # r\n"
                        + "x5c.anchor:notValidAt:1 # r\n", "s.gaps").gaps().keySet());
        for (String code : List.of("issuerNameMismatch", "issuerSignatureInvalid")) {
            IllegalArgumentException declared = assertThrows(IllegalArgumentException.class, () -> IndependentSdJwtVerifier
                    .parseGaps("x5c.anchor:" + code + " # a reason\n", "s.gaps"), code);
            assertTrue(declared.getMessage().contains("can never be a .gaps line"), declared.getMessage());
        }
    }

    /** The same x5c anchored at the fixture root gives the code the unanchored run gave (review round 6). */
    void assertAnchoredAlsoReports(SdJwtFixture fixture, KeyPair leafKey, String code, X509Certificate... x5c)
            throws Exception {
        List<String> anchored = chainCodes(fixture, leafKey, Optional.of(fixture.ca), at, x5c);
        assertTrue(anchored.contains(code), "anchored: " + anchored);
    }

    /** A CA certificate (basicConstraints cA TRUE with {@code pathLength}, keyCertSign) for {@code key}. */
    static X509Certificate intermediate(KeyPair key, String subject, KeyPair signer, String issuer, int pathLength)
            throws Exception {
        return SdJwtFixture.issue(key, subject, signer, issuer, builder -> {
            builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(pathLength));
            builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign));
        });
    }

    /** An end-entity signing leaf for {@code key} with a URI SAN equal to iss, naming {@code issuer}, signed by {@code signer}. */
    static X509Certificate chainLeaf(KeyPair key, KeyPair signer, String issuer) throws Exception {
        return SdJwtFixture.issue(key, "CN=Fixture Issuer", signer, issuer, builder -> {
            builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
            SdJwtFixture.sans(builder, null, SdJwtFixture.ISS);
        });
    }

    /** The fixture's claims signed by {@code leafKey} under {@code x5c}, presented by the holder and verified at {@code when}. */
    VerificationReport chainReport(SdJwtFixture fixture, KeyPair leafKey, Optional<X509Certificate> anchor, Instant when,
                                   X509Certificate... x5c) throws Exception {
        JSONArray chain = new JSONArray();
        for (X509Certificate certificate : x5c) {
            chain.put(SdJwtFixture.certificateBase64(certificate));
        }
        String credential = SdJwtFixture.sign(header -> header.put("x5c", chain), fixture.claims(), leafKey, x5c[0]) + "~";
        return verifier.verify(credential, fixture.holder, anchor, Optional.of(SdJwtFixture.present(credential,
                fixture.holder, when, null, null)), when, Options.strict());
    }

    List<String> chainCodes(SdJwtFixture fixture, KeyPair leafKey, Optional<X509Certificate> anchor, Instant when,
                            X509Certificate... x5c) throws Exception {
        VerificationReport report = chainReport(fixture, leafKey, anchor, when, x5c);
        List<String> codes = failures(report);
        assertEquals(codes, codes.stream().filter(code -> code.startsWith("x5c.anchor:")).toList(),
                "only the chain may fail here" + System.lineSeparator() + report);
        return codes;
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

    /**
     * Review round 4, nits 2 and 4: a URI SAN is compared with {@code iss} as RFC 5280 7.4 says (scheme and host without
     * case, RFC 3986 6.2.2.1; the path exactly), a dNSName with the host's labels without case; userinfo in an http(s)
     * {@code iss} is refused whatever the SANs say (RFC 9110 4.2.4); the host's one trailing dot names the same fully
     * qualified domain (RFC 3986 3.2.2), while a dNSName ending in a dot is outside RFC 5280 4.2.1.6's preferred name
     * syntax and binds nothing.
     */
    @Test
    void issAndTheLeafsNamesAreComparedAsRfc5280Says() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        X509Certificate upperDns = san(fixture, "Issuer.Example.ORG", null);
        assertEquals(List.of(), sanCodes(fixture, upperDns, "https://ISSUER.example.org/x"),
                "DNS labels compare without case, on both sides");
        assertEquals(List.of(), sanCodes(fixture, upperDns, "HTTPS://issuer.example.org"), "and so does the scheme");
        X509Certificate uri = san(fixture, null, "https://Issuer.Example.org/oid4vci");
        assertEquals(List.of(), sanCodes(fixture, uri, "HTTPS://issuer.EXAMPLE.org/oid4vci"),
                "RFC 5280 7.4: scheme and host without case");
        assertEquals(List.of("x5c.san:issMismatch"), sanCodes(fixture, uri, "https://issuer.example.org/OID4VCI"),
                "the path is compared exactly");
        assertEquals(List.of("x5c.san:issMismatch"), sanCodes(fixture, uri, "https://issuer.example.org:8443/oid4vci"),
                "and so is the port");
        assertTrue(IndependentSdJwtVerifier.Doc.sameUri("urn:Example:issuer", "URN:Example:issuer"));
        assertTrue(!IndependentSdJwtVerifier.Doc.sameUri("urn:example:issuer", "urn:Example:issuer"),
                "an opaque URI's scheme-specific part is compared exactly");

        X509Certificate dns = san(fixture, "issuer.example.org", null);
        VerificationReport userinfo = verify(fixture, SdJwtFixture.sign(null, base(fixture)
                .put("iss", "https://user:pw@issuer.example.org/x"), fixture.issuerKey, dns) + "~" + fixture.disclosure + "~",
                Optional.of(fixture.ca), Options.strict());
        assertEquals(List.of("x5c.san:issUserinfo"), failures(userinfo), userinfo.toString());
        assertProblem(userinfo, IndependentSdJwtVerifier.CHECK_SAN, "issUserinfo", "RFC 9110 4.2.4", "the reason");
        String withUser = "https://user@issuer.example.org/oid4vci";
        assertEquals(List.of("x5c.san:issUserinfo"), sanCodes(fixture, san(fixture, null, withUser), withUser),
                "refused even when a URI SAN names that iss exactly");
        assertEquals(List.of("x5c.san:issMismatch"), sanCodes(fixture, dns, "https://evil.example#@issuer.example.org"),
                "an '@' in the fragment is no userinfo, and the host is evil.example");

        assertEquals(List.of(), sanCodes(fixture, dns, "https://issuer.example.org./x"),
                "RFC 3986 3.2.2: the rightmost label may be followed by a single '.', the same fully qualified name");
        assertEquals(List.of("x5c.san:issMismatch"), sanCodes(fixture, san(fixture, null, "https://issuer.example.org/x"),
                "https://issuer.example.org./x"), "a URI SAN is compared as a URI, where the dot is significant");
        assertEquals(List.of("x5c.san:issMismatch"), sanCodes(fixture, san(fixture, "issuer.example.org.", null),
                "https://issuer.example.org/x"), "a dNSName ending in '.' is outside the preferred name syntax");
    }

    static X509Certificate san(SdJwtFixture fixture, String dnsName, String uri) throws Exception {
        return SdJwtFixture.certificate(fixture.issuerKey, "CN=Fixture Issuer", fixture.caKey, false, dnsName, uri);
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
        // review round 8: the issuer-signed aka_vcts then holds an object, no type string (-28 2.2.2.2)
        assertEquals(List.of("sdjwt.disclosures:notDisclosable", "sdjwt.vct:akaVctsNotText"), failures(aka), aka.toString());
        assertProblem(aka, CHECK_DISCLOSURES, "notDisclosable", "the disclosure of an array element is inside aka_vcts,",
                "an aka_vcts element disclosed");

        String city = SdJwtFixture.disclosure("city", "Bengaluru");
        assertEquals(List.of(), failures(fixture, fixture.issue(fixture.claims().put("address", new JSONObject()
                .put("_sd", new JSONArray().put(SdJwtFixture.digest(city)))), city), Options.strict()),
                "a subclaim of a claim that may be disclosed may be disclosed too");
    }

    /**
     * Review round 4, minor 3: Multipaz refuses a disclosure by name at every depth (RFC 9901's iss, exp, nbf, cnf, aud,
     * _sd_alg), while -28 2.2.2.3 and RFC 9901 9.7 restrict the registered top-level claims. A nested claim that only
     * shares a name ({@code employment.status}, {@code employment.cnf}) may be disclosed: Multipaz's finding is recorded as
     * not counted, with the reason. The same names disclosed at the top level still fail, on the verifier's own finding.
     */
    @Test
    void aNestedClaimNamedLikeAClearClaimMayBeDisclosed() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        for (Object[] claim : new Object[][] {{"status", "active"}, {"cnf", "a confirmation number"},
                {"iss", "https://employer.example.org"}, {"aud", "payroll"}, {"nbf", 1_700_000_000L},
                {"exp", 1_900_000_000L}, {"vct", "employee"}}) {
            String name = (String) claim[0];
            String nested = SdJwtFixture.disclosure(name, claim[1]);
            VerificationReport report = verify(fixture, fixture.issue(fixture.claims().put("employment", new JSONObject()
                    .put("_sd", new JSONArray().put(SdJwtFixture.digest(nested)))), nested), Optional.of(fixture.ca),
                    Options.strict());
            assertEquals(List.of(), failures(report), "employment." + name + System.lineSeparator() + report);
            if (!"status".equals(name) && !"vct".equals(name)) {
                assertMessage(report, CHECK_MULTIPAZ, "Claim '" + name + "' cannot be selectively disclosed");
                assertMessage(report, CHECK_MULTIPAZ, "not counted: Multipaz refuses the name at every depth");
            }
            JSONObject top = fixture.claims();
            top.remove(name);
            String disclosed = SdJwtFixture.disclosure(name, claim[1]);
            VerificationReport topLevel = verify(fixture, fixture.issue(top.put("_sd", new JSONArray()
                    .put(SdJwtFixture.digest(disclosed))), disclosed), Optional.of(fixture.ca), Options.strict());
            assertTrue(failures(topLevel).contains("sdjwt.disclosures:notDisclosable"), name + " at the top level: " + topLevel);
            assertProblem(topLevel, CHECK_DISCLOSURES, "notDisclosable", "the credential discloses " + name + " selectively",
                    "the verifier's own finding, not only Multipaz's");
            if (!"status".equals(name) && !"vct".equals(name)) {
                assertProblem(topLevel, CHECK_DISCLOSURES, "notDisclosable", "Multipaz validateVc: ",
                        "Multipaz's finding counts where the verifier's own walk refuses the same name");
            }
        }
        // under a claim kept in the clear, a name Multipaz refuses counts too: the walk refuses that disclosure
        String cnfUnderStatus = SdJwtFixture.disclosure("cnf", "x");
        VerificationReport underStatus = verify(fixture, fixture.issue(fixture.claims().put("status", new JSONObject()
                .put("status_list", new JSONObject().put("idx", 1).put("uri", "https://issuer.example.org/status/1"))
                .put("_sd", new JSONArray().put(SdJwtFixture.digest(cnfUnderStatus)))), cnfUnderStatus),
                Optional.of(fixture.ca), Options.strict());
        assertEquals(List.of("sdjwt.disclosures:notDisclosable"), failures(underStatus), underStatus.toString());
        assertProblem(underStatus, CHECK_DISCLOSURES, "notDisclosable", "Multipaz validateVc: ", "status.cnf");
        String sdAlg = SdJwtFixture.disclosure("_sd_alg", "sha-256");
        VerificationReport nestedSdAlg = verify(fixture, fixture.issue(fixture.claims().put("employment", new JSONObject()
                .put("_sd", new JSONArray().put(SdJwtFixture.digest(sdAlg)))), sdAlg), Optional.of(fixture.ca),
                Options.strict());
        assertEquals(List.of("sdjwt.disclosures:notDisclosable"), failures(nestedSdAlg),
                "RFC 9901 4.1.1 keeps _sd_alg out of every nested object, so this name is refused at any depth"
                        + System.lineSeparator() + nestedSdAlg);
        assertProblem(nestedSdAlg, CHECK_DISCLOSURES, "notDisclosable", "RFC 9901 4.1.1", "the verifier's own finding");
    }

    /**
     * Review round 4, nit 3: a claim -28 2.2.2.3 keeps in the clear, subclaims included, carries no digest at all: an
     * {@code _sd} array or a {@code ...} element under it is {@code notDisclosable} even when it is a decoy that no
     * disclosure answers. A decoy under a claim that may be disclosed stays allowed (RFC 9901 4.2.5).
     */
    @Test
    void aClaimKeptInTheClearCarriesNoDigestAtAll() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        JSONArray decoy = new JSONArray().put(SdJwtFixture.digest("a decoy"));
        JSONObject cnf = fixture.claims();
        cnf.getJSONObject("cnf").put("_sd", decoy);
        JSONObject statusList = new JSONObject().put("idx", 1).put("uri", "https://issuer.example.org/status/1");
        Map<String, JSONObject> payloads = new LinkedHashMap<>();
        payloads.put("cnf._sd", cnf);
        payloads.put("status._sd", fixture.claims().put("status", new JSONObject().put("status_list", statusList)
                .put("_sd", decoy)));
        payloads.put("status.status_list._sd", fixture.claims().put("status", new JSONObject().put("status_list",
                new JSONObject(statusList.toString()).put("_sd", decoy))));
        payloads.put("an empty status._sd", fixture.claims().put("status", new JSONObject().put("status_list", statusList)
                .put("_sd", new JSONArray())));
        payloads.put("aka_vcts '...'", fixture.claims().put("aka_vcts", new JSONArray().put("https://issuer.example.org/v0")
                .put(new JSONObject().put("...", decoy.getString(0)))));
        payloads.forEach((where, payload) -> {
            try {
                VerificationReport report = verify(fixture, fixture.issue(payload), Optional.of(fixture.ca), Options.strict());
                // review round 8: a '...' element of aka_vcts is also no type string (-28 2.2.2.2)
                assertEquals(where.startsWith("aka_vcts") ? List.of("sdjwt.disclosures:notDisclosable",
                        "sdjwt.vct:akaVctsNotText") : List.of("sdjwt.disclosures:notDisclosable"), failures(report),
                        where + System.lineSeparator() + report);
                assertProblem(report, CHECK_DISCLOSURES, "notDisclosable", "decoy or not", where);
            } catch (Exception e) {
                throw new IllegalStateException(where, e);
            }
        });
        assertEquals(List.of(), failures(fixture, fixture.issue(fixture.claims().put("address", new JSONObject()
                .put("country", "IN").put("_sd", decoy))), Options.strict()), "a decoy under a disclosable claim");
    }

    /**
     * Review round 5, major 3 (GPT-6.1 Sol's reproduction): {@code "address": {"_sd_alg": "sha-512"}} in the clear, with a
     * valid KB-JWT, passed every check: the walk refused {@code _sd_alg} only as a disclosure's name, and Multipaz says
     * nothing. RFC 9901 4.1.1: it "MUST NOT be used in any object nested within the payload".
     */
    @Test
    void aPlainNestedSdAlgIsRefused() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String credential = fixture.issue(fixture.claims().put("address", new JSONObject().put("_sd_alg", "sha-512")));
        VerificationReport report = verifier.verify(credential, fixture.holder.toPublicJWK(), Optional.of(fixture.ca),
                Optional.of(fixture.present(credential, at)), at, Options.strict());
        assertTrue(!report.passed(), "RFC 9901 4.1.1 forbids _sd_alg in a nested object: " + report);
        assertEquals(List.of("sdjwt.disclosures:nestedSdAlg"), failures(report), report.toString());
        assertProblem(report, CHECK_DISCLOSURES, "nestedSdAlg", "_sd_alg is a member of address:", "where it is");
        IllegalArgumentException declared = assertThrows(IllegalArgumentException.class, () -> IndependentSdJwtVerifier
                .parseGaps("sdjwt.disclosures:nestedSdAlg # a reason\n", "s.gaps"));
        assertTrue(declared.getMessage().contains("can never be a .gaps line"), declared.getMessage());
    }

    /**
     * Review round 5, major 3: an {@code _sd_alg} member of any object below the top level is {@code nestedSdAlg}, in the
     * clear at any depth, in an array, under a claim kept in the clear, in a disclosed value (an object property's or an
     * array element's, at any depth of disclosure), in a disclosure nobody references, and beside an unusable top-level
     * {@code _sd_alg}. A name that only resembles it, or the string as a value, is no such member.
     */
    @Test
    void anSdAlgBelowTheTopLevelIsRefusedInEveryPosition() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        JSONObject sha256 = new JSONObject().put("_sd_alg", "sha-256");
        String address = SdJwtFixture.disclosure("address", new JSONObject(sha256.toString()).put("city", "Bengaluru"));
        String element = SdJwtFixture.arrayDisclosure("element", new JSONObject(sha256.toString()));
        String innerCity = SdJwtFixture.disclosure("city", new JSONObject(sha256.toString()));
        String outerAddress = SdJwtFixture.disclosure("address", new JSONObject()
                .put("_sd", new JSONArray().put(SdJwtFixture.digest(innerCity))));
        Map<String, String> positions = new LinkedHashMap<>();
        positions.put("employment.employer", fixture.issue(fixture.claims().put("employment", new JSONObject()
                .put("employer", new JSONObject(sha256.toString())))));
        positions.put("nationalities[1]", fixture.issue(fixture.claims().put("nationalities", new JSONArray().put("IN")
                .put(new JSONObject(sha256.toString())))));
        positions.put("matrix[0][0]", fixture.issue(fixture.claims().put("matrix", new JSONArray()
                .put(new JSONArray().put(new JSONObject(sha256.toString()))))));
        positions.put("status", fixture.issue(fixture.claims().put("status", new JSONObject(sha256.toString())
                .put("status_list", new JSONObject().put("idx", 1).put("uri", "https://issuer.example.org/status/1")))));
        positions.put("the disclosed value of address", fixture.issue(fixture.claims()
                .put("_sd", new JSONArray().put(SdJwtFixture.digest(address))), address));
        positions.put("the disclosed value of an array element", fixture.issue(fixture.claims().put("nationalities",
                new JSONArray().put(new JSONObject().put("...", SdJwtFixture.digest(element)))), element));
        positions.put("the disclosed value of city", fixture.issue(fixture.claims()
                .put("_sd", new JSONArray().put(SdJwtFixture.digest(outerAddress))), outerAddress, innerCity));
        positions.put("address (a top-level _sd_alg beside it)", fixture.issue(fixture.claims().put("_sd_alg", "sha-256")
                .put("address", new JSONObject(sha256.toString()))));
        positions.forEach((where, credential) -> {
            VerificationReport report = verify(fixture, credential, Optional.of(fixture.ca), Options.strict());
            assertEquals(List.of("sdjwt.disclosures:nestedSdAlg"), failures(report), where + System.lineSeparator() + report);
            assertProblem(report, CHECK_DISCLOSURES, "nestedSdAlg", "member of " + where.replaceAll(" \\(.*", ""), where);
        });
        assertEquals(List.of("sdjwt.disclosures:nestedSdAlg", "sdjwt.disclosures:orphan"), failures(fixture,
                fixture.issue(fixture.claims(), address), Options.strict()), "a disclosure nobody references still carries it");
        List<String> unusable = failures(fixture, fixture.issue(fixture.claims().put("_sd_alg", "sha-1")
                .put("address", new JSONObject(sha256.toString()))), Options.strict());
        assertTrue(unusable.containsAll(List.of("sdjwt.disclosures:nestedSdAlg", "sdjwt.disclosures:unknownSdAlg")),
                "found whatever the top-level _sd_alg says: " + unusable);
        assertEquals(List.of(), failures(fixture, fixture.issue(fixture.claims().put("address", new JSONObject()
                .put("sd_alg", "sha-512").put("note", "_sd_alg"))), Options.strict()), "neither is an _sd_alg member");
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

    /**
     * Review round 4, minor 1: RFC 7800 3.1, cnf "MUST represent only a single proof-of-possession key". The review's
     * worst case, {@code {jwk: the holder's public key, kid: did:jwk(the holder's PRIVATE key)}}, gave an empty report and
     * so published a private key (I3); now the kid beside a jwk is decoded and held to the holder-key checks, a kid or a
     * {@code jkt} naming another key is {@code keysDisagree}, and a second key method is {@code multipleMethods}. All
     * three are never declarable.
     */
    @Test
    void cnfRepresentsOneProofOfPossessionKey() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        SdJwtFixture other = new SdJwtFixture();
        String holderDid = did(fixture.holder.toPublicJWK());

        VerificationReport privateKid = presented(fixture, fixture.holder, holderCnf(fixture).put("kid", did(fixture.holder)));
        assertEquals(List.of("cnf:privateKey"), failures(privateKid), privateKid.toString());
        assertProblem(privateKid, IndependentSdJwtVerifier.CHECK_CNF, "privateKey", "the did:jwk in cnf.kid",
                "the kid's private key is named, though cnf.jwk is the holder's public key");
        // even beside an unreadable jwk, which binds nothing, the private key in the kid is reported
        assertTrue(failures(presented(fixture, fixture.holder, new JSONObject().put("jwk", new JSONObject().put("kty", "EC"))
                .put("kid", did(fixture.holder)))).contains("cnf:privateKey"));

        assertEquals(List.of(), failures(presented(fixture, fixture.holder, holderCnf(fixture).put("kid", holderDid))),
                "a did:jwk of the jwk's own key is the same key");
        assertEquals(List.of(), failures(presented(fixture, fixture.holder, holderCnf(fixture).put("kid", holderDid + "#0"))),
                "with a DID URL fragment too");
        assertEquals(List.of(), failures(presented(fixture, fixture.holder, holderCnf(fixture).put("kid", "holder-key-1"))),
                "a kid that is no did:jwk only identifies the jwk (RFC 7517 4.5)");

        JSONObject otherKid = holderCnf(fixture).put("kid", did(other.holder.toPublicJWK()));
        VerificationReport disagree = presented(fixture, fixture.holder, otherKid);
        assertEquals(List.of("cnf:keysDisagree", "cnf:notTheHolderKey"), failures(disagree), disagree.toString());
        assertProblem(disagree, IndependentSdJwtVerifier.CHECK_CNF, "keysDisagree", "names another key", "the reason");
        assertEquals(List.of("cnf:keysDisagree", "cnf:notTheHolderKey", "sdjwt.kb:multipaz", "sdjwt.kb:signatureInvalid"),
                failures(presented(fixture, other.holder, otherKid)),
                "the KB-JWT is checked under cnf.jwk alone, never under the kid's key");
        assertEquals(List.of("cnf:keysDisagree"), failures(presented(fixture, fixture.holder, holderCnf(fixture)
                .put("kid", "did:jwk:bm90LWEtandr"))), "a did:jwk that decodes to no key cannot be shown to be cnf.jwk");

        String thumbprint = fixture.holder.toPublicJWK().computeThumbprint().toString();
        assertEquals(List.of(), failures(presented(fixture, fixture.holder, holderCnf(fixture).put("jkt", thumbprint))),
                "a jkt that is cnf.jwk's RFC 7638 thumbprint names the same key");
        assertEquals(List.of("cnf:keysDisagree"), failures(presented(fixture, fixture.holder, holderCnf(fixture)
                .put("jkt", other.holder.toPublicJWK().computeThumbprint().toString()))));

        for (Object[] method : new Object[][] {{"jku", "https://issuer.example.org/holder/jwks.json"},
                {"jwe", "eyJhbGciOiJSU0EtT0FFUCJ9.a.b.c.d"}, {"x5t#S256", "bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2"},
                {"osc", new JSONObject().put("ms", "f9af838368e353e78888e1426bd94e6f")}}) {
            VerificationReport report = presented(fixture, fixture.holder, holderCnf(fixture).put((String) method[0], method[1]));
            assertEquals(List.of("cnf:multipleMethods"), failures(report), method[0] + " beside jwk: " + report);
        }
        assertEquals(List.of(), failures(presented(fixture, fixture.holder, holderCnf(fixture)
                .put("x5u", "https://issuer.example.org/holder.pem"))),
                "x5u is no JWT Confirmation Method (IANA registry), so it names no proof-of-possession key");
        assertTrue(failures(presented(fixture, fixture.holder, new JSONObject().put("jwe", "a.b.c.d.e")
                .put("jku", "https://issuer.example.org/holder/jwks.json"))).contains("cnf:multipleMethods"),
                "at most one of jwk, jwe and jku, with or without jwk");

        for (String code : List.of("keysDisagree", "multipleMethods", "privateKey")) {
            IllegalArgumentException declared = assertThrows(IllegalArgumentException.class, () -> IndependentSdJwtVerifier
                    .parseGaps("cnf:" + code + " # a reason\n", "s.gaps"), code);
            assertTrue(declared.getMessage().contains("can never be a .gaps line"), declared.getMessage());
        }
    }

    /**
     * Review round 5, major 1 (GPT-6.1 Sol's reproduction): {@code cnf = {kid: did:jwk(holder A), jkt: thumbprint(holder
     * B)}}, presented by A, reported only {@code cnf:kidOnly} and {@code sdjwt.kb:noCnfJwk}, which the keymanager samples
     * declare: a {@code jkt} was compared only with a {@code cnf.jwk}. RFC 7800 3.1 allows one key, so a {@code jkt}
     * naming another than the key {@code cnf} binds is the never-declarable {@code keysDisagree}, jwk or not.
     */
    @Test
    void aForeignJktBesideADidJwkKidIsASecondKey() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String did = "did:jwk:" + SdJwtFixture.base64Url(fixture.holder.toPublicJWK().toJSONString()
                .getBytes(StandardCharsets.UTF_8));
        String credential = fixture.issue(fixture.claims().put("cnf", new JSONObject().put("kid", did)
                .put("jkt", new SdJwtFixture().holder.computeThumbprint().toString())));
        VerificationReport report = verifier.verify(credential, fixture.holder.toPublicJWK(), Optional.of(fixture.ca),
                Optional.of(fixture.present(credential, at)), at, Options.strict());
        assertEquals(List.of("cnf:keysDisagree", "cnf:kidOnly", "sdjwt.kb:noCnfJwk"), failures(report), report.toString());
        assertProblem(report, IndependentSdJwtVerifier.CHECK_CNF, "keysDisagree", "thumbprint of the did:jwk in cnf.kid",
                "the bound key is the kid's");
        AcceptedGaps gaps = IndependentSdJwtVerifier.parseGaps("cnf:kidOnly # F3\nsdjwt.kb:noCnfJwk # F3\n",
                "current-cnf.gaps");
        AssertionError accepted = assertThrows(AssertionError.class, () -> gaps.assertMatches(report, "contradictory-keys"),
                "RFC 7800 3.1 requires one key; jkt names another key");
        assertTrue(accepted.getMessage().contains("not an accepted gap of contradictory-keys: cnf:keysDisagree"),
                accepted.getMessage());
        assertThrows(AssertionError.class, () -> keymanagerGaps().assertMatches(report, "contradictory-keys"));
    }

    /**
     * Review round 5, major 1: without a {@code jwk} the {@code did:jwk} kid is the bound key, and every other key
     * representation that can sit beside it is held to that key. A {@code jkt} must be its thumbprint; {@code jku},
     * {@code jwe}, {@code x5t#S256} and {@code osc} carry key material that cannot be shown to be it offline. With no key
     * bound there is nothing to compare, and the unchecked presentation fails the gate on its own.
     */
    @Test
    void withoutAJwkTheDidJwkKidIsTheOneKey() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String did = did(fixture.holder.toPublicJWK());
        List<String> kidOnly = List.of("cnf:kidOnly", "sdjwt.kb:noCnfJwk");
        List<String> twoKeys = List.of("cnf:keysDisagree", "cnf:kidOnly", "sdjwt.kb:noCnfJwk");
        assertEquals(kidOnly, failures(presented(fixture, fixture.holder, new JSONObject().put("kid", did)
                .put("jkt", fixture.holder.toPublicJWK().computeThumbprint().toString()))),
                "a jkt that is the did:jwk key's own RFC 7638 thumbprint names the same key");
        assertEquals(twoKeys, failures(presented(fixture, fixture.holder, new JSONObject().put("kid", did).put("jkt", 5))),
                "a jkt that is no thumbprint string names no key that can be the bound one");
        for (Object[] method : new Object[][] {{"jku", "https://issuer.example.org/holder/jwks.json"},
                {"jwe", "eyJhbGciOiJSU0EtT0FFUCJ9.a.b.c.d"}, {"x5t#S256", "bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2"},
                {"osc", new JSONObject().put("ms", "f9af838368e353e78888e1426bd94e6f")}}) {
            VerificationReport report = presented(fixture, fixture.holder, new JSONObject().put("kid", did)
                    .put((String) method[0], method[1]));
            assertEquals(twoKeys, failures(report), method[0] + " beside the did:jwk: " + report);
            assertProblem(report, IndependentSdJwtVerifier.CHECK_CNF, "keysDisagree", "cannot show to be that key offline",
                    "the reason");
        }
        assertEquals(List.of("cnf:holderKeyUnresolvable", "cnf:kidOnly", "sdjwt.kb:noCnfJwk", "sdjwt.kb:signatureUnchecked"),
                failures(presented(fixture, fixture.holder, new JSONObject().put("kid", "holder-key-1")
                        .put("jkt", new SdJwtFixture().holder.computeThumbprint().toString()))),
                "a kid that is no did:jwk binds no key to compare the jkt with; the presentation is unchecked");
    }

    /** The fixture's own {@code cnf}: the holder's public key as {@code jwk}. */
    static JSONObject holderCnf(SdJwtFixture fixture) {
        return new JSONObject().put("jwk", new JSONObject(fixture.holder.toPublicJWK().toJSONString()));
    }

    static String did(JWK key) {
        return "did:jwk:" + SdJwtFixture.base64Url(key.toJSONString().getBytes(StandardCharsets.UTF_8));
    }

    /** The fixture credential with {@code cnf}, presented with a KB-JWT {@code signer} signed. */
    VerificationReport presented(SdJwtFixture fixture, com.nimbusds.jose.jwk.ECKey signer, JSONObject cnf) throws Exception {
        String credential = fixture.credential(null, body -> body.put("cnf", cnf));
        return verifier.verify(credential, fixture.holder, Optional.of(fixture.ca),
                Optional.of(SdJwtFixture.present(credential, signer, at, null, null)), at, Options.strict());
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

    /**
     * Review round 1, m4: the KB-JWT iat window. Review round 8, item 1 (GPT-6.1 Sol): an aud array that named the
     * verifier passed, and Multipaz's {@code SdJwtKb.verify} was skipped for it; RFC 9901 4.3 says the KB-JWT's aud "MUST
     * be a single string that identifies the intended receiver", so an array, whatever it lists, is {@code audMismatch}.
     */
    @Test
    void theKbJwtIatWindowAndASingleStringAud() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String credential = fixture.credential();
        IndependentSdJwtVerifier.KeyBinding stale = SdJwtFixture.present(credential, fixture.holder,
                at.minus(10, ChronoUnit.MINUTES), null, null);
        assertEquals(List.of("iatTooOld", "multipaz"), kbCodes(fixture, credential, stale, Options.strict()));
        assertEquals(List.of(), kbCodes(fixture, credential, stale, Options.strict().withKbMaxAge(Duration.ofMinutes(15))),
                "the window is the verifier's to configure");
        assertEquals(List.of("iatFuture", "multipaz"), kbCodes(fixture, credential, SdJwtFixture.present(credential,
                fixture.holder, at.plus(10, ChronoUnit.MINUTES), null, null), Options.strict()));
        // two members: Nimbus writes a one-member aud as a string
        IndependentSdJwtVerifier.KeyBinding audArray = SdJwtFixture.present(credential, fixture.holder, at, null,
                claims -> claims.put("aud", new JSONArray().put("https://someone.example.org").put(SdJwtFixture.AUDIENCE)));
        VerificationReport refused = verifier.verify(credential, fixture.holder, Optional.of(fixture.ca),
                Optional.of(audArray), at, Options.strict());
        assertEquals(List.of("sdjwt.kb:audMismatch"), failures(refused), refused.toString());
        assertProblem(refused, CHECK_KB, "audMismatch", "MUST be a single string", "RFC 9901 4.3 is quoted");
        assertProblem(refused, CHECK_KB, "audMismatch", "even though it lists this verifier", "the array's members");
        // no sdjwt.kb:multipaz: SdJwtKb.verify, which reads aud only as a string, is not run for an aud that is none
        assertEquals(List.of("audMismatch"), kbCodes(fixture, credential, SdJwtFixture.present(credential, fixture.holder,
                at, null, claims -> claims.put("aud", new JSONArray().put("https://someone.example.org")
                        .put("https://else.example.org"))), Options.strict()), "an array without this verifier");
        assertEquals(List.of("audMismatch", "multipaz"), kbCodes(fixture, credential, SdJwtFixture.present(credential,
                fixture.holder, at, null, claims -> claims.remove("aud")), Options.strict()), "no aud at all");
        assertEquals(List.of(), kbCodes(fixture, credential, fixture.present(credential, at), Options.strict()),
                "the single string that names this verifier");
    }

    // ---- review round 6 ------------------------------------------------------------------------------------------

    /**
     * Review round 6, major 1 (both reviewers): a claim kept in the clear, disclosed a second time beside its clear copy,
     * reported only {@code claimExists} and {@code rejected}, both declarable: the walk tested the collision before the
     * name rules, so the name was never refused, and Multipaz's own "cannot be selectively disclosed" finding was then
     * dropped as a nested name. The name rules run whatever else is wrong with the disclosure (SD-JWT VC -28 2.2.2.3;
     * RFC 9901 4.1.1, 7.1, 9.7), so {@code notDisclosable} is reported beside {@code claimExists}.
     */
    @Test
    void aClearClaimDisclosedBesideItsClearCopyIsStillNotDisclosable() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        SdJwtFixture other = new SdJwtFixture();
        long now = at.getEpochSecond();
        Map<String, Object[]> claims = new LinkedHashMap<>(); // the name, its clear value and the disclosed one
        claims.put("iss", new Object[] {SdJwtFixture.ISS, "https://evil.example.org"});
        claims.put("vct", new Object[] {SdJwtFixture.VCT, "https://evil.example.org/vct"});
        claims.put("exp", new Object[] {now + 3600, now + 3650 * 86400L});
        claims.put("cnf", new Object[] {holderCnf(fixture), holderCnf(other)});
        claims.put("status", new Object[] {statusList(1, "https://issuer.example.org/status/1"),
                statusList(2, "https://evil.example.org/status/2")});
        claims.put("vct#integrity", new Object[] {"sha256-WjQ0x3uMEkKJW4kSnrkNbCpqsHL5IOpSrHB0ry/ZKGU=",
                "sha256-AAAAx3uMEkKJW4kSnrkNbCpqsHL5IOpSrHB0ry/ZKGU="});
        claims.put("nbf", new Object[] {now - 60, now - 3600});
        claims.put("aka_vcts", new Object[] {new JSONArray().put("https://issuer.example.org/vct/older"),
                new JSONArray().put("https://evil.example.org/vct")});
        claims.put("aud", new Object[] {"https://verifier.example.org/clear", "https://evil.example.org"});
        claims.put("_sd_alg", new Object[] {"sha-256", "sha-512"});
        // the names Multipaz 0.102.0 refuses by name (the others are -28's only), whose finding now counts
        Set<String> multipazRefuses = Set.of("iss", "exp", "nbf", "cnf", "aud", "_sd_alg");
        claims.forEach((name, values) -> {
            try {
                String disclosure = SdJwtFixture.disclosure(name, values[1]);
                String credential = fixture.issue(fixture.claims().put(name, values[0])
                        .put("_sd", new JSONArray().put(SdJwtFixture.digest(disclosure))), disclosure);
                VerificationReport report = verify(fixture, credential, Optional.of(fixture.ca), Options.strict());
                List<String> reported = failures(report);
                assertTrue(reported.containsAll(List.of("sdjwt.disclosures:claimExists",
                        "sdjwt.disclosures:notDisclosable")), name + " beside its clear copy: " + report);
                assertProblem(report, CHECK_DISCLOSURES, "notDisclosable", "the credential discloses " + name
                        + " selectively", name + ": the verifier's own walk refuses the name");
                if (multipazRefuses.contains(name)) {
                    assertProblem(report, CHECK_DISCLOSURES, "notDisclosable", "Multipaz validateVc: ",
                            name + ": Multipaz's finding is no longer dropped as a nested name");
                }
                assertNotAcceptedUnderTheRest(report, name, "sdjwt.disclosures:notDisclosable");
            } catch (Exception e) {
                throw new IllegalStateException(name, e);
            }
        });
        // the reviewers' input exactly: cnf {jwk: A} in the clear, a disclosed cnf {jwk: B}, presented by A
        String cnfB = SdJwtFixture.disclosure("cnf", holderCnf(other));
        String credential = fixture.issue(fixture.claims().put("_sd", new JSONArray().put(SdJwtFixture.digest(cnfB))), cnfB);
        assertEquals(List.of("sdjwt.disclosures:claimExists", "sdjwt.disclosures:notDisclosable",
                "sdjwt.disclosures:rejected"), failures(fixture, credential, Options.strict()));
        // and wherever the disclosure is referenced from: an object disclosure named _sd_alg in an array element
        String sdAlg = SdJwtFixture.disclosure("_sd_alg", "sha-512");
        VerificationReport inArray = verify(fixture, fixture.issue(fixture.claims().put("nationalities", new JSONArray()
                .put(new JSONObject().put("...", SdJwtFixture.digest(sdAlg)))), sdAlg), Optional.of(fixture.ca),
                Options.strict());
        assertTrue(failures(inArray).containsAll(List.of("sdjwt.disclosures:notDisclosable",
                "sdjwt.disclosures:objectDisclosureInArray")), inArray.toString());
    }

    static JSONObject statusList(int index, String uri) {
        return new JSONObject().put("status_list", new JSONObject().put("idx", index).put("uri", uri));
    }

    /** A sidecar that declares every declarable code {@code report} carries still refuses it, naming {@code code}. */
    static void assertNotAcceptedUnderTheRest(VerificationReport report, String sample, String code) {
        StringBuilder gaps = new StringBuilder();
        failures(report).stream().filter(reported -> !IndependentSdJwtVerifier.NEVER_DECLARABLE.contains(reported))
                .forEach(reported -> gaps.append(reported).append(" # declared to prove nothing else hides it\n"));
        AcceptedGaps declared = IndependentSdJwtVerifier.parseGaps(gaps.toString(), sample + ".gaps");
        AssertionError refused = assertThrows(AssertionError.class, () -> declared.assertMatches(report, sample),
                sample + ": " + report);
        assertTrue(refused.getMessage().contains("not an accepted gap of " + sample + ": " + code), refused.getMessage());
    }

    /**
     * Review round 6, major 2 (GPT-6.1 Sol): with no anchor, an RFC 5280 6.1 failure the supplied chain itself shows was
     * hidden behind the declarable {@code noAnchorSupplied}: an intermediate whose name constraints exclude the leaf's
     * dNSName (6.1.3 (b), (c)) and one with an unknown critical extension (6.1.4 (o)) gave {@code pkix:INVALID_NAME} and
     * {@code pkix:UNRECOGNIZED_CRIT_EXT} anchored, and only {@code noAnchorSupplied} without the anchor. The path is now
     * processed without an anchor too, every x5c certificate the top one included, with the anchored run's codes;
     * {@code noAnchorSupplied} stands for the trust decision alone, and the anchored results are unchanged.
     */
    @Test
    void pathValidationRunsOverTheX5cWithoutAnAnchor() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        Map<String, SdJwtFixture.Extensions> intermediates = new LinkedHashMap<>();
        intermediates.put("pkix:INVALID_NAME", builder -> builder.addExtension(Extension.nameConstraints, true,
                new NameConstraints(new GeneralSubtree[] {new GeneralSubtree(new GeneralName(GeneralName.dNSName,
                        "permitted.example"))}, null)));
        intermediates.put("pkix:UNRECOGNIZED_CRIT_EXT", builder -> builder.addExtension(
                new ASN1ObjectIdentifier("1.3.6.1.4.1.55555.42"), true, new DERUTF8String("must-understand")));
        for (Map.Entry<String, SdJwtFixture.Extensions> entry : intermediates.entrySet()) {
            KeyPair intermediateKey = SdJwtFixture.keyPair();
            X509Certificate intermediate = SdJwtFixture.issue(intermediateKey, "CN=Fixture Intermediate", fixture.caKey,
                    "CN=Fixture CA", builder -> {
                        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(0));
                        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign));
                        entry.getValue().add(builder);
                    });
            KeyPair leafKey = SdJwtFixture.keyPair();
            X509Certificate leaf = SdJwtFixture.issue(leafKey, "CN=Fixture Issuer", intermediateKey,
                    "CN=Fixture Intermediate", builder -> {
                        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
                        SdJwtFixture.sans(builder, "issuer.example.org", SdJwtFixture.ISS);
                    });
            String code = "x5c.anchor:" + entry.getKey();
            VerificationReport unanchored = chainReport(fixture, leafKey, Optional.empty(), at, leaf, intermediate);
            assertEquals(List.of("x5c.anchor:noAnchorSupplied", code), failures(unanchored), unanchored.toString());
            AcceptedGaps noAnchor = IndependentSdJwtVerifier.parseGaps("x5c.anchor:noAnchorSupplied # keymanager: G13\n",
                    "unanchored.gaps");
            AssertionError hidden = assertThrows(AssertionError.class, () -> noAnchor.assertMatches(unanchored, "unanchored"));
            assertTrue(hidden.getMessage().contains("not an accepted gap of unanchored: " + code), hidden.getMessage());
            assertEquals(List.of(code), chainCodes(fixture, leafKey, Optional.of(fixture.ca), at, leaf, intermediate),
                    "the same chain anchored at the root: unchanged");
        }
        // the top certificate is processed too when it is the only one: an unknown critical extension in the leaf
        KeyPair leafKey = SdJwtFixture.keyPair();
        X509Certificate critical = SdJwtFixture.issue(leafKey, "CN=Fixture Issuer", fixture.caKey, "CN=Fixture CA",
                builder -> {
                    builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
                    builder.addExtension(new ASN1ObjectIdentifier("1.3.6.1.4.1.55555.42"), true,
                            new DERUTF8String("must-understand"));
                    SdJwtFixture.sans(builder, null, SdJwtFixture.ISS);
                });
        assertEquals(List.of("x5c.anchor:noAnchorSupplied", "x5c.anchor:pkix:UNRECOGNIZED_CRIT_EXT"),
                chainCodes(fixture, leafKey, Optional.empty(), at, critical));
        assertEquals(List.of("x5c.anchor:pkix:UNRECOGNIZED_CRIT_EXT"),
                chainCodes(fixture, leafKey, Optional.of(fixture.ca), at, critical));
        // name constraints that admit the leaf's names, and a sound chain, report the trust decision alone
        KeyPair intermediateKey = SdJwtFixture.keyPair();
        X509Certificate admits = SdJwtFixture.issue(intermediateKey, "CN=Fixture Intermediate", fixture.caKey,
                "CN=Fixture CA", builder -> {
                    builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(0));
                    builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign));
                    builder.addExtension(Extension.nameConstraints, true, new NameConstraints(new GeneralSubtree[] {
                            new GeneralSubtree(new GeneralName(GeneralName.dNSName, "example.org"))}, null));
                });
        X509Certificate admitted = SdJwtFixture.issue(leafKey, "CN=Fixture Issuer", intermediateKey,
                "CN=Fixture Intermediate", builder -> {
                    builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
                    SdJwtFixture.sans(builder, "issuer.example.org", SdJwtFixture.ISS);
                });
        assertEquals(List.of("x5c.anchor:noAnchorSupplied"), chainCodes(fixture, leafKey, Optional.empty(), at,
                admitted, admits));
        assertEquals(List.of(), chainCodes(fixture, leafKey, Optional.of(fixture.ca), at, admitted, admits));

        // review round 7, nit 5 (Opus's surviving mutants): a topmost certificate signed with RSA, PKCS #1 v1.5 or PSS,
        // or with EdDSA, Ed25519 or Ed448, is re-signed by a provisional key of its own family and processed like an
        // ECDSA-signed one: a sound chain reports the trust decision alone, an unknown critical extension is found
        for (String[] family : new String[][] {{"RSA", "SHA256withRSA"}, {"RSA", "SHA256withRSAandMGF1"},
                {"Ed25519", "Ed25519"}, {"Ed448", "Ed448"}}) {
            KeyPair rootKey = keyPair(family[0]);
            X509Certificate root = SdJwtFixture.issue(rootKey, "CN=Family Root", rootKey, "CN=Family Root", family[1],
                    builder -> {
                        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
                        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign));
                    });
            KeyPair topKey = SdJwtFixture.keyPair();
            X509Certificate top = familyIntermediate(topKey, rootKey, family[1], false);
            X509Certificate below = chainLeaf(leafKey, topKey, "CN=Fixture Intermediate");
            assertEquals(List.of("x5c.anchor:noAnchorSupplied"), chainCodes(fixture, leafKey, Optional.empty(), at,
                    below, top), family[1] + " without an anchor");
            assertEquals(List.of(), chainCodes(fixture, leafKey, Optional.of(root), at, below, top), family[1] + " anchored");
            assertEquals(List.of("x5c.anchor:noAnchorSupplied", "x5c.anchor:pkix:UNRECOGNIZED_CRIT_EXT"),
                    chainCodes(fixture, leafKey, Optional.empty(), at, below, familyIntermediate(topKey, rootKey,
                            family[1], true)), family[1] + ": the provisional copy is processed");
        }

        // review round 7, nit 4: the two known differences from the anchored run, each stricter without the anchor.
        // (1) a family no provisional key exists for (DSA) fails the check with error, which no .gaps line may declare
        KeyPair dsaRoot = keyPair("DSA");
        KeyPair dsaTopKey = SdJwtFixture.keyPair();
        X509Certificate dsaTop = familyIntermediate(dsaTopKey, dsaRoot, "SHA256withDSA", false);
        X509Certificate belowDsa = chainLeaf(leafKey, dsaTopKey, "CN=Fixture Intermediate");
        VerificationReport dsa = chainReport(fixture, leafKey, Optional.empty(), at, belowDsa, dsaTop);
        assertEquals(List.of("x5c.anchor:error"), failures(dsa), dsa.toString());
        assertProblem(dsa, IndependentSdJwtVerifier.CHECK_ANCHOR, "error", "no provisional key", "the reason");
        // (2) a self-signed root inside x5c with an unknown critical extension: processed as a path certificate without
        // an anchor; anchored at that root it is the anchor, whose extensions PKIX never processes
        KeyPair criticalRootKey = SdJwtFixture.keyPair();
        X509Certificate criticalRoot = SdJwtFixture.issue(criticalRootKey, "CN=Critical Root", criticalRootKey,
                "CN=Critical Root", builder -> {
                    builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
                    builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign));
                    builder.addExtension(new ASN1ObjectIdentifier("1.3.6.1.4.1.55555.42"), true,
                            new DERUTF8String("must-understand"));
                });
        X509Certificate underRoot = chainLeaf(leafKey, criticalRootKey, "CN=Critical Root");
        assertEquals(List.of("x5c.anchor:noAnchorSupplied", "x5c.anchor:pkix:UNRECOGNIZED_CRIT_EXT",
                "x5c.noSelfSigned:selfSigned:1"), failures(chainReport(fixture, leafKey, Optional.empty(), at, underRoot,
                criticalRoot)));
        assertEquals(List.of("x5c.anchor:anchorInX5c", "x5c.noSelfSigned:selfSigned:1"), failures(chainReport(fixture,
                leafKey, Optional.of(criticalRoot), at, underRoot, criticalRoot)));
    }

    static KeyPair keyPair(String algorithm) throws Exception {
        java.security.KeyPairGenerator generator = java.security.KeyPairGenerator.getInstance(algorithm);
        if (algorithm.equals("RSA") || algorithm.equals("DSA")) {
            generator.initialize(2048);
        }
        return generator.generateKeyPair();
    }

    /** An intermediate CA "CN=Fixture Intermediate" for {@code key}, signed by "CN=Family Root" with {@code algorithm}. */
    static X509Certificate familyIntermediate(KeyPair key, KeyPair rootKey, String algorithm, boolean unknownCritical)
            throws Exception {
        return SdJwtFixture.issue(key, "CN=Fixture Intermediate", rootKey, "CN=Family Root", algorithm, builder -> {
            builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(0));
            builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign));
            if (unknownCritical) {
                builder.addExtension(new ASN1ObjectIdentifier("1.3.6.1.4.1.55555.42"), true,
                        new DERUTF8String("must-understand"));
            }
        });
    }

    /**
     * Review round 6, major 3 (GPT-6.1 Sol): keys were compared with {@code JWK.equals}, which compares optional members
     * too, so a {@code cnf.jwk} that is the holder's key plus a {@code kid}, {@code alg}, {@code use} or {@code key_ops}
     * failed the never-declarable {@code cnf:notTheHolderKey}, and beside a {@code did:jwk} of the same key
     * {@code cnf:keysDisagree}. A public key is its RFC 7638 thumbprint over the required members (RFC 7800 3.1 binds a
     * key, not a JWK's metadata).
     */
    @Test
    void aKeyIsItsRfc7638ThumbprintNotItsMetadata() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        SdJwtFixture other = new SdJwtFixture();
        String plainDid = did(fixture.holder.toPublicJWK());
        for (Object[] metadata : new Object[][] {{"kid", "holder-key-1"}, {"alg", "ES256"}, {"use", "sig"},
                {"key_ops", new JSONArray().put("verify")}}) {
            JSONObject jwk = new JSONObject(fixture.holder.toPublicJWK().toJSONString()).put((String) metadata[0], metadata[1]);
            assertEquals(List.of(), failures(presented(fixture, fixture.holder, new JSONObject().put("jwk", jwk))),
                    metadata[0] + " in cnf.jwk names the same key");
            assertEquals(List.of(), failures(presented(fixture, fixture.holder, new JSONObject().put("jwk", jwk)
                    .put("kid", plainDid))), metadata[0] + " in cnf.jwk beside a did:jwk of the same key without it");
            String didWithMetadata = "did:jwk:" + SdJwtFixture.base64Url(jwk.toString().getBytes(StandardCharsets.UTF_8));
            assertEquals(List.of(), failures(presented(fixture, fixture.holder, holderCnf(fixture)
                    .put("kid", didWithMetadata))), metadata[0] + " in the did:jwk beside a plain cnf.jwk");
            JSONObject otherJwk = new JSONObject(other.holder.toPublicJWK().toJSONString())
                    .put((String) metadata[0], metadata[1]);
            assertEquals(List.of("cnf:notTheHolderKey", "sdjwt.kb:multipaz", "sdjwt.kb:signatureInvalid"),
                    failures(presented(fixture, fixture.holder, new JSONObject().put("jwk", otherJwk))),
                    "another key with the same metadata is another key");
            assertEquals(List.of("cnf:keysDisagree", "cnf:notTheHolderKey"), failures(presented(fixture, fixture.holder,
                    new JSONObject().put("jwk", jwk).put("kid", did(other.holder.toPublicJWK())))),
                    "a did:jwk of another key beside the holder's jwk with metadata");
        }
        // the issuance proof's key with metadata of its own (a kid, a use) is still the key cnf.jwk names
        JWK proofKey = new com.nimbusds.jose.jwk.ECKey.Builder(fixture.holder.toPublicJWK()).keyID("proof-key-7")
                .keyUse(com.nimbusds.jose.jwk.KeyUse.SIGNATURE).build();
        String credential = fixture.credential();
        assertEquals(List.of(), failures(verifier.verify(credential, proofKey, Optional.of(fixture.ca),
                Optional.of(fixture.present(credential, at)), at, Options.strict())));
    }

    /**
     * Review round 6, minor 4 (GPT-6.1 Sol), and nit 6 (both reviewers). A self-issued rollover certificate (the CA's
     * name, its new key, signed by its old key) is self-issued but not self-signed: RFC 5280 3.2 calls a certificate
     * self-signed when its signature verifies under the key it binds, and only that is the anchor HAIP keeps out of
     * x5c. It was refused as {@code selfSigned:1} on the name alone, though the JDK's PKIX accepts the chain. It also
     * sits between the leaf and a CA whose pathLenConstraint is 0, which admits it: a self-issued certificate is not
     * counted (RFC 5280 6.1.4 (l)), so counting it would be {@code pathLenExceeded}.
     */
    @Test
    void aSelfIssuedRolloverCertificateIsNotSelfSignedAndNotCountedAgainstPathLen() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        KeyPair oldKey = SdJwtFixture.keyPair();
        KeyPair newKey = SdJwtFixture.keyPair();
        X509Certificate old = intermediate(oldKey, "CN=Rollover CA", fixture.caKey, "CN=Fixture CA", 0);
        X509Certificate rollover = intermediate(newKey, "CN=Rollover CA", oldKey, "CN=Rollover CA", 0);
        KeyPair leafKey = SdJwtFixture.keyPair();
        X509Certificate leaf = chainLeaf(leafKey, newKey, "CN=Rollover CA");
        VerificationReport anchored = chainReport(fixture, leafKey, Optional.of(fixture.ca), at, leaf, rollover, old);
        assertEquals(List.of(), failures(anchored), "the JDK's PKIX accepts the rollover chain, and so does every rule: "
                + anchored);
        VerificationReport unanchored = chainReport(fixture, leafKey, Optional.empty(), at, leaf, rollover, old);
        assertEquals(List.of("x5c.anchor:noAnchorSupplied"), failures(unanchored), unanchored.toString());
        // a self-signed certificate is still refused, wherever it sits
        KeyPair intermediateKey = SdJwtFixture.keyPair();
        X509Certificate intermediate = intermediate(intermediateKey, "CN=Fixture Intermediate", fixture.caKey,
                "CN=Fixture CA", 0);
        X509Certificate below = chainLeaf(leafKey, intermediateKey, "CN=Fixture Intermediate");
        List<String> withRoot = failures(chainReport(fixture, leafKey, Optional.empty(), at, below, intermediate, fixture.ca));
        assertTrue(withRoot.contains("x5c.noSelfSigned:selfSigned:2") && !withRoot.contains("x5c.noSelfSigned:selfSigned:1"),
                withRoot.toString());
    }

    /**
     * Review round 6, minor 5 (Opus): only a {@code did:jwk} kid was decoded, so a {@code did:key} kid beside a
     * {@code cnf.jwk} naming another key passed. Certify issues {@code did:key} holder kids (DIDkeysProofManager). The
     * multibase base58btc key is decoded for P-256 (multicodec 0x1200, a compressed point) and Ed25519 (0xed), compared
     * by RFC 7638 thumbprint, and another key is {@code keysDisagree}; a {@code did:key} this verifier cannot decode
     * (another multicodec, or no base58btc key at all) is the declarable {@code cnf:didKeyUnresolvable}, never a pass.
     */
    @Test
    void aDidKeyKidBesideCnfJwkIsDecodedAndHeldToIt() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        SdJwtFixture other = new SdJwtFixture();
        String mine = didKeyP256(fixture.holder.toECPublicKey());
        assertEquals(List.of(), failures(presented(fixture, fixture.holder, holderCnf(fixture).put("kid", mine))));
        assertEquals(List.of(), failures(presented(fixture, fixture.holder, holderCnf(fixture)
                .put("kid", mine + "#" + mine.substring("did:key:".length())))), "with its DID URL fragment");
        VerificationReport disagree = presented(fixture, fixture.holder, holderCnf(fixture)
                .put("kid", didKeyP256(other.holder.toECPublicKey())));
        assertEquals(List.of("cnf:keysDisagree", "cnf:notTheHolderKey"), failures(disagree), disagree.toString());
        assertProblem(disagree, IndependentSdJwtVerifier.CHECK_CNF, "keysDisagree", "the did:key in cnf.kid",
                "the did:key is named");
        // both y parities of the compressed point decode to the key
        Set<Boolean> parities = new java.util.HashSet<>();
        for (int i = 0; i < 16 && parities.size() < 2; i++) {
            SdJwtFixture holder = new SdJwtFixture();
            parities.add(holder.holder.toECPublicKey().getW().getAffineY().testBit(0));
            assertEquals(List.of(), cnfCodes(holder, holderCnf(holder).put("kid", didKeyP256(holder.holder.toECPublicKey()))),
                    "y odd: " + holder.holder.toECPublicKey().getW().getAffineY().testBit(0));
        }
        assertEquals(2, parities.size(), "both parities exercised");
        // the did:key method's own vectors (the ones Certify's DIDkeysProofManagerTest decodes)
        JWK p256Vector = JWK.parse("{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"-wim35fhXPUsGq78EeP90JV1Fq0YvvYTbc_0kqhB6cQ\","
                + "\"y\":\"42YsvtOfjrHASU_mJTraPLeEuA-At3YsXQwbRZDpM_A\"}");
        String p256Did = "did:key:zDnaehKu2hNcmLBhd5iNkh3v6Q4ncq75fT4EXKMtietgzR1bZ";
        JWK ed25519Vector = JWK.parse("{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"1yljzLGYqiHvJxrd0I7_OT7hb-OLqLqqeWxSwJ50m88\"}");
        String ed25519Did = "did:key:z6MktwAJhFN5fDccQ8k1nDtcTAhaW6YuvVcV5xmjKXH9E6zi";
        assertEquals(List.of(), cnfCodes(fixture, p256Vector, new JSONObject().put("jwk", jwkJson(p256Vector))
                .put("kid", p256Did)));
        assertEquals(List.of(), cnfCodes(fixture, ed25519Vector, new JSONObject().put("jwk", jwkJson(ed25519Vector))
                .put("kid", ed25519Did)));
        assertEquals(List.of("keysDisagree", "notTheHolderKey"), cnfCodes(fixture, p256Vector, new JSONObject()
                .put("jwk", jwkJson(p256Vector)).put("kid", ed25519Did)));
        assertEquals(List.of("keysDisagree", "notTheHolderKey"), cnfCodes(fixture, ed25519Vector, new JSONObject()
                .put("jwk", jwkJson(ed25519Vector)).put("kid", p256Did)));
        // an Ed25519 holder end to end: cnf.jwk and a did:key kid of the same key, a KB-JWT signed with EdDSA
        KeyPair ed = java.security.KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        KeyPair edOther = java.security.KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        JWK edJwk = okp(ed);
        String edCredential = fixture.credential(null, body -> body.put("cnf", new JSONObject().put("jwk", jwkJson(edJwk))
                .put("kid", "did:key:z" + base58(concat(new byte[] {(byte) 0xed, 0x01}, raw(ed))))));
        VerificationReport edReport = verifier.verify(edCredential, edJwk, Optional.of(fixture.ca),
                Optional.of(eddsaPresentation(edCredential, ed)), at, Options.strict());
        assertEquals(List.of(), failures(edReport), edReport.toString());
        assertEquals(List.of("keysDisagree", "notTheHolderKey"), cnfCodes(fixture, edJwk, new JSONObject().put("jwk", jwkJson(edJwk))
                .put("kid", "did:key:z" + base58(concat(new byte[] {(byte) 0xed, 0x01}, raw(edOther))))));
        // a did:key this verifier cannot decode is reported, declarably, never passed
        for (String undecodable : List.of("did:key:zQ3shsijT3Dmb494bwbLqj89Huo6QdYA8U6Xeo391cspCuC1s", // secp256k1
                "did:key:z0OIl", "did:key:mAQID", "did:key:z" + base58(new byte[] {(byte) 0x80, 0x24, 0x02, 0x01}),
                "did:key:")) {
            VerificationReport report = presented(fixture, fixture.holder, holderCnf(fixture).put("kid", undecodable));
            assertEquals(List.of("cnf:didKeyUnresolvable"), failures(report), undecodable + ": " + report);
        }
        assertEquals(Set.of("cnf:didKeyUnresolvable"), IndependentSdJwtVerifier.parseGaps(
                "cnf:didKeyUnresolvable # a holder key method the verifier does not decode\n", "s.gaps").gaps().keySet());
    }

    /** The cnf codes for the fixture credential with {@code cnf}, the issuance proof having carried {@code holder}. */
    List<String> cnfCodes(SdJwtFixture fixture, JWK holder, JSONObject cnf) throws Exception {
        String credential = fixture.credential(null, body -> body.put("cnf", cnf));
        return verifier.verify(credential, holder, Optional.of(fixture.ca), Optional.empty(), at, Options.strict())
                .check(IndependentSdJwtVerifier.CHECK_CNF).codes().stream().sorted().toList();
    }

    List<String> cnfCodes(SdJwtFixture fixture, JSONObject cnf) throws Exception {
        return cnfCodes(fixture, fixture.holder.toPublicJWK(), cnf);
    }

    static JSONObject jwkJson(JWK key) {
        return new JSONObject(key.toPublicJWK().toJSONString());
    }

    /** A P-256 key as a did:key: base58btc of the multicodec varint 0x1200 and the compressed point (did:key method). */
    static String didKeyP256(java.security.interfaces.ECPublicKey key) {
        byte[] x = fixed(key.getW().getAffineX(), 32);
        byte prefix = (byte) (key.getW().getAffineY().testBit(0) ? 0x03 : 0x02);
        return "did:key:z" + base58(concat(new byte[] {(byte) 0x80, 0x24, prefix}, x));
    }

    static byte[] fixed(java.math.BigInteger value, int length) {
        byte[] bytes = value.toByteArray();
        byte[] out = new byte[length];
        int copy = Math.min(bytes.length, length);
        System.arraycopy(bytes, bytes.length - copy, out, length - copy, copy);
        return out;
    }

    static byte[] concat(byte[]... parts) {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        for (byte[] part : parts) {
            out.writeBytes(part);
        }
        return out.toByteArray();
    }

    /** The test's own base58btc encoder (Bitcoin alphabet), so the verifier's decoder is not checked against itself. */
    static String base58(byte[] bytes) {
        String alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        StringBuilder out = new StringBuilder();
        java.math.BigInteger value = new java.math.BigInteger(1, bytes);
        java.math.BigInteger base = java.math.BigInteger.valueOf(58);
        while (value.signum() > 0) {
            java.math.BigInteger[] division = value.divideAndRemainder(base);
            out.append(alphabet.charAt(division[1].intValue()));
            value = division[0];
        }
        for (int i = 0; i < bytes.length && bytes[i] == 0; i++) {
            out.append('1');
        }
        return out.reverse().toString();
    }

    /** An Ed25519 public key's 32 raw bytes: the tail of its X.509 SubjectPublicKeyInfo (RFC 8410). */
    static byte[] raw(KeyPair ed) {
        byte[] spki = ed.getPublic().getEncoded();
        return java.util.Arrays.copyOfRange(spki, spki.length - 32, spki.length);
    }

    static JWK okp(KeyPair ed) {
        return new com.nimbusds.jose.jwk.OctetKeyPair.Builder(com.nimbusds.jose.jwk.Curve.Ed25519,
                com.nimbusds.jose.util.Base64URL.encode(raw(ed))).build();
    }

    /** The holder's presentation signed with an Ed25519 key (EdDSA, RFC 8037) by the JDK: the wallet's side. */
    IndependentSdJwtVerifier.KeyBinding eddsaPresentation(String credential, KeyPair ed) throws Exception {
        String header = SdJwtFixture.base64Url(new JSONObject().put("typ", "kb+jwt").put("alg", "EdDSA").toString()
                .getBytes(StandardCharsets.UTF_8));
        String claims = SdJwtFixture.base64Url(new JSONObject().put("iat", at.getEpochSecond())
                .put("aud", SdJwtFixture.AUDIENCE).put("nonce", SdJwtFixture.NONCE)
                .put("sd_hash", SdJwtFixture.digest(credential)).toString().getBytes(StandardCharsets.UTF_8));
        java.security.Signature signer = java.security.Signature.getInstance("Ed25519");
        signer.initSign(ed.getPrivate());
        signer.update((header + "." + claims).getBytes(StandardCharsets.US_ASCII));
        return new IndependentSdJwtVerifier.KeyBinding(credential + header + "." + claims + "."
                + SdJwtFixture.base64Url(signer.sign()), SdJwtFixture.NONCE, SdJwtFixture.AUDIENCE);
    }

    // ---- review round 7 ------------------------------------------------------------------------------------------

    /**
     * Review round 7, major 1 (GPT-6.1 Sol): the never-disclosable name rules depended on the order the walk met a digest.
     * A disclosure named {@code iss}, {@code cnf} or {@code vct} referenced first from inside a nested object (an
     * {@code _sd} in a disclosed {@code address}, or a {@code ...} element of a disclosed array) and then again from the
     * top-level {@code _sd} reported only the declarable {@code duplicateDigest} (and {@code rejected}): the repeated
     * reference returned before the name rules, so the name the top-level {@code _sd} carries was never refused, and
     * Multipaz's own finding on it was dropped as a nested name. RFC 9901 7.1 refuses the repeated digest, and SD-JWT VC
     * -28 2.2.2.3 the name at the top level, whichever reference the walk met first: both are reported, in either order.
     */
    @Test
    void theNameRulesHoldAtEveryReferenceWhicheverTheWalkMeetsFirst() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        SdJwtFixture other = new SdJwtFixture();
        Map<String, Object> names = new LinkedHashMap<>(); // the name and the value its disclosure carries
        names.put("iss", "https://evil.example.org");
        names.put("cnf", holderCnf(other));
        names.put("vct", "https://evil.example.org/vct");
        names.put("_sd_alg", "sha-512");
        Set<String> multipazRefuses = Set.of("iss", "cnf", "_sd_alg");
        for (Map.Entry<String, Object> entry : names.entrySet()) {
            String name = entry.getKey();
            String named = SdJwtFixture.disclosure(name, entry.getValue());
            String digest = SdJwtFixture.digest(named);
            Map<String, String> nestings = new LinkedHashMap<>();
            nestings.put("an object's _sd", SdJwtFixture.disclosure("address", new JSONObject()
                    .put("_sd", new JSONArray().put(digest)).put("country", "IN")));
            nestings.put("an array element's '...'", SdJwtFixture.disclosure("nationalities", new JSONArray()
                    .put(new JSONObject().put("...", digest)).put("DE")));
            for (Map.Entry<String, String> nesting : nestings.entrySet()) {
                String nest = SdJwtFixture.digest(nesting.getValue());
                for (boolean nestedFirst : List.of(true, false)) {
                    String sample = name + " referenced from " + nesting.getKey() + " and from the top-level _sd, "
                            + (nestedFirst ? "the nested reference first" : "the top-level reference first");
                    JSONArray sd = nestedFirst ? new JSONArray().put(nest).put(digest) : new JSONArray().put(digest).put(nest);
                    String credential = fixture.issue(fixture.claims().put("_sd", sd), nesting.getValue(), named);
                    VerificationReport report = verify(fixture, credential, Optional.of(fixture.ca), Options.strict());
                    assertTrue(failures(report).containsAll(List.of("sdjwt.disclosures:duplicateDigest",
                            "sdjwt.disclosures:notDisclosable")), sample + ": " + report);
                    assertProblem(report, CHECK_DISCLOSURES, "notDisclosable", "the credential discloses " + name
                            + " selectively", sample);
                    assertProblem(report, CHECK_DISCLOSURES, "duplicateDigest", "appears more than once", sample);
                    // the shape codes are the first reference's alone: a '...' reference met first is
                    // objectDisclosureInArray, a top-level one met first collides with the clear copy (claimExists)
                    List<String> codes = report.check(CHECK_DISCLOSURES).codes();
                    assertEquals(nestedFirst && nesting.getKey().contains("'...'"), codes.contains("objectDisclosureInArray"),
                            sample + ": " + codes);
                    assertEquals(!nestedFirst && !name.equals("_sd_alg"), codes.contains("claimExists"), sample + ": " + codes);
                    if (multipazRefuses.contains(name)) {
                        assertProblem(report, CHECK_DISCLOSURES, "notDisclosable", "Multipaz validateVc: ",
                                sample + ": Multipaz's finding on the name counts");
                    }
                    assertNotAcceptedUnderTheRest(report, sample, "sdjwt.disclosures:notDisclosable");
                }
            }
        }
        // a repeated reference adds no shape code of its own: the same digest twice in one _sd is duplicateDigest alone
        String twice = fixture.credential(null, body -> body.put("_sd",
                new JSONArray().put(fixture.disclosureDigest).put(fixture.disclosureDigest)));
        assertEquals(List.of("sdjwt.disclosures:duplicateDigest"), failures(fixture, twice, Options.strict()));
    }

    /**
     * Review round 7, minor 2 (Opus): the did:key decoder kept the method-specific identifier and dropped the rest of
     * the DID URL, so {@code cnf {jwk: A, kid: "did:key:zA#zB"}} passed. A did:key document's verification method is
     * {@code did:key:<mb>#<mb>}, the same multibase value twice; another fragment names another verification method or
     * none, and a path or a query (DID Core 3.2) names a resource, not the key. Only the bare DID, or the DID URL whose
     * fragment is its own identifier, names the key: anything else beside a {@code cnf.jwk} is {@code keysDisagree},
     * whether the identifier decodes or not.
     */
    @Test
    void aDidKeyKidNamesTheKeyOnlyBareOrWithItsOwnIdentifierAsTheFragment() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        SdJwtFixture other = new SdJwtFixture();
        String mine = didKeyP256(fixture.holder.toECPublicKey());
        String identifier = mine.substring("did:key:".length());
        String theirs = didKeyP256(other.holder.toECPublicKey()).substring("did:key:".length());
        assertEquals(List.of(), cnfCodes(fixture, holderCnf(fixture).put("kid", mine)));
        assertEquals(List.of(), cnfCodes(fixture, holderCnf(fixture).put("kid", mine + "#" + identifier)));
        // the reviewer's input: the jwk's own did:key with another key's identifier as the fragment
        VerificationReport fragment = presented(fixture, fixture.holder, holderCnf(fixture).put("kid", mine + "#" + theirs));
        assertEquals(List.of("cnf:keysDisagree"), failures(fragment), fragment.toString());
        assertProblem(fragment, IndependentSdJwtVerifier.CHECK_CNF, "keysDisagree", "the fragment #" + theirs.substring(0, 8),
                "the fragment is named");
        assertNotAcceptedUnderTheRest(fragment, "foreign-fragment", "cnf:keysDisagree");
        for (String url : List.of(mine + "#", mine + "#0", mine + "#key-1", mine + "#" + identifier + "x",
                mine + "#" + identifier.toLowerCase(java.util.Locale.ROOT), mine + "?", mine + "?versionId=1",
                mine + "?versionId=1#" + identifier, mine + "/", mine + "/" + identifier, mine + "/#" + identifier)) {
            assertEquals(List.of("keysDisagree"), cnfCodes(fixture, holderCnf(fixture).put("kid", url)), url);
        }
        assertProblem(presented(fixture, fixture.holder, holderCnf(fixture).put("kid", mine + "?versionId=1")),
                IndependentSdJwtVerifier.CHECK_CNF, "keysDisagree", "a query", "the query is named");
        assertProblem(presented(fixture, fixture.holder, holderCnf(fixture).put("kid", mine + "/" + identifier)),
                IndependentSdJwtVerifier.CHECK_CNF, "keysDisagree", "a path", "the path is named");
        // an Ed25519 did:key is held the same way
        KeyPair ed = java.security.KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        String edIdentifier = "z" + base58(concat(new byte[] {(byte) 0xed, 0x01}, raw(ed)));
        JSONObject edCnf = new JSONObject().put("jwk", jwkJson(okp(ed)));
        assertEquals(List.of(), cnfCodes(fixture, okp(ed), new JSONObject(edCnf.toString())
                .put("kid", "did:key:" + edIdentifier + "#" + edIdentifier)));
        assertEquals(List.of("keysDisagree"), cnfCodes(fixture, okp(ed), new JSONObject(edCnf.toString())
                .put("kid", "did:key:" + edIdentifier + "#" + identifier)));
        // an identifier this verifier cannot decode: the DID URL is held all the same
        String secp256k1 = "zQ3shsijT3Dmb494bwbLqj89Huo6QdYA8U6Xeo391cspCuC1s";
        assertEquals(List.of("didKeyUnresolvable"), cnfCodes(fixture, holderCnf(fixture)
                .put("kid", "did:key:" + secp256k1 + "#" + secp256k1)));
        assertEquals(List.of("didKeyUnresolvable", "keysDisagree"), cnfCodes(fixture, holderCnf(fixture)
                .put("kid", "did:key:" + secp256k1 + "#" + identifier)));
    }

    /**
     * Review round 7, minor 3 (Opus): a P-256 did:key carrying the 65-byte uncompressed point (SEC 1 2.3.3, prefix
     * 0x04) under multicodec 0x1200 was the declarable {@code didKeyUnresolvable} though it decodes. It is decoded (SEC 1
     * 2.3.4: each coordinate below the field prime, 2.3.6, and the point on the curve) and compared by RFC 7638
     * thumbprint like the compressed form. Nit 5: a compressed x that names no point, and one not below the prime, are
     * reported as such (both were surviving mutants).
     */
    @Test
    void aP256DidKeyIsReadFromEitherPointFormAndOnlyOnTheCurve() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        SdJwtFixture other = new SdJwtFixture();
        java.security.interfaces.ECPublicKey key = fixture.holder.toECPublicKey();
        java.math.BigInteger x = key.getW().getAffineX();
        java.math.BigInteger y = key.getW().getAffineY();
        String mine = didKeyP256Point((byte) 0x04, fixed(x, 32), fixed(y, 32));
        VerificationReport presented = presented(fixture, fixture.holder, holderCnf(fixture).put("kid", mine));
        assertEquals(List.of(), failures(presented), presented.toString());
        assertEquals(List.of(), cnfCodes(fixture, holderCnf(fixture).put("kid", mine + "#" + mine.substring(8))));
        java.security.interfaces.ECPublicKey otherKey = other.holder.toECPublicKey();
        assertEquals(List.of("keysDisagree", "notTheHolderKey"), cnfCodes(fixture, holderCnf(fixture).put("kid",
                didKeyP256Point((byte) 0x04, fixed(otherKey.getW().getAffineX(), 32),
                        fixed(otherKey.getW().getAffineY(), 32)))));
        // the did:key method's P-256 vector, written uncompressed, is the same JWK
        JWK p256Vector = JWK.parse("{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"-wim35fhXPUsGq78EeP90JV1Fq0YvvYTbc_0kqhB6cQ\","
                + "\"y\":\"42YsvtOfjrHASU_mJTraPLeEuA-At3YsXQwbRZDpM_A\"}");
        assertEquals(List.of(), cnfCodes(fixture, p256Vector, new JSONObject().put("jwk", jwkJson(p256Vector)).put("kid",
                didKeyP256Point((byte) 0x04, p256Vector.toECKey().getX().decode(), p256Vector.toECKey().getY().decode()))));

        java.math.BigInteger p = P256_PRIME;
        // a point off the curve, uncompressed (y moved by one) and compressed (an x with no y)
        assertUnresolvable(fixture, didKeyP256Point((byte) 0x04, fixed(x, 32), fixed(y.add(java.math.BigInteger.ONE).mod(p), 32)),
                "not on the curve");
        java.math.BigInteger noY = smallX(false);
        assertUnresolvable(fixture, didKeyP256Point((byte) 0x02, fixed(noY, 32)), "not on the curve");
        // an x at or above the prime p whose remainder names a point: never read modulo p, compressed or not
        java.math.BigInteger onCurve = smallX(true);
        java.math.BigInteger sqrt = curveY(onCurve);
        assertUnresolvable(fixture, didKeyP256Point((byte) 0x02, fixed(onCurve.add(p), 32)), "not below the field prime");
        assertUnresolvable(fixture, didKeyP256Point((byte) 0x04, fixed(onCurve.add(p), 32), fixed(sqrt, 32)),
                "not below the field prime");
        assertUnresolvable(fixture, didKeyP256Point((byte) 0x04, fixed(onCurve, 32), fixed(sqrt, 32)), null);
        // neither the compressed nor the uncompressed encoding: a hybrid prefix (0x06, 0x07), a length the prefix does
        // not give, the bare x
        for (byte[] point : List.of(concat(new byte[] {0x06}, fixed(x, 32), fixed(y, 32)),
                concat(new byte[] {0x07}, fixed(x, 32), fixed(y, 32)), concat(new byte[] {0x02}, fixed(x, 32), fixed(y, 32)),
                concat(new byte[] {0x04}, fixed(x, 32)), fixed(x, 32))) {
            assertUnresolvable(fixture, didKeyP256Point(point), "not the encoding");
        }
    }

    static final java.math.BigInteger P256_PRIME = ((java.security.spec.ECFieldFp) com.nimbusds.jose.jwk.Curve.P_256
            .toECParameterSpec().getCurve().getField()).getP();

    /** x^3 - 3x + b modulo p, the right-hand side of the P-256 curve equation (FIPS 186-4 D.1.2.3). */
    static java.math.BigInteger curveRhs(java.math.BigInteger x) {
        java.security.spec.EllipticCurve curve = com.nimbusds.jose.jwk.Curve.P_256.toECParameterSpec().getCurve();
        return x.pow(3).add(curve.getA().multiply(x)).add(curve.getB()).mod(P256_PRIME);
    }

    /** The smallest x whose right-hand side is (or is not) a square modulo p: Euler's criterion. */
    static java.math.BigInteger smallX(boolean square) {
        java.math.BigInteger exponent = P256_PRIME.subtract(java.math.BigInteger.ONE).shiftRight(1);
        for (java.math.BigInteger x = java.math.BigInteger.ONE; ; x = x.add(java.math.BigInteger.ONE)) {
            if (curveRhs(x).modPow(exponent, P256_PRIME).equals(java.math.BigInteger.ONE) == square) {
                return x;
            }
        }
    }

    /** A y on the curve for {@code x} (p is 3 mod 4, so a root is the (p+1)/4 power). */
    static java.math.BigInteger curveY(java.math.BigInteger x) {
        java.math.BigInteger y = curveRhs(x).modPow(P256_PRIME.add(java.math.BigInteger.ONE).shiftRight(2), P256_PRIME);
        assertEquals(curveRhs(x), y.multiply(y).mod(P256_PRIME), "a square root");
        return y;
    }

    static String didKeyP256Point(byte prefix, byte[]... coordinates) {
        return didKeyP256Point(concat(new byte[] {prefix}, concat(coordinates)));
    }

    static String didKeyP256Point(byte[] point) {
        return "did:key:z" + base58(concat(new byte[] {(byte) 0x80, 0x24}, point));
    }

    /**
     * {@code kid} beside the holder's own {@code cnf.jwk} names no key the verifier reads: the declarable
     * {@code didKeyUnresolvable} alone, saying {@code why}; when {@code why} is null, a point that does decode, the
     * control: another key, {@code keysDisagree} and {@code notTheHolderKey}.
     */
    void assertUnresolvable(SdJwtFixture fixture, String kid, String why) throws Exception {
        VerificationReport report = presented(fixture, fixture.holder, holderCnf(fixture).put("kid", kid));
        if (why == null) {
            assertEquals(List.of("cnf:keysDisagree", "cnf:notTheHolderKey"), failures(report), kid + ": " + report);
            return;
        }
        assertEquals(List.of("cnf:didKeyUnresolvable"), failures(report), kid + ": " + report);
        assertProblem(report, IndependentSdJwtVerifier.CHECK_CNF, "didKeyUnresolvable", why, kid);
    }

    /**
     * Review round 7, nit 6: a {@code did:key} kid with no {@code cnf.jwk} binds no key (decision log 2026-12-07, review
     * round 6, item 5), and the message says that, not that the kid "is not a did:jwk".
     */
    @Test
    void aDidKeyKidWithoutCnfJwkIsUnresolvableForTheReasonItIs() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        VerificationReport report = presented(fixture, fixture.holder, new JSONObject()
                .put("kid", didKeyP256(fixture.holder.toECPublicKey())));
        assertEquals(List.of("cnf:holderKeyUnresolvable", "cnf:kidOnly", "sdjwt.kb:noCnfJwk", "sdjwt.kb:signatureUnchecked"),
                failures(report), report.toString());
        assertProblem(report, IndependentSdJwtVerifier.CHECK_CNF, "holderKeyUnresolvable",
                "binding the holder through a did:key without a cnf.jwk is not supported", "decision 5 is named");
        assertProblem(report, IndependentSdJwtVerifier.CHECK_CNF, "holderKeyUnresolvable", "review round 6", "the row");
        assertProblem(presented(fixture, fixture.holder, new JSONObject().put("kid", "holder-key-1")),
                IndependentSdJwtVerifier.CHECK_CNF, "holderKeyUnresolvable", "not a did:jwk", "any other kid");
    }

    // ---- review round 8 ------------------------------------------------------------------------------------------

    /**
     * Review round 8, item 2 (GPT-6.1 Sol): the did:jwk decoder dropped a DID URL's fragment and query, so
     * {@code cnf {jwk: A, kid: "did:jwk:<A>#wrong"}} passed, and without a {@code jwk} the kid still bound A. The did:jwk
     * method gives its document one verification method: "Since did:jwk only contains a single key, the DID URL fragment
     * identifier is always a fixed #0 value" and "#0 is the only valid value". Only the bare DID and
     * {@code did:jwk:<value>#0} name the key, as round 7 held did:key: anything else beside a {@code jwk} is
     * {@code keysDisagree}, and without a {@code jwk} it binds no key ({@code holderKeyUnresolvable}, so the presentation
     * is {@code signatureUnchecked}), not merely {@code kidOnly}.
     */
    @Test
    void aDidJwkKidNamesTheKeyOnlyBareOrAsItsOneVerificationMethod() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String mine = did(fixture.holder.toPublicJWK());
        assertEquals(List.of(), cnfCodes(fixture, holderCnf(fixture).put("kid", mine)));
        assertEquals(List.of(), cnfCodes(fixture, holderCnf(fixture).put("kid", mine + "#0")));
        VerificationReport wrong = presented(fixture, fixture.holder, holderCnf(fixture).put("kid", mine + "#wrong"));
        assertEquals(List.of("cnf:keysDisagree"), failures(wrong), wrong.toString());
        assertProblem(wrong, IndependentSdJwtVerifier.CHECK_CNF, "keysDisagree", "the fragment #wrong", "it is named");
        assertNotAcceptedUnderTheRest(wrong, "did-jwk-fragment", "cnf:keysDisagree");
        for (String url : List.of(mine + "#", mine + "#1", mine + "#00", mine + "#" + mine.substring(8), mine + "?",
                mine + "?versionId=1", mine + "?versionId=999#wrong", mine + "?versionId=1#0", mine + "/", mine + "/0",
                mine + "/#0")) {
            assertEquals(List.of("keysDisagree"), cnfCodes(fixture, holderCnf(fixture).put("kid", url)), url);
        }
        assertProblem(presented(fixture, fixture.holder, holderCnf(fixture).put("kid", mine + "?versionId=1")),
                IndependentSdJwtVerifier.CHECK_CNF, "keysDisagree", "a query", "the query is named");
        assertProblem(presented(fixture, fixture.holder, holderCnf(fixture).put("kid", mine + "/0")),
                IndependentSdJwtVerifier.CHECK_CNF, "keysDisagree", "a path", "the path is named");
        // another key's did:jwk with its own #0 is another key, as before
        assertEquals(List.of("keysDisagree", "notTheHolderKey"), cnfCodes(fixture, holderCnf(fixture)
                .put("kid", did(new SdJwtFixture().holder.toPublicJWK()) + "#0")));

        // without a jwk: the bare DID and #0 bind the key, anything else binds none
        List<String> kidOnly = List.of("cnf:kidOnly", "sdjwt.kb:noCnfJwk");
        assertEquals(kidOnly, failures(presented(fixture, fixture.holder, new JSONObject().put("kid", mine))));
        assertEquals(kidOnly, failures(presented(fixture, fixture.holder, new JSONObject().put("kid", mine + "#0"))));
        List<String> unbound = List.of("cnf:holderKeyUnresolvable", "cnf:kidOnly", "sdjwt.kb:noCnfJwk",
                "sdjwt.kb:signatureUnchecked");
        for (String url : List.of(mine + "#wrong", mine + "?versionId=999#wrong", mine + "/0", mine + "#")) {
            VerificationReport report = presented(fixture, fixture.holder, new JSONObject().put("kid", url));
            assertEquals(unbound, failures(report), url + ": " + report);
            assertProblem(report, IndependentSdJwtVerifier.CHECK_CNF, "holderKeyUnresolvable", "#0 is the only",
                    "the did:jwk method's rule is quoted");
            assertThrows(AssertionError.class, () -> keymanagerGaps().assertMatches(report, "did-jwk-url"),
                    "the keymanager samples' gaps never accept an unchecked presentation");
        }
        // a private key in the identifier is published whatever the DID URL names (I3)
        String privateDid = "did:jwk:" + SdJwtFixture.base64Url(fixture.holder.toJSONString().getBytes(StandardCharsets.UTF_8));
        assertEquals(List.of("cnf:holderKeyUnresolvable", "cnf:kidOnly", "cnf:privateKey", "sdjwt.kb:noCnfJwk",
                "sdjwt.kb:signatureUnchecked"), failures(presented(fixture, fixture.holder, new JSONObject()
                .put("kid", privateDid + "#wrong"))));
        assertEquals(List.of("keysDisagree", "privateKey"), cnfCodes(fixture, holderCnf(fixture)
                .put("kid", privateDid + "#wrong")));
    }

    /**
     * Review round 8, item 3 (GPT-6.1 Sol): a misplaced {@code ...} key passed: a top-level {@code "...": "x"}, and an
     * array element {@code {"...": "x", "extra": 1}}. RFC 9901 4.1 item 7: the payload "MUST NOT contain the claims _sd or
     * ... except for the purpose of conveying digests as described in Sections 4.2.4.1 and 4.2.4.2", and 4.2.4.2 puts
     * {@code ...} only in an array element of the form {@code {"...": "<digest>"}}: "There MUST NOT be any other keys in
     * the object". Any other {@code ...} member is {@code misplacedEllipsis}, declarable like the other RFC 9901 shape
     * rules ({@code sdNotArray}, {@code illegalName}).
     */
    @Test
    void theReservedEllipsisKeyConveysADigestOnlyAsTheOneKeyOfAnArrayElement() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String digest = SdJwtFixture.digest(SdJwtFixture.arrayDisclosure("decoy", "x"));
        Map<String, JSONObject> payloads = new LinkedHashMap<>();
        payloads.put("a top-level '...'", fixture.claims().put("...", "x"));
        payloads.put("a top-level '...' that is a digest", fixture.claims().put("...", digest));
        payloads.put("an array element with another key", fixture.claims().put("a", new JSONArray()
                .put(new JSONObject().put("...", "x").put("extra", 1))));
        payloads.put("an array element whose '...' is no string, with another key", fixture.claims().put("a",
                new JSONArray().put(new JSONObject().put("...", 42).put("extra", true))));
        payloads.put("an object property that is no array element", fixture.claims().put("a",
                new JSONObject().put("...", digest)));
        payloads.put("a nested object", fixture.claims().put("address", new JSONObject().put("city", "Apia")
                .put("...", "x")));
        for (Map.Entry<String, JSONObject> entry : payloads.entrySet()) {
            assertDisclosures(fixture, List.of("misplacedEllipsis"), fixture.issue(entry.getValue()), entry.getKey());
        }
        // inside a disclosed value too
        String address = SdJwtFixture.disclosure("address", new JSONObject().put("city", "Apia").put("...", "x"));
        assertDisclosures(fixture, List.of("misplacedEllipsis"), fixture.issue(fixture.claims().put("_sd",
                new JSONArray().put(SdJwtFixture.digest(address))), address), "a disclosed object");
        VerificationReport report = verify(fixture, fixture.issue(fixture.claims().put("...", "x")), Optional.of(fixture.ca),
                Options.strict());
        assertProblem(report, CHECK_DISCLOSURES, "misplacedEllipsis", "4.2.4.2", "the rule is cited");
        assertProblem(report, CHECK_DISCLOSURES, "misplacedEllipsis", "at the top level", "where it sits");
        assertEquals(Set.of("sdjwt.disclosures:misplacedEllipsis"), IndependentSdJwtVerifier.parseGaps(
                "sdjwt.disclosures:misplacedEllipsis # declarable like the other RFC 9901 shape rules\n", "s.gaps")
                .gaps().keySet());
        // the one form RFC 9901 gives it: a decoy array element, and one whose '...' is no string (nonString)
        assertDisclosures(fixture, List.of(), fixture.issue(fixture.claims().put("a", new JSONArray().put("b")
                .put(new JSONObject().put("...", digest)))), "an array-element digest");
        assertDisclosures(fixture, List.of("nonString"), fixture.issue(fixture.claims().put("a", new JSONArray()
                .put(new JSONObject().put("...", 42)))), "a lone '...' that is no string");
    }

    /**
     * Review round 8, item 4 (GPT-6.1 Sol): the validity rules read iat, nbf and exp from the Issuer-signed payload, so a
     * disclosed {@code iat} escaped them: {@code [salt, "iat", "tomorrow"]} passed, and so did an integer iat 15 minutes
     * ahead. RFC 9901 7.1 step 6 checks validity "using claims such as nbf, exp, and aud in the processed payload", and
     * SD-JWT VC -28 2.2.2.3 lets iat be disclosed, so the dates are read from the payload Multipaz processed.
     */
    @Test
    void validityIsHeldOnTheProcessedPayload() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        long now = at.getEpochSecond();
        Map<Object, List<String>> disclosedIat = new LinkedHashMap<>();
        disclosedIat.put("tomorrow", List.of("sdjwt.validity:iatNotNumber"));
        disclosedIat.put(String.valueOf(now), List.of("sdjwt.validity:iatNotNumber"));
        disclosedIat.put(true, List.of("sdjwt.validity:iatNotNumber"));
        disclosedIat.put(now + 900, List.of("sdjwt.validity:iatFuture"));
        disclosedIat.put(new java.math.BigDecimal(now + 900).add(new java.math.BigDecimal("0.5")),
                List.of("sdjwt.validity:iatFuture"));
        disclosedIat.put(now - 60, List.of());
        for (Map.Entry<Object, List<String>> entry : disclosedIat.entrySet()) {
            String iat = SdJwtFixture.disclosure("iat", entry.getKey());
            VerificationReport report = verify(fixture, fixture.issue(fixture.claims().put("_sd", new JSONArray()
                    .put(SdJwtFixture.digest(iat))), iat), Optional.of(fixture.ca), Options.strict());
            assertEquals(entry.getValue(), failures(report), "a disclosed iat of " + entry.getKey() + ": " + report);
        }
        String early = SdJwtFixture.disclosure("iat", now - 60);
        VerificationReport expired = verify(fixture, fixture.issue(fixture.claims().put("exp", now - 120)
                .put("_sd", new JSONArray().put(SdJwtFixture.digest(early))), early), Optional.of(fixture.ca),
                Options.strict());
        assertEquals(List.of("sdjwt.validity:expBeforeIat", "sdjwt.validity:expired"), failures(expired),
                "the disclosed iat is held against the clear exp: " + expired);
        assertProblem(expired, IndependentSdJwtVerifier.CHECK_VALIDITY, "expBeforeIat", "processed payload",
                "where the dates were read");
    }

    /**
     * Review round 8, item 5 (GPT-6.1 Sol): {@code aka_vcts} was unchecked, so {@code []}, {@code [17]},
     * {@code "wrong-type"} and an array holding the credential's own {@code vct} passed. SD-JWT VC -28 2.2.2.2: "Its value
     * MUST be a non-empty array of case-sensitive strings, each identifying an additional type", "as required for vct
     * values", and "The array MUST NOT contain the value of the vct claim". Each rule has its code under
     * {@code sdjwt.vct}; an element is held to the gate's vct reading (a non-empty string).
     */
    @Test
    void akaVctsIsANonEmptyArrayOfOtherTypes() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        Map<String, List<String>> cases = new LinkedHashMap<>();
        cases.put("[]", List.of("sdjwt.vct:akaVctsEmpty"));
        cases.put("[17]", List.of("sdjwt.vct:akaVctsNotText"));
        cases.put("[\"\"]", List.of("sdjwt.vct:akaVctsNotText"));
        cases.put("[\"urn:example:general\", null]", List.of("sdjwt.vct:akaVctsNotText"));
        cases.put("\"wrong-type\"", List.of("sdjwt.vct:akaVctsNotArray"));
        cases.put("{\"0\": \"urn:example:general\"}", List.of("sdjwt.vct:akaVctsNotArray"));
        cases.put("null", List.of("sdjwt.vct:akaVctsNotArray"));
        cases.put("[\"" + SdJwtFixture.VCT + "\"]", List.of("sdjwt.vct:akaVctsHasVct"));
        cases.put("[\"urn:example:general\", \"" + SdJwtFixture.VCT + "\", 17]",
                List.of("sdjwt.vct:akaVctsHasVct", "sdjwt.vct:akaVctsNotText"));
        cases.put("[\"urn:example:general\"]", List.of());
        cases.put("[\"urn:example:general\", \"" + SdJwtFixture.VCT.toUpperCase(java.util.Locale.ROOT) + "\"]",
                List.of());
        for (Map.Entry<String, List<String>> entry : cases.entrySet()) {
            String payload = fixture.claims().toString();
            payload = payload.substring(0, payload.length() - 1) + ",\"aka_vcts\":" + entry.getKey() + "}";
            String credential = SdJwtFixture.signRaw(payload, fixture.issuerKey, fixture.leaf) + "~";
            VerificationReport report = verify(fixture, credential, Optional.of(fixture.ca), Options.strict());
            assertEquals(entry.getValue(), failures(report), "aka_vcts " + entry.getKey() + ": " + report);
        }
        String own = fixture.claims().toString();
        own = own.substring(0, own.length() - 1) + ",\"aka_vcts\":[\"" + SdJwtFixture.VCT + "\"]}";
        assertProblem(verify(fixture, SdJwtFixture.signRaw(own, fixture.issuerKey, fixture.leaf) + "~",
                Optional.of(fixture.ca), Options.strict()), IndependentSdJwtVerifier.CHECK_VCT, "akaVctsHasVct",
                "MUST NOT contain the value of the vct claim", "-28 2.2.2.2 is quoted");
        // a defect never cascades: a missing vct and a malformed aka_vcts are two problems
        JSONObject noVct = fixture.claims().put("aka_vcts", new JSONArray());
        noVct.remove("vct");
        assertEquals(List.of("sdjwt.vct:akaVctsEmpty", "sdjwt.vct:missing"), failures(verify(fixture,
                fixture.issue(noVct), Optional.of(fixture.ca), Options.strict())));
    }

    /**
     * Review round 8, item 6 (GPT-6.1 Sol): the status uri was held by a prefix test, so {@code https://},
     * {@code https://[} and {@code https://good.example/path with spaces} passed and {@code HTTPS://status.example/list}
     * failed. Token Status List -21 6.2: "The value of uri MUST be a URI conforming to [RFC3986]"; RFC 3986 3.1: schemes
     * are case-insensitive; RFC 9110 4.2.2: an https URI with an empty host is one a recipient "MUST reject ... as
     * invalid". A uri that is no such URI is {@code uriInvalid}; the https scheme stays this gate's own rule
     * ({@code uriNotHttps}).
     */
    @Test
    void aStatusUriIsAnRfc3986UriWithTheHttpsSchemeAndAHost() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        Map<String, List<String>> uris = new LinkedHashMap<>();
        for (String invalid : List.of("https://", "https://[", "https://good.example/path with spaces", "https:///list",
                "https://:443/list", "https:status.example/list", "https://status.example/lä", "/status/1",
                "status.example/list", "https://status.example/%zz", "")) {
            uris.put(invalid, List.of("sdjwt.status:uriInvalid"));
        }
        uris.put("HTTPS://status.example/list", List.of());
        uris.put("Https://Status.Example/list", List.of());
        uris.put("https://status.example:8443/l%C3%A4?x=1", List.of());
        uris.put("https://exa_mple.org/list", List.of()); // a reg-name (RFC 3986 3.2.2) java.net.URI reads as no host
        uris.put("https://[2001:db8::1]/list", List.of());
        uris.put("http://status.example/list", List.of("sdjwt.status:uriNotHttps"));
        uris.put("urn:example:status:1", List.of("sdjwt.status:uriNotHttps"));
        for (Map.Entry<String, List<String>> entry : uris.entrySet()) {
            VerificationReport report = verify(fixture, fixture.credential(null, body -> body.put("status",
                    statusList(3, entry.getKey()))), Optional.of(fixture.ca), Options.strict());
            assertEquals(entry.getValue(), failures(report), "uri " + entry.getKey() + ": " + report);
        }
        VerificationReport spaces = verify(fixture, fixture.credential(null, body -> body.put("status",
                statusList(3, "https://good.example/path with spaces"))), Optional.of(fixture.ca), Options.strict());
        assertProblem(spaces, IndependentSdJwtVerifier.CHECK_STATUS, "uriInvalid", "MUST be a URI conforming to [RFC3986]",
                "TSL 6.2 is quoted");
        assertProblem(verify(fixture, fixture.credential(null, body -> body.put("status", statusList(3, "https:///list"))),
                Optional.of(fixture.ca), Options.strict()), IndependentSdJwtVerifier.CHECK_STATUS, "uriInvalid",
                "RFC 9110 4.2.2", "the empty host's rule");
    }

    /**
     * Review round 8, item 7 (GPT-6.1 Sol): a fractional iat, nbf or exp was {@code iatNotNumber}, {@code nbfNotNumber} or
     * {@code expNotNumber}. RFC 7519 2: a NumericDate is "A JSON numeric value" counting seconds, "other than that
     * non-integer values can be represented". Finite fractional values are read and compared exactly; strings, booleans
     * and null stay refused.
     */
    @Test
    void aNumericDateMayBeFractional() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        long now = at.getEpochSecond();
        Map<String, List<String>> cases = new LinkedHashMap<>();
        cases.put("\"iat\":" + (now - 1) + ".5", List.of());
        cases.put("\"nbf\":" + (now - 1) + ".25,\"exp\":" + (now + 3600) + ".75", List.of());
        cases.put("\"iat\":" + (now - 1) + ".5,\"exp\":" + (now - 1) + ".75", List.of("sdjwt.validity:expired"));
        cases.put("\"iat\":" + (now + 900) + ".5", List.of("sdjwt.validity:iatFuture"));
        cases.put("\"iat\":" + (now + 60) + ".5", List.of("sdjwt.validity:iatFuture"));
        cases.put("\"nbf\":" + (now + 900) + ".5", List.of("sdjwt.validity:nbfFuture"));
        cases.put("\"exp\":" + (now - 1) + ".5", List.of("sdjwt.validity:expired"));
        cases.put("\"iat\":" + (now - 10) + ".5,\"exp\":" + (now + 3600) + ".5", List.of());
        cases.put("\"iat\":" + (now - 10) + ".5,\"exp\":" + (now - 10) + ".5",
                List.of("sdjwt.validity:expBeforeIat", "sdjwt.validity:expired"));
        cases.put("\"iat\":" + (now - 10) + ".5,\"exp\":" + (now - 10) + ".25",
                List.of("sdjwt.validity:expBeforeIat", "sdjwt.validity:expired"));
        cases.put("\"nbf\":" + (now - 10) + ".5,\"exp\":" + (now + 10) + ".5", List.of());
        cases.put("\"exp\":" + (now + 3600) + "e0", List.of());
        cases.put("\"exp\":1.7e10", List.of());
        cases.put("\"iat\":\"" + now + ".5\"", List.of("sdjwt.validity:iatNotNumber"));
        cases.put("\"iat\":\"NaN\"", List.of("sdjwt.validity:iatNotNumber"));
        cases.put("\"exp\":true", List.of("sdjwt.validity:expNotNumber"));
        cases.put("\"nbf\":null", List.of("sdjwt.validity:nbfNotNumber"));
        for (Map.Entry<String, List<String>> entry : cases.entrySet()) {
            String payload = fixture.claims().toString();
            payload = payload.substring(0, payload.length() - 1) + "," + entry.getKey() + "}";
            String credential = SdJwtFixture.signRaw(payload, fixture.issuerKey, fixture.leaf) + "~";
            VerificationReport report = verify(fixture, credential, Optional.of(fixture.ca), Options.strict());
            assertEquals(entry.getValue(), failures(report), entry.getKey() + ": " + report);
        }
        // the KB-JWT iat is a NumericDate too (RFC 9901 4.3), held to the same window; Multipaz 0.102.0's SdJwtKb.verify
        // reads it with toLong (NumberFormatException), so it is not run for one not written as an integer
        String credential = fixture.credential();
        Map<String, List<String>> kbIats = new LinkedHashMap<>();
        kbIats.put((now - 1) + ".5", List.of());
        kbIats.put(now + ".0", List.of());
        kbIats.put((now + 60) + ".5", List.of("iatFuture"));
        kbIats.put((now - 301) + ".5", List.of("iatTooOld"));
        kbIats.put("\"" + now + "\"", List.of("iatMissing")); // Multipaz reads a quoted number; this gate does not
        for (Map.Entry<String, List<String>> entry : kbIats.entrySet()) {
            assertEquals(entry.getValue(), kbCodes(fixture, credential, rawPresentation(fixture, credential,
                    entry.getKey()), Options.strict()), "a KB-JWT iat of " + entry.getKey());
        }
        VerificationReport fractional = verifier.verify(credential, fixture.holder, Optional.of(fixture.ca),
                Optional.of(rawPresentation(fixture, credential, (now - 1) + ".5")), at, Options.strict());
        assertMessage(fractional, CHECK_KB, "SdJwtKb.verify not run: the KB-JWT iat " + (now - 1) + ".5 is not written as "
                + "an integer");
        assertEquals(List.of(), kbCodes(fixture, credential, rawPresentation(fixture, credential, String.valueOf(now - 1)),
                Options.strict()), "the raw presentation itself is sound: an integer iat passes SdJwtKb.verify");
        assertMessage(verifier.verify(credential, fixture.holder, Optional.of(fixture.ca), Optional.of(rawPresentation(
                fixture, credential, String.valueOf(now - 1))), at, Options.strict()), CHECK_KB,
                "Multipaz SdJwtKb.verify accepts it");
    }

    /** A presentation whose KB-JWT payload is written as given, so a NumericDate keeps its exact bytes. */
    private static IndependentSdJwtVerifier.KeyBinding rawPresentation(SdJwtFixture fixture, String credential,
                                                                      String iat) throws Exception {
        String claims = "{\"iat\":" + iat + ",\"aud\":\"" + SdJwtFixture.AUDIENCE + "\",\"nonce\":\"" + SdJwtFixture.NONCE
                + "\",\"sd_hash\":\"" + SdJwtFixture.digest(credential, "SHA-256") + "\"}";
        com.nimbusds.jose.JWSObject kbJwt = new com.nimbusds.jose.JWSObject(new com.nimbusds.jose.JWSHeader.Builder(
                com.nimbusds.jose.JWSAlgorithm.ES256).type(new com.nimbusds.jose.JOSEObjectType("kb+jwt")).build(),
                new com.nimbusds.jose.Payload(claims));
        kbJwt.sign(new com.nimbusds.jose.crypto.ECDSASigner(fixture.holder));
        return new IndependentSdJwtVerifier.KeyBinding(credential + kbJwt.serialize(), SdJwtFixture.NONCE,
                SdJwtFixture.AUDIENCE);
    }

    /**
     * Review round 8, item 8 (GPT-6.1 Sol): the provisional RSA key was always 2048 bits, so a topmost certificate an
     * RSA-4096 issuer signed with RSASSA-PSS, SHA-256, MGF1-SHA-256 and a 256-byte salt could not be re-signed: the
     * unanchored run failed with {@code error} while the anchored run passed. EMSA-PSS needs emLen &ge; hLen + sLen + 2
     * (RFC 8017 9.1.1 step 3), which the issuer's key met; an RSA signature is "an octet string of length k, where k is
     * the length in octets of the RSA modulus n" (8.1.1, 8.2.1), so the provisional key has the issuer's modulus length.
     */
    @Test
    void theProvisionalRsaKeyHasTheIssuersModulusLength() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        java.security.KeyPairGenerator generator = java.security.KeyPairGenerator.getInstance("RSA");
        generator.initialize(4096);
        KeyPair rootKey = generator.generateKeyPair();
        java.security.spec.PSSParameterSpec longSalt = new java.security.spec.PSSParameterSpec("SHA-256", "MGF1",
                java.security.spec.MGF1ParameterSpec.SHA256, 256, 1);
        X509Certificate root = pssCertificate(rootKey, "CN=PSS Root", rootKey, "CN=PSS Root", longSalt, builder -> {
            builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
            builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign));
        });
        KeyPair topKey = SdJwtFixture.keyPair();
        X509Certificate top = pssCertificate(topKey, "CN=Fixture Intermediate", rootKey, "CN=PSS Root", longSalt,
                builder -> {
                    builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(0));
                    builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign));
                });
        assertEquals(512, top.getSignature().length, "an RSA-4096 signature");
        KeyPair leafKey = SdJwtFixture.keyPair();
        X509Certificate below = chainLeaf(leafKey, topKey, "CN=Fixture Intermediate");
        assertEquals(List.of(), chainCodes(fixture, leafKey, Optional.of(root), at, below, top), "anchored");
        assertEquals(List.of("x5c.anchor:noAnchorSupplied"), chainCodes(fixture, leafKey, Optional.empty(), at, below, top),
                "without an anchor: re-signed by a provisional key of the issuer's modulus length");
        // the same issuer with PKCS #1 v1.5, and a 3072-bit one with PSS
        X509Certificate pkcs1 = familyIntermediate(topKey, rootKey, "SHA512withRSA", false);
        assertEquals(List.of("x5c.anchor:noAnchorSupplied"), chainCodes(fixture, leafKey, Optional.empty(), at,
                chainLeaf(leafKey, topKey, "CN=Fixture Intermediate"), pkcs1));
        generator.initialize(3072);
        KeyPair rsa3072 = generator.generateKeyPair();
        X509Certificate pss3072 = pssCertificate(topKey, "CN=Fixture Intermediate", rsa3072, "CN=Family Root",
                new java.security.spec.PSSParameterSpec("SHA-384", "MGF1", java.security.spec.MGF1ParameterSpec.SHA384,
                        300, 1), builder -> {
                    builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(0));
                    builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign));
                });
        assertEquals(List.of("x5c.anchor:noAnchorSupplied"), chainCodes(fixture, leafKey, Optional.empty(), at,
                chainLeaf(leafKey, topKey, "CN=Fixture Intermediate"), pss3072), "RSA-3072, PSS SHA-384, a 300-byte salt");
    }

    /** A certificate signed with RSASSA-PSS under {@code spec} (Bouncy Castle), the parameters in its AlgorithmIdentifier. */
    static X509Certificate pssCertificate(KeyPair key, String subject, KeyPair signer, String issuer,
                                          java.security.spec.PSSParameterSpec spec, SdJwtFixture.Extensions extensions)
            throws Exception {
        Instant now = Instant.now();
        org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder builder = new org.bouncycastle.cert.jcajce
                .JcaX509v3CertificateBuilder(new org.bouncycastle.asn1.x500.X500Name(issuer),
                java.math.BigInteger.valueOf(System.nanoTime()), java.util.Date.from(now.minus(1, ChronoUnit.DAYS)),
                java.util.Date.from(now.plus(365, ChronoUnit.DAYS)), new org.bouncycastle.asn1.x500.X500Name(subject),
                key.getPublic());
        extensions.add(builder);
        org.bouncycastle.jce.provider.BouncyCastleProvider provider = new org.bouncycastle.jce.provider.BouncyCastleProvider();
        return new org.bouncycastle.cert.jcajce.JcaX509CertificateConverter().setProvider(provider).getCertificate(
                builder.build(new org.bouncycastle.operator.jcajce.JcaContentSignerBuilder("RSASSA-PSS", spec)
                        .setProvider(provider).build(signer.getPrivate())));
    }

    /**
     * Review round 8, item 9 (Multipaz's finding): a disclosure named by the empty string was {@code notDisclosure},
     * because Multipaz 0.102.0 says "Disclosure claim name cannot be empty". RFC 9901 4.2.1: the claim name "MUST be a
     * string and MUST NOT be _sd, ..., or a claim name existing in the object as a permanently disclosed claim", and
     * 7.1 rejects only those names; the empty string is a string, so the disclosure is valid. Multipaz's finding is a
     * recorded deviation, listed as not counted, like its name-only findings (review round 4).
     */
    @Test
    void anEmptyClaimNameIsAClaimName() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String empty = SdJwtFixture.disclosure("", "value");
        VerificationReport report = verify(fixture, fixture.issue(fixture.claims().put("_sd", new JSONArray()
                .put(SdJwtFixture.digest(empty))), empty), Optional.of(fixture.ca), Options.strict());
        assertEquals(List.of(), failures(report), report.toString());
        assertMessage(report, CHECK_MULTIPAZ, "Disclosure claim name cannot be empty");
        assertMessage(report, CHECK_MULTIPAZ, "not counted: RFC 9901 4.2.1");
        // the names RFC 9901 does refuse stay refused (a disclosure named _sd also collides with the object's own _sd,
        // as before), and an empty name beside a clear "" collides like any other
        String sd = SdJwtFixture.disclosure("_sd", "value");
        assertDisclosures(fixture, List.of("claimExists", "illegalName", "rejected"), fixture.issue(fixture.claims().put("_sd",
                new JSONArray().put(SdJwtFixture.digest(sd))), sd), "a disclosure named _sd");
        assertDisclosures(fixture, List.of("claimExists", "rejected"), fixture.issue(fixture.claims().put("", "clear")
                .put("_sd", new JSONArray().put(SdJwtFixture.digest(empty))), empty), "an empty name beside a clear one");
    }

    /**
     * Review round 8, item 10: {@code Options} attributed {@code vc+sd-jwt} to SD-JWT VC draft -13, whose 3.2.1 says the
     * typ "MUST use dc+sd-jwt" and RECOMMENDS accepting {@code vc+sd-jwt}, the typ the draft "used ... from its inception
     * in July 2023 until November 2024", for a transitional period. {@code vc+sd-jwt} is the typ of this project's
     * OpenID4VCI draft-13 compatibility surface; the message says so.
     */
    @Test
    void theTypMessageNamesTheOpenId4VciDraft13Surface() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        VerificationReport report = verify(fixture, fixture.credential(header -> header.put("typ", "vc+sd-jwt"), null),
                Optional.of(fixture.ca), Options.strict());
        assertProblem(report, IndependentSdJwtVerifier.CHECK_TYP, "wrong", "OpenID4VCI draft-13 surface",
                "the surface is the OpenID4VCI draft, not SD-JWT VC -13");
        assertProblem(verify(fixture, SdJwtFixture.withHeader(fixture.credential(), header -> header.remove("typ")),
                Optional.of(fixture.ca), Options.strict()), IndependentSdJwtVerifier.CHECK_TYP, "missing",
                "SD-JWT VC -28 2.2.1", "the typ rule is cited");
    }

    /**
     * Review round 8, Opus nits (a) and (b). (a) {@code did:key:#} beside the holder's {@code cnf.jwk} was only the
     * declarable {@code didKeyUnresolvable}: an empty identifier made {@code #} its "own" fragment. A fragment names the
     * key only when the identifier is not empty, so it is {@code keysDisagree} too. (b) The multicodec varint decoder read
     * non-minimal encodings: {@code 0xed 0x81 0x00} is 0xed. The multiformats unsigned-varint specification: "Leading
     * zeros must be trimmed when encoding and must be rejected when decoding", so it is {@code didKeyUnresolvable}.
     * (c) A coordinate y &ge; p in an uncompressed point is refused by the same comparison as x (round 7); a test for y
     * alone would need a point whose reduced y is on the curve, which the curve's parameters make impractical to build
     * without solving for it, so none is added.
     */
    @Test
    void anEmptyDidKeyIdentifierHasNoOwnFragmentAndAVarintIsMinimal() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        assertEquals(List.of("didKeyUnresolvable", "keysDisagree"), cnfCodes(fixture, holderCnf(fixture)
                .put("kid", "did:key:#")));
        assertEquals(List.of("didKeyUnresolvable"), cnfCodes(fixture, holderCnf(fixture).put("kid", "did:key:")),
                "the bare, empty DID names nothing beyond itself");
        KeyPair ed = java.security.KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        JSONObject edCnf = new JSONObject().put("jwk", jwkJson(okp(ed)));
        String minimal = "did:key:z" + base58(concat(new byte[] {(byte) 0xed, 0x01}, raw(ed)));
        assertEquals(List.of(), cnfCodes(fixture, okp(ed), new JSONObject(edCnf.toString()).put("kid", minimal)));
        for (byte[] varint : List.of(new byte[] {(byte) 0xed, (byte) 0x81, 0x00}, new byte[] {(byte) 0xed, (byte) 0x81,
                (byte) 0x80, 0x00})) {
            String kid = "did:key:z" + base58(concat(varint, raw(ed)));
            VerificationReport report = verifier.verify(fixture.credential(null, body -> body.put("cnf",
                    new JSONObject(edCnf.toString()).put("kid", kid))), okp(ed), Optional.of(fixture.ca), Optional.empty(),
                    at, Options.strict());
            assertEquals(List.of("didKeyUnresolvable"), report.check(IndependentSdJwtVerifier.CHECK_CNF).codes(),
                    kid + ": " + report);
            assertProblem(report, IndependentSdJwtVerifier.CHECK_CNF, "didKeyUnresolvable", "minimally",
                    "the varint rule is named");
        }
        // a P-256 key: 0x1200 is 0x80 0x24; 0x80 0xa4 0x00 is the same number, not minimally
        String p256 = didKeyP256(fixture.holder.toECPublicKey());
        byte[] point = java.util.Arrays.copyOfRange(Base58Codec.decode(p256.substring("did:key:z".length())), 2, 35);
        assertEquals(List.of("didKeyUnresolvable"), cnfCodes(fixture, holderCnf(fixture).put("kid",
                "did:key:z" + base58(concat(new byte[] {(byte) 0x80, (byte) 0xa4, 0x00}, point)))));
        // the unsigned-varint ceiling: at most nine bytes (63 bits)
        assertEquals(List.of("didKeyUnresolvable"), cnfCodes(fixture, holderCnf(fixture).put("kid", "did:key:z"
                + base58(concat(new byte[] {(byte) 0x80, (byte) 0x80, (byte) 0x80, (byte) 0x80, (byte) 0x80, (byte) 0x80,
                (byte) 0x80, (byte) 0x80, (byte) 0x80, 0x01}, point)))));
    }

    /** The test's own base58btc decoder, so the verifier's is not checked against itself. */
    static final class Base58Codec {

        static byte[] decode(String text) {
            String alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
            java.math.BigInteger value = java.math.BigInteger.ZERO;
            for (char c : text.toCharArray()) {
                value = value.multiply(java.math.BigInteger.valueOf(58)).add(java.math.BigInteger.valueOf(alphabet.indexOf(c)));
            }
            byte[] magnitude = value.toByteArray();
            return magnitude[0] == 0 ? java.util.Arrays.copyOfRange(magnitude, 1, magnitude.length) : magnitude;
        }
    }

    // ---- review round 9 ------------------------------------------------------------------------------------------

    /**
     * Review round 9, finding 1 (GPT-6.1 Sol major, Opus minor) and nit 10 (Opus). The status uri was read by
     * {@code java.net.URI} (RFC 2396) plus a fallback for the host, so {@code https://example.org:abc/list},
     * {@code https://e.org:443:80/l}, {@code https://a:b:c/list}, {@code https://a@b@host/list} and
     * {@code https://host/list?x=[a]} passed, and the IPvFuture literal {@code https://[v1.fe]/list}, which RFC 3986 3.2.2
     * allows, was refused; a uri that is no string ({@code 5}) was {@code uriMissing}. Token Status List -21 6.2: "The uri
     * (URI) claim MUST specify a String value ... The value of uri MUST be a URI conforming to [RFC3986]". The uri is now
     * held to RFC 3986 Appendix A's {@code URI} rule, written from the ABNF: scheme, authority (userinfo, host as
     * IP-literal, IPv4address or reg-name, port), path, query and fragment, every percent-encoding two hex digits.
     */
    @Test
    void aStatusUriIsHeldToTheRfc3986Grammar() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        Map<Object, List<String>> uris = new LinkedHashMap<>();
        for (String invalid : List.of(
                "https://example.org:abc/list", // port = *DIGIT (3.2.3)
                "https://e.org:443:80/l",
                "https://a:b:c/list",
                "https://a@b@host/list", // userinfo and host exclude "@" (3.2.1, 3.2.2)
                "https://host/list?x=[a]", // "[" and "]" are gen-delims, not pchar (3.4)
                "https://host/list#a#b", // fragment = *( pchar / "/" / "?" ) (3.5)
                "https://host/l[ist", // path (3.3)
                "https://host/l%4", "https://ho%zzst/list", "https://us%g0er@host/list", // pct-encoded (2.1)
                "https://ho st/list", "https://host/list\\x", "https://hos\u00e9t/list", // ASCII only (2)
                "https://[v.fe]/list", "https://[vg.fe]/list", "https://[v1.]/list", "https://[v1.f]e]/list", // IPvFuture
                "https://[1::2::3]/list", "https://[1:2:3:4:5:6:7:8:9]/list", "https://[1:2:3:4:5:6:7]/list",
                "https://[12345::1]/list", "https://[::1.2.3.256]/list", "https://[::01.2.3.4]/list",
                "https://[1.2.3.4::]/list", "https://[::1:]/list", "https://[:1::2]/list", "https://[1:::2]/list",
                "https://[::1]x/list", "https://[::1/list", "https://[]/list", // IP-literal (3.2.2)
                "1https://host/list", "ht_tp://host/list", ":host/list", // scheme (3.1)
                "https://u:p@host:44a/list", "https://host/l%4g", "https://host/l%A\uFF21", "https://host/l%\uFF21A",
                // HEXDIG is ASCII (RFC 5234 B.1); "::" stands for at least one zero piece; ls32 comes last
                "https://[1:2:3:4:5:6:7::8]/list", "https://[::1.2.3.4:1]/list",
                "//host/list", "/status/list")) { // a relative reference is no URI (4.1, 4.2)
            uris.put(invalid, List.of("sdjwt.status:uriInvalid"));
        }
        for (String valid : List.of("https://[v1.fe]/list", "https://[V1F.a:b!~]/list", "https://[::ffff:192.0.2.1]/list",
                "https://[2001:db8::]/list", "https://[::]/list", "https://[1:2:3:4:5:6:7:8]/list",
                "https://[1:2:3:4:5:6:1.2.3.4]/list", "https://[1::2:3:4:5:6:7]/list", "https://[FFFF::abcd]/list",
                "https://host:/list", "https://%65xample.org/list", "https://host?x", "https://host",
                "https://host/a?b=c/d?e#f/g?h",
                "https://host/l#", "https://999.1.1.1/list", "https://192.0.2.1:443/list",
                "https://host/!$&'()*+,;=:@-._~%2F", "HTTPS://Host/List")) {
            uris.put(valid, List.of());
        }
        // review round 10: valid RFC 3986 userinfo (3.2.1), refused in an http(s) uri by RFC 9110 4.2.4's SHOULD
        uris.put("https://user@host:8443/list", List.of("sdjwt.status:uriUserinfo"));
        uris.put("https://u%40:p;=@host/list", List.of("sdjwt.status:uriUserinfo"));
        uris.put("http://[v1.fe]/list", List.of("sdjwt.status:uriNotHttps"));
        uris.put("a+b-c.d:opaque/path?q#f", List.of("sdjwt.status:uriNotHttps")); // path-rootless (3.3)
        uris.put("urn:/x", List.of("sdjwt.status:uriNotHttps")); // path-absolute
        uris.put("urn:", List.of("sdjwt.status:uriNotHttps")); // path-empty
        uris.put("file:///status/list", List.of("sdjwt.status:uriNotHttps")); // an empty reg-name outside http(s)
        uris.put("https:///list", List.of("sdjwt.status:uriInvalid")); // RFC 9110 4.2.2: no empty https host
        uris.put("http://u@/list", List.of("sdjwt.status:uriInvalid"));
        uris.put(5, List.of("sdjwt.status:uriInvalid"));
        uris.put(true, List.of("sdjwt.status:uriInvalid"));
        uris.put(JSONObject.NULL, List.of("sdjwt.status:uriInvalid"));
        uris.put(new JSONArray().put("https://issuer.example.org/status/1"), List.of("sdjwt.status:uriInvalid"));
        for (Map.Entry<Object, List<String>> entry : uris.entrySet()) {
            VerificationReport report = verify(fixture, fixture.credential(null, body -> body.put("status",
                    new JSONObject().put("status_list", new JSONObject().put("idx", 3).put("uri", entry.getKey())))),
                    Optional.of(fixture.ca), Options.strict());
            assertEquals(entry.getValue(), failures(report), "uri " + entry.getKey() + ": " + report);
        }
        VerificationReport port = verify(fixture, fixture.credential(null, body -> body.put("status",
                statusList(3, "https://example.org:abc/list"))), Optional.of(fixture.ca), Options.strict());
        assertProblem(port, IndependentSdJwtVerifier.CHECK_STATUS, "uriInvalid", "port = *DIGIT", "the ABNF rule is named");
        VerificationReport number = verify(fixture, fixture.credential(null, body -> body.put("status",
                new JSONObject().put("status_list", new JSONObject().put("idx", 3).put("uri", 5)))), Optional.of(fixture.ca),
                Options.strict());
        assertProblem(number, IndependentSdJwtVerifier.CHECK_STATUS, "uriInvalid", "MUST specify a String value",
                "a uri that is no string is named as such, not as missing");
        VerificationReport missing = verify(fixture, fixture.credential(null, body -> body.put("status",
                new JSONObject().put("status_list", new JSONObject().put("idx", 3)))), Optional.of(fixture.ca),
                Options.strict());
        assertEquals(List.of("sdjwt.status:uriMissing"), failures(missing), "an absent uri is still uriMissing");
    }

    /**
     * Review round 9: the strict RFC 8259 reader a disclosure's bytes go through, branch by branch: RFC 8259 2's
     * {@code JSON-text = ws value ws} and nothing else (no unquoted token, single quote, trailing comma, leading zero,
     * comment, NaN or other whitespace), with nesting limited to 512 levels (RFC 8259 9).
     */
    @Test
    void theRfc8259ReaderTakesTheGrammarAndNothingElse() {
        for (String valid : List.of("[]", "{}", "0", "-0", "\"x\"", "true", "false", "null", " \t\n\r[ ] \r\n\t ",
                "[1, -0, 0.5, 10, 1e5, 1E-5, -1.5e+3, true, false, null]", "{\"a\" : [ {} , [] ] , \"b\":{\"c\":null}}",
                "[\"a\\\"\\\\\\/\\b\\f\\n\\r\\t\\u00e9\\uD83D\\uDE00\\uABcd\"]", "\"\u00e9\u0080\"",
                "[".repeat(512) + "]".repeat(512))) {
            assertNull(IndependentSdJwtVerifier.Rfc8259.problem(valid), valid);
        }
        Map<String, String> invalid = new LinkedHashMap<>();
        invalid.put("", "a value");
        invalid.put(" ", "a value");
        invalid.put("[1,]", "a value");
        invalid.put("[,1]", "a value");
        invalid.put("[1 2]", "']'");
        invalid.put("{\"a\"}", "':'");
        invalid.put("{\"a\":1,}", "a member name");
        invalid.put("{a:1}", "a member name");
        invalid.put("{\"a\":1 \"b\":2}", "'}'");
        invalid.put("[01]", "']'");
        invalid.put("[1.]", "a digit after the decimal point");
        invalid.put("[.5]", "a value");
        invalid.put("[1e]", "a digit in the exponent");
        invalid.put("[1e+]", "a digit in the exponent");
        invalid.put("[+1]", "a value");
        invalid.put("[-]", "a value");
        invalid.put("[NaN]", "a value");
        invalid.put("[Infinity]", "a value");
        invalid.put("[tru]", "a value");
        invalid.put("[True]", "a value");
        invalid.put("[nul]", "a value");
        invalid.put("['a']", "a value");
        invalid.put("[abc]", "a value");
        invalid.put("[\"a\\x\"]", "an escape");
        invalid.put("[\"a\\", "an escape");
        invalid.put("[\"\\u12G4\"]", "four hex digits");
        invalid.put("[\"\\u12\"]", "four hex digits");
        // review round 10, nit 8: the text ends inside the escape, at each of its four digits
        invalid.put("\"\\u", "four hex digits");
        invalid.put("[\"\\u12", "four hex digits");
        invalid.put("\"\\u123", "four hex digits");
        invalid.put("\"\\u1234", "the closing quotation mark");
        invalid.put("[\"\\u\uFF11\uFF12\uFF13\uFF14\"]", "four hex digits"); // HEXDIG is ASCII
        invalid.put("[\"a\u0001\"]", "control character");
        invalid.put("[\"a\u001f\"]", "control character");
        invalid.put("[\"abc", "the closing quotation mark");
        invalid.put("[1] [2]", "the end of the text");
        invalid.put("[1]/*c*/", "the end of the text");
        invalid.put("[1,\u000b2]", "a value"); // vertical tab is no ws
        invalid.put("[1,\u00a02]", "a value"); // nor is NO-BREAK SPACE
        invalid.put("[".repeat(513) + "]".repeat(513), "nesting deeper than 512");
        for (Map.Entry<String, String> entry : invalid.entrySet()) {
            String problem = IndependentSdJwtVerifier.Rfc8259.problem(entry.getKey());
            assertNotNull(problem, entry.getKey());
            assertTrue(problem.contains(entry.getValue()), entry.getKey() + ": " + problem);
        }
        // a number org.json never makes from JSON text is no JSON number either
        assertNull(IndependentSdJwtVerifier.jsonNumber(new JSONObject().put("x", new Number() {
            @Override public int intValue() { return 0; }
            @Override public long longValue() { return 0; }
            @Override public float floatValue() { return Float.NaN; }
            @Override public double doubleValue() { return Double.NaN; }
            @Override public String toString() { return "NaN"; }
        }), "x"));
        assertEquals(0, IndependentSdJwtVerifier.jsonNumber(new JSONObject("{\"x\":-0}"), "x").signum());
    }

    /**
     * Review round 9, finding 4 (GPT-6.1 Sol): {@code status_list.idx} was read through {@code double}, so
     * {@code 3.0000000000000001} was the integer 3, {@code -18446744073709551616} wrapped to a non-negative long and
     * {@code -1e-400} became {@code -0.0}. Token Status List -21 6.2: "The idx (index) claim MUST specify a non-negative
     * Integer". JSON has one number type (RFC 8259 6), so the value is read exactly and is an integer when it has a zero
     * fractional part, as JSON Schema 2020-12 6.1.1 reads "integer" ("matches any number with a zero fractional part"):
     * {@code 3e0} and {@code 3.0} are the integer 3 (decision log, review round 9).
     */
    @Test
    void aStatusIdxIsANonNegativeIntegerReadExactly() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        Map<String, List<String>> cases = new LinkedHashMap<>();
        for (String integer : List.of("3", "0", "-0", "3e0", "3E+0", "3.0", "30e-1", "3E2", "18446744073709551616",
                "1e400", /* review round 10, nit 9: beyond BigDecimal's 32-bit scale */ "1e999999999999",
                "1E+999999999999", "0e999999999999", "-0e999999999999", "0e-999999999999", "1.50e1", "1e2147483648")) {
            cases.put(integer, List.of());
        }
        for (String fraction : List.of("3.0000000000000001", "-1e-400", "1.5", "1e-400", "\"3\"", "true", "null",
                "[3]", /* review round 10: org.json read this one as the double 0.0, an integer */ "1e-999999999999",
                "15e-1", "1.5e-999999999999")) {
            cases.put(fraction, List.of("sdjwt.status:idxNotInteger"));
        }
        for (String negative : List.of("-3", "-18446744073709551616", "-3.0", "-1e400", "-1e999999999999")) {
            cases.put(negative, List.of("sdjwt.status:idxNegative"));
        }
        for (Map.Entry<String, List<String>> entry : cases.entrySet()) {
            String payload = fixture.claims().toString();
            payload = payload.substring(0, payload.length() - 1) + ",\"status\":{\"status_list\":{\"idx\":" + entry.getKey()
                    + ",\"uri\":\"https://issuer.example.org/status/1\"}}}";
            String credential = SdJwtFixture.signRaw(payload, fixture.issuerKey, fixture.leaf) + "~";
            VerificationReport report = verify(fixture, credential, Optional.of(fixture.ca), Options.strict());
            assertEquals(entry.getValue(), failures(report), "idx " + entry.getKey() + ": " + report);
        }
    }

    /**
     * Review round 9, finding 2 (GPT-6.1 Sol): a {@code crit} header parameter was ignored, so an issuer JWS or a KB-JWT
     * with {@code "crit":["custom"],"custom":true} verified. RFC 7515 4.1.11: "If any of the listed extension Header
     * Parameters are not understood and supported by the recipient, then the JWS is invalid. Producers MUST NOT include
     * Header Parameter names defined by this specification or [JWA] for use with JWS, duplicate names, or names that do
     * not occur as Header Parameter names within the JOSE Header in the "crit" list. Producers MUST NOT use the empty list
     * "[]" as the "crit" value. Recipients MAY consider the JWS to be invalid if the critical list contains any Header
     * Parameter names defined by this specification or [JWA] for use with JWS or if any other constraints on its use are
     * violated." This verifier understands no extension, so every {@code crit} makes the JWS invalid:
     * {@code sdjwt.signature:crit} and {@code sdjwt.kb:crit}, never declarable.
     */
    @Test
    void aCritHeaderThisVerifierCannotProcessInvalidatesTheJws() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String x5c = SdJwtFixture.certificateBase64(fixture.leaf);
        String payload = b64(fixture.claims().toString());
        Map<String, String> crits = new LinkedHashMap<>();
        crits.put(",\"crit\":[\"custom\"],\"custom\":true", "not understood");
        crits.put(",\"crit\":[\"b64\"],\"b64\":true", "not understood");
        crits.put(",\"crit\":[\"custom\",\"alg\"],\"custom\":true", "defined by RFC 7515");
        crits.put(",\"crit\":[\"alg\"]", "defined by RFC 7515");
        crits.put(",\"crit\":[]", "the empty list");
        crits.put(",\"crit\":[\"custom\",\"custom\"],\"custom\":true", "more than once");
        crits.put(",\"crit\":[\"custom\"]", "absent from the header");
        crits.put(",\"crit\":\"custom\",\"custom\":true", "not an array");
        crits.put(",\"crit\":[5]", "not an array of Header Parameter names");
        crits.put(",\"crit\":null", "not an array");
        for (Map.Entry<String, String> entry : crits.entrySet()) {
            String header = "{\"typ\":\"dc+sd-jwt\",\"alg\":\"ES256\",\"x5c\":[\"" + x5c + "\"]" + entry.getKey() + "}";
            String credential = signSegments(b64(header), payload, fixture.issuerKey.getPrivate()) + "~";
            VerificationReport report = verify(fixture, credential, Optional.of(fixture.ca), Options.strict());
            assertEquals(List.of("sdjwt.signature:crit"), failures(report), entry.getKey() + ": " + report);
            assertProblem(report, CHECK_SIGNATURE, "crit", entry.getValue(), entry.getKey());
            assertProblem(report, CHECK_SIGNATURE, "crit", "RFC 7515 4.1.11", "the clause is named");
        }
        // an extension that is not marked critical may be ignored (RFC 7515 4.2, 4.3)
        String extension = "{\"typ\":\"dc+sd-jwt\",\"alg\":\"ES256\",\"x5c\":[\"" + x5c + "\"],\"custom\":true}";
        assertEquals(List.of(), failures(verify(fixture, signSegments(b64(extension), payload,
                fixture.issuerKey.getPrivate()) + "~", Optional.of(fixture.ca), Options.strict())));
        String credential = fixture.credential();
        for (String crit : crits.keySet()) {
            assertEquals(List.of("crit"), kbCodes(fixture, credential, kb(credential, signSegments(b64(
                    "{\"typ\":\"kb+jwt\",\"alg\":\"ES256\"" + crit + "}"), b64(kbClaims(credential)),
                    fixture.holder.toECPrivateKey())), Options.strict()), "KB-JWT " + crit);
        }
        assertEquals(List.of(), kbCodes(fixture, credential, kb(credential, signSegments(b64(
                "{\"typ\":\"kb+jwt\",\"alg\":\"ES256\",\"custom\":true}"), b64(kbClaims(credential)),
                fixture.holder.toECPrivateKey())), Options.strict()));
        assertTrue(IndependentSdJwtVerifier.NEVER_DECLARABLE.containsAll(List.of("sdjwt.signature:crit", "sdjwt.kb:crit")));
    }

    /**
     * Review round 9, finding 3 (GPT-6.1 Sol): Multipaz 0.102.0 hands a disclosure's salt and claim name over as text
     * whatever their JSON type, so {@code [salt,17,"v"]}, {@code [salt,true,"v"]}, {@code [salt,null,"v"]} and a numeric
     * salt passed. RFC 9901 4.2.1: the salt "MUST be a string", and the claim name "MUST be a string"; 4.2.2 gives an
     * array element "The salt value as described in Section 4.2.1"; 7.1 step 3 rejects an SD-JWT whose Disclosure "is not
     * a JSON array of three elements (salt, claim name, claim value)". The raw decoded bytes are read as UTF-8 RFC 8259
     * JSON by the verifier itself: a salt or name of another type is {@code saltNotString} or {@code nameNotString}, and
     * bytes that are no JSON ({@code ["s","n",abc]}, which Multipaz reads) are {@code notDisclosure}.
     */
    @Test
    void aDisclosureSaltAndClaimNameAreJsonStrings() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String salt = "\"" + SdJwtFixture.salt("typed") + "\"";
        Map<String, List<String>> cases = new LinkedHashMap<>();
        cases.put("[" + salt + ",\"name\",\"v\"]", List.of());
        cases.put("[" + salt + ",17,\"v\"]", List.of("nameNotString"));
        cases.put("[" + salt + ",true,\"v\"]", List.of("nameNotString"));
        cases.put("[" + salt + ",null,\"v\"]", List.of("nameNotString"));
        cases.put("[12345678901234567890123456789,\"name\",\"v\"]", List.of("saltNotString"));
        // Multipaz takes the text "true" as a 4-byte salt, below RFC 9901 9.3's 128 bits
        cases.put("[true,\"name\",\"v\"]", List.of("saltNotString", "weakSalt"));
        cases.put("[ " + salt + " ,\n\"name\" , \"v\" ]", List.of()); // RFC 8259 whitespace
        cases.put("[" + salt + ",\"n\\u0061me\",\"v\"]", List.of()); // an escape is still a string
        cases.put("[" + salt + ",\"name\",v]", List.of("notDisclosure"));
        cases.put("[" + salt + ",name,\"v\"]", List.of("notDisclosure"));
        // kotlinx refuses a trailing comma itself, so Multipaz's SdJwt.verify rejects the disclosures as well
        cases.put("[" + salt + ",\"name\",\"v\",]", List.of("notDisclosure", "rejected"));
        cases.put("[" + salt + ",\"name\",01]", List.of("notDisclosure"));
        cases.put("[" + salt + ",\"name\",'v']", List.of("notDisclosure"));
        cases.put("[" + salt + ",\"name\",\"v\"] x", List.of("notDisclosure", "rejected")); // so is trailing text
        for (Map.Entry<String, List<String>> entry : cases.entrySet()) {
            String disclosure = b64(entry.getKey());
            VerificationReport report = verify(fixture, fixture.issue(fixture.claims().put("_sd", new JSONArray()
                    .put(SdJwtFixture.digest(disclosure))), disclosure), Optional.of(fixture.ca), Options.strict());
            assertEquals(entry.getValue().stream().map(code -> CHECK_DISCLOSURES + ":" + code).toList(),
                    failures(report), entry.getKey() + ": " + report);
        }
        // an array element's salt, and bytes that are no UTF-8
        String element = b64("[12345678901234567890123456789,\"v\"]"); // 29 digits: no weakSalt beside it
        assertDisclosures(fixture, List.of("saltNotString"), fixture.issue(fixture.claims().put("list", new JSONArray()
                .put(new JSONObject().put("...", SdJwtFixture.digest(element)))), element), "an array element's salt");
        String number = b64("[" + salt + ",17]"); // an array element's value can be of any type (4.2.2)
        assertDisclosures(fixture, List.of(), fixture.issue(fixture.claims().put("list", new JSONArray()
                .put(new JSONObject().put("...", SdJwtFixture.digest(number)))), number), "an array element of 17");
        byte[] latin1 = ("[" + salt + ",\"n\u00e4me\",\"v\"]").getBytes(StandardCharsets.ISO_8859_1);
        String notUtf8 = SdJwtFixture.base64Url(latin1);
        VerificationReport report = verify(fixture, fixture.issue(fixture.claims().put("_sd", new JSONArray()
                .put(SdJwtFixture.digest(notUtf8))), notUtf8), Optional.of(fixture.ca), Options.strict());
        assertTrue(failures(report).contains("sdjwt.disclosures:notDisclosure"), report.toString());
        assertProblem(report, CHECK_DISCLOSURES, "notDisclosure", "UTF-8", "the encoding rule is named");
        // the name rules still hold on a disclosure whose bytes are no JSON but which Multipaz reads
        String iss = b64("[" + salt + ",\"iss\",v]");
        assertDisclosures(fixture, List.of("notDisclosable", "notDisclosure"), fixture.issue(new JSONObject()
                .put("vct", SdJwtFixture.VCT).put("cnf", holderCnf(fixture)).put("_sd", new JSONArray()
                        .put(SdJwtFixture.digest(iss))), iss), "an iss disclosure that is no JSON");
    }

    /**
     * Review round 9, finding 5 (GPT-6.1 Sol): padded base64url passed in the issuer JWS, a disclosure (hashed as
     * transmitted) and the KB-JWT. RFC 7515 2: base64url is "Base64 encoding using the URL- and filename-safe character
     * set defined in Section 5 of RFC 4648 [RFC4648], with all trailing '=' characters omitted"; 5.2 steps 2, 6 and 7
     * base64url-decode each part "following the restriction that no line breaks, whitespace, or other additional
     * characters have been used", and "If any of the listed steps fails, then the signature or MAC cannot be validated";
     * RFC 9901 4: "BASE64URL = 1*(ALPHA / DIGIT / "-" / "_")", "JWT = BASE64URL "." BASE64URL "." BASE64URL",
     * "DISCLOSURE = BASE64URL". A padded JWS part is {@code sdjwt.signature:notBase64url} or {@code sdjwt.kb:notBase64url}
     * (the JWS cannot be validated: never declarable); a padded disclosure is {@code sdjwt.compact:notBase64url}.
     */
    @Test
    void everyCompactSegmentIsUnpaddedBase64url() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String x5c = SdJwtFixture.certificateBase64(fixture.leaf);
        String header = paddable("{\"typ\":\"dc+sd-jwt\",\"alg\":\"ES256\",\"x5c\":[\"" + x5c + "\"]}");
        String payload = paddable(fixture.claims().toString());
        java.security.PrivateKey key = fixture.issuerKey.getPrivate();
        assertEquals(List.of(), failures(verify(fixture, signSegments(b64(header), b64(payload), key) + "~",
                Optional.of(fixture.ca), Options.strict())), "the same bytes unpadded");
        Map<String, String> jws = new LinkedHashMap<>();
        jws.put("header", signSegments(padded(b64(header)), b64(payload), key));
        jws.put("payload", signSegments(b64(header), padded(b64(payload)), key));
        jws.put("signature", paddedSignature(signSegments(b64(header), b64(payload), key)));
        for (Map.Entry<String, String> entry : jws.entrySet()) {
            assertTrue(entry.getValue().contains("="), entry.getKey());
            VerificationReport report = verify(fixture, entry.getValue() + "~", Optional.of(fixture.ca), Options.strict());
            assertEquals(List.of("sdjwt.signature:notBase64url"), failures(report), entry.getKey() + ": " + report);
            assertProblem(report, CHECK_SIGNATURE, "notBase64url", "RFC 7515", entry.getKey());
        }
        String disclosure = paddable("[\"" + SdJwtFixture.salt("padded") + "\",\"name\",\"v\"]");
        String paddedDisclosure = padded(b64(disclosure));
        assertTrue(paddedDisclosure.endsWith("="));
        VerificationReport padded = verify(fixture, fixture.issue(fixture.claims().put("_sd", new JSONArray()
                .put(SdJwtFixture.digest(paddedDisclosure))), paddedDisclosure), Optional.of(fixture.ca), Options.strict());
        assertEquals(List.of("sdjwt.compact:notBase64url"), failures(padded), padded.toString());
        assertProblem(padded, IndependentSdJwtVerifier.CHECK_COMPACT, "notBase64url", "DISCLOSURE = BASE64URL",
                "RFC 9901 4's ABNF");
        String credential = fixture.credential();
        String kbHeader = paddable("{\"typ\":\"kb+jwt\",\"alg\":\"ES256\"}");
        String kbClaims = paddable(kbClaims(credential));
        java.security.PrivateKey holderKey = fixture.holder.toECPrivateKey();
        assertEquals(List.of(), kbCodes(fixture, credential, kb(credential, signSegments(b64(kbHeader), b64(kbClaims),
                holderKey)), Options.strict()), "the same KB-JWT unpadded");
        Map<String, String> kbJwts = new LinkedHashMap<>();
        kbJwts.put("header", signSegments(padded(b64(kbHeader)), b64(kbClaims), holderKey));
        kbJwts.put("payload", signSegments(b64(kbHeader), padded(b64(kbClaims)), holderKey));
        kbJwts.put("signature", paddedSignature(signSegments(b64(kbHeader), b64(kbClaims), holderKey)));
        for (Map.Entry<String, String> entry : kbJwts.entrySet()) {
            assertTrue(entry.getValue().contains("="), entry.getKey());
            assertEquals(List.of("notBase64url"), kbCodes(fixture, credential, kb(credential, entry.getValue()),
                    Options.strict()), "KB-JWT " + entry.getKey());
        }
        assertTrue(IndependentSdJwtVerifier.NEVER_DECLARABLE.containsAll(List.of("sdjwt.signature:notBase64url",
                "sdjwt.kb:notBase64url")));
    }

    /**
     * Review round 9, finding 6 (GPT-6.1 Sol): a digest with no disclosure was taken as a decoy whatever it was, so
     * {@code _sd:["not a hash!"]}, {@code _sd:["==="]}, {@code _sd:[""]} and the {@code {"...": x}} equivalents passed.
     * RFC 9901 4.2.3: "The bytes of the digest MUST then be base64url encoded"; 4.2.4.1: "The _sd key MUST refer to an array
     * of strings, each string being a digest of a Disclosure or a decoy digest"; 4.2.5: for a decoy, "The bytes of the
     * digest MUST then be base64url encoded as above. The same digest function as for the Disclosures MUST be used". A
     * digest that is no unpadded base64url of {@code _sd_alg}'s output length is {@code notDigest}.
     */
    @Test
    void everyDigestIsBase64urlOfTheHashLength() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        byte[] random = new byte[64];
        new java.security.SecureRandom().nextBytes(random);
        String decoy256 = SdJwtFixture.base64Url(java.util.Arrays.copyOf(random, 32));
        String decoy384 = SdJwtFixture.base64Url(java.util.Arrays.copyOf(random, 48));
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        // the same 32 bytes with a padding bit set (RFC 4648 3.5): the JDK decodes it, base64url never writes it
        String nonCanonical = decoy256.substring(0, 42) + alphabet.charAt(alphabet.indexOf(decoy256.charAt(42)) | 1);
        for (String bad : List.of("not a hash!", "===", "", decoy256 + "=", decoy256.substring(1), decoy384, decoy256
                + "AA", decoy256.replace(decoy256.charAt(0), '+'), nonCanonical)) {
            assertDisclosures(fixture, List.of("notDigest"), fixture.issue(fixture.claims().put("_sd",
                    new JSONArray().put(bad))), "_sd: " + bad);
            assertDisclosures(fixture, List.of("notDigest"), fixture.issue(fixture.claims().put("list",
                    new JSONArray().put("a").put(new JSONObject().put("...", bad)))), "...: " + bad);
        }
        assertDisclosures(fixture, List.of(), fixture.issue(fixture.claims().put("_sd", new JSONArray().put(decoy256))),
                "a sha-256 decoy");
        assertDisclosures(fixture, List.of("notDigest"), fixture.issue(fixture.claims().put("_sd_alg", "sha-384")
                .put("_sd", new JSONArray().put(decoy256))), "a sha-256 length under sha-384");
        assertDisclosures(fixture, List.of(), fixture.issue(fixture.claims().put("_sd_alg", "sha-384")
                .put("_sd", new JSONArray().put(decoy384))), "a sha-384 decoy");
        assertDisclosures(fixture, List.of(), fixture.issue(fixture.claims().put("_sd_alg", "sha-512")
                .put("_sd", new JSONArray().put(SdJwtFixture.base64Url(random)))), "a sha-512 decoy");
        assertDisclosures(fixture, List.of("notDigest"), fixture.issue(fixture.claims().put("_sd_alg", "sha-512")
                .put("_sd", new JSONArray().put(decoy384))), "a sha-384 length under sha-512");
        // a malformed digest inside a disclosed value, and one under a clear claim (notDisclosable as before)
        String nested = SdJwtFixture.disclosure("address", new JSONObject().put("_sd", new JSONArray().put("===")));
        assertDisclosures(fixture, List.of("notDigest"), fixture.issue(fixture.claims().put("_sd", new JSONArray()
                .put(SdJwtFixture.digest(nested))), nested), "inside a disclosed value");
        VerificationReport report = verify(fixture, fixture.issue(fixture.claims().put("_sd", new JSONArray()
                .put("not a hash!"))), Optional.of(fixture.ca), Options.strict());
        assertProblem(report, CHECK_DISCLOSURES, "notDigest", "RFC 9901 4.2.3", "the clause is named");
    }

    /**
     * Review round 9, finding 7 (GPT-6.1 Sol): two disclosures with the same salt passed. RFC 9901 4.2.1: "The salt value
     * MUST be unique for each claim that is to be selectively disclosed"; 4.2.2 takes "The salt value as described in
     * Section 4.2.1" for an array element; 9.3: "A new salt MUST be chosen for each claim independently of other salts",
     * and "The Issuer MUST ensure that a new salt value is chosen for each claim, including when the same claim name occurs
     * at different places in the structure of the SD-JWT". A MUST, so a salt a second disclosure carries is
     * {@code saltReused}, declarable like Multipaz's 9.3 length finding ({@code weakSalt}); one disclosure sent twice
     * stays {@code duplicateDisclosure} alone.
     */
    @Test
    void aSaltIsUniqueToItsDisclosure() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String salt = SdJwtFixture.salt("shared");
        String first = b64(new JSONArray().put(salt).put("a").put("1").toString());
        String second = b64(new JSONArray().put(salt).put("b").put("2").toString());
        String element = b64(new JSONArray().put(salt).put("x").toString());
        VerificationReport report = verify(fixture, fixture.issue(fixture.claims().put("_sd", new JSONArray()
                .put(SdJwtFixture.digest(first)).put(SdJwtFixture.digest(second))), first, second), Optional.of(fixture.ca),
                Options.strict());
        assertEquals(List.of("sdjwt.disclosures:saltReused"), failures(report), report.toString());
        assertProblem(report, CHECK_DISCLOSURES, "saltReused", "MUST be unique", "RFC 9901 4.2.1 is quoted");
        assertDisclosures(fixture, List.of("saltReused"), fixture.issue(fixture.claims().put("_sd", new JSONArray()
                .put(SdJwtFixture.digest(first))).put("list", new JSONArray().put(new JSONObject().put("...",
                SdJwtFixture.digest(element)))), first, element), "an object property and an array element");
        String sameName = b64(new JSONArray().put(salt).put("a").put("2").toString());
        String nested = SdJwtFixture.disclosure("nested", new JSONObject().put("_sd", new JSONArray()
                .put(SdJwtFixture.digest(sameName))));
        assertDisclosures(fixture, List.of("saltReused"), fixture.issue(fixture.claims().put("_sd", new JSONArray()
                .put(SdJwtFixture.digest(first)).put(SdJwtFixture.digest(nested))), first, nested, sameName),
                "the same claim name at another place (9.3)");
        assertDisclosures(fixture, List.of("duplicateDisclosure"), fixture.issue(fixture.claims().put("_sd",
                new JSONArray().put(SdJwtFixture.digest(first))), first, first), "one disclosure sent twice");
        assertDisclosures(fixture, List.of(), fixture.issue(fixture.claims().put("_sd", new JSONArray()
                .put(SdJwtFixture.digest(first)).put(SdJwtFixture.digest(SdJwtFixture.disclosure("b", "2")))), first,
                SdJwtFixture.disclosure("b", "2")), "two salts");
    }

    /**
     * Review round 9, finding 8 (GPT-6.1 Sol): the KB-JWT window's lower bound was {@code at - maxAge} floored to the
     * second, so with a 5-minute window an {@code iat} 300.8 s before a fractional verification time passed. RFC 9901 7.3
     * leaves the window to the verifier; it is compared exactly, in this verifier's own check and in the callback Multipaz
     * {@code SdJwtKb.verify} is given. Nit 9 (Opus): the nanoseconds of {@code seconds(at)} were dropped by no test; an
     * {@code exp} within the verification time's second now is.
     */
    @Test
    void theKbJwtWindowAndTheVerificationTimeAreExact() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String credential = fixture.credential();
        Instant fractional = at.plusMillis(900);
        long now = at.getEpochSecond();
        Map<String, List<String>> iats = new LinkedHashMap<>();
        iats.put(String.valueOf(now - 300), List.of("iatTooOld", "multipaz")); // 300.9 s before T + 0.9
        iats.put((now - 300) + ".1", List.of("iatTooOld")); // 300.8 s before
        iats.put((now - 300) + ".9", List.of()); // exactly 300 s before
        iats.put(String.valueOf(now - 299), List.of()); // 299.9 s before
        iats.put((now + 60) + ".9", List.of()); // exactly the 60 s skew ahead
        iats.put(String.valueOf(now + 61), List.of("iatFuture", "multipaz"));
        for (Map.Entry<String, List<String>> entry : iats.entrySet()) {
            List<String> codes = verifier.verify(credential, fixture.holder, Optional.of(fixture.ca), Optional.of(
                    rawPresentation(fixture, credential, entry.getKey())), fractional, Options.strict())
                    .check(CHECK_KB).codes().stream().sorted().toList();
            assertEquals(entry.getValue(), codes, "a KB-JWT iat of " + entry.getKey() + " at " + fractional);
        }
        // a window with a fraction of a second: 299.5 s
        Options window = Options.strict().withKbMaxAge(java.time.Duration.ofMillis(299_500));
        Map<String, List<String>> bounds = new LinkedHashMap<>();
        bounds.put(String.valueOf(now - 300), List.of("iatTooOld", "multipaz")); // 300 s before T
        bounds.put((now - 300) + ".4", List.of("iatTooOld")); // 299.6 s before
        bounds.put((now - 300) + ".5", List.of()); // exactly 299.5 s before
        bounds.put((now - 300) + ".6", List.of()); // 299.4 s before
        for (Map.Entry<String, List<String>> entry : bounds.entrySet()) {
            List<String> codes = verifier.verify(credential, fixture.holder, Optional.of(fixture.ca), Optional.of(
                    rawPresentation(fixture, credential, entry.getKey())), at, window)
                    .check(CHECK_KB).codes().stream().sorted().toList();
            assertEquals(entry.getValue(), codes, "a KB-JWT iat of " + entry.getKey() + " at " + at + ", 299.5 s");
        }
        // nit 9: exp within the verification time's second, before and after it
        Instant half = at.plusMillis(500);
        for (Map.Entry<String, List<String>> entry : Map.of(now + ".25", List.of("sdjwt.validity:expired"), now + ".75",
                List.<String>of()).entrySet()) {
            String payload = fixture.claims().toString();
            payload = payload.substring(0, payload.length() - 1) + ",\"exp\":" + entry.getKey() + "}";
            String expiring = SdJwtFixture.signRaw(payload, fixture.issuerKey, fixture.leaf) + "~";
            VerificationReport report = verifier.verify(expiring, fixture.holder, Optional.of(fixture.ca),
                    Optional.of(SdJwtFixture.present(expiring, fixture.holder, half, null, null)), half, Options.strict());
            assertEquals(entry.getValue().stream().map(code -> code.substring(code.indexOf(':') + 1)).toList(),
                    report.check(IndependentSdJwtVerifier.CHECK_VALIDITY).codes(), "exp " + entry.getKey() + " at " + half
                            + ": " + report);
            if (!entry.getValue().isEmpty()) {
                assertProblem(report, IndependentSdJwtVerifier.CHECK_VALIDITY, "expired",
                        "is not after the verification time", "the verifier's own reading, not only Multipaz's");
            }
        }
    }

    /**
     * Review round 9, nit 11 (Opus): the provisional RSA key's length is the topmost certificate's signatureValue length,
     * which nothing has authenticated yet. On {@code 27709453} a 2048-byte signatureValue had the JDK make a 16384-bit
     * key (about two minutes), and the check then passed on the provisional copy. Above 8192 bits no provisional key is
     * made and the check fails at once with {@code error}, never a pass (a third known difference from the anchored run,
     * stricter like the other two).
     */
    @Test
    void anOversizedRsaSignatureMakesNoProvisionalKey() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        KeyPair rootKey = keyPair("RSA");
        KeyPair topKey = SdJwtFixture.keyPair();
        X509Certificate top = familyIntermediate(topKey, rootKey, "SHA256withRSA", false);
        KeyPair leafKey = SdJwtFixture.keyPair();
        X509Certificate below = chainLeaf(leafKey, topKey, "CN=Fixture Intermediate");
        for (int bytes : List.of(1025, 2048, 70_000)) {
            X509Certificate oversized = withSignature(top, new byte[bytes]);
            String header = new JSONObject().put("typ", "dc+sd-jwt").put("alg", "ES256").put("x5c", new JSONArray()
                    .put(SdJwtFixture.certificateBase64(below)).put(SdJwtFixture.certificateBase64(oversized))).toString();
            // signed by the JDK: Nimbus refuses a header over 20,000 characters
            String credential = signSegments(b64(header), b64(fixture.claims().toString()), leafKey.getPrivate()) + "~";
            long started = System.nanoTime();
            VerificationReport report = verifier.verify(credential, fixture.holder, Optional.empty(), Optional.of(
                    SdJwtFixture.present(credential, fixture.holder, at, null, null)), at, Options.strict());
            assertTrue(System.nanoTime() - started < java.util.concurrent.TimeUnit.SECONDS.toNanos(20),
                    "no key of " + bytes * 8 + " bits is generated");
            assertEquals(List.of("x5c.anchor:error"), failures(report), report.toString());
            assertProblem(report, IndependentSdJwtVerifier.CHECK_ANCHOR, "error", "8192-bit cap", "the cap is named");
        }
        // review round 10, nit 7: the cap's boundary, exactly, read without making a key
        assertEquals(8192, IndependentSdJwtVerifier.Doc.provisionalRsaBits(withSignature(top, new byte[1024])));
        assertEquals(2048, IndependentSdJwtVerifier.Doc.provisionalRsaBits(withSignature(top, new byte[256])));
        X509Certificate above = withSignature(top, new byte[1025]);
        IllegalStateException refused = assertThrows(IllegalStateException.class,
                () -> IndependentSdJwtVerifier.Doc.provisionalRsaBits(above));
        assertTrue(refused.getMessage().contains("its 8200-bit RSA signatureValue is above the 8192-bit cap"),
                refused.getMessage());
    }

    // ---- review round 10 -----------------------------------------------------------------------------------------

    /** A JSON text's bytes, malformed or not, to splice into a JWS part. */
    record Form(String label, byte[] bytes, String reason) {
        Form(String label, String text, String reason) {
            this(label, text.getBytes(StandardCharsets.UTF_8), reason);
        }
    }

    /** {@code json}, an object, with {@code member} spliced in just before its closing brace. */
    static byte[] splice(String json, byte[] member) {
        return concat(json.substring(0, json.length() - 1).getBytes(StandardCharsets.UTF_8), member,
                "}".getBytes(StandardCharsets.UTF_8));
    }

    /** What makes a JWS part's bytes no JSON object, each spliced in as an extra member, with the reason reported. */
    static List<Form> lenientMembers() {
        byte[] utf8 = ",\"foo\":\"a".getBytes(StandardCharsets.UTF_8);
        byte[] end = "b\"".getBytes(StandardCharsets.UTF_8);
        return List.of(new Form("an unquoted token", ",\"foo\":bar", "no RFC 8259 JSON object"),
                new Form("single quotes", ",'foo':'bar'", "no RFC 8259 JSON object"),
                new Form("a leading zero", ",\"foo\":01", "no RFC 8259 JSON object"),
                new Form("a trailing comma", ",\"foo\":1,", "no RFC 8259 JSON object"),
                new Form("a comment", ",\"foo\":1/*c*/", "no RFC 8259 JSON object"),
                new Form("a repeated member name", ",\"foo\":1,\"foo\":1", "is already a member of its object"),
                new Form("a 0xFF byte", concat(utf8, new byte[] {(byte) 0xFF}, end), "no UTF-8 byte sequence"),
                new Form("an overlong '/'", concat(utf8, new byte[] {(byte) 0xC0, (byte) 0xAF}, end),
                        "no UTF-8 byte sequence"),
                new Form("a UTF-8-encoded surrogate", concat(utf8, new byte[] {(byte) 0xED, (byte) 0xA0, (byte) 0x80}, end),
                        "no UTF-8 byte sequence"),
                new Form("a truncated sequence", concat(utf8, new byte[] {(byte) 0xE2, (byte) 0x82}, end),
                        "no UTF-8 byte sequence"));
    }

    /** Whole JWS parts that are a JSON value but not an object. */
    static List<Form> notObjects() {
        return List.of(new Form("an array", "[]", "are a JSON array, not an object"),
                new Form("a string", "\"x\"", "are a JSON string, not an object"),
                new Form("a boolean", "true", "are a JSON boolean, not an object"),
                new Form("null", "null", "are a JSON null, not an object"),
                new Form("a number", "5", "are a JSON number, not an object"));
    }

    /** Every check of a report stopped at {@code sdjwt.signature} with {@code codes}. */
    static List<String> stoppedAtTheSignature(String... codes) {
        List<String> stopped = new ArrayList<>();
        for (String name : IndependentSdJwtVerifier.CHECKS) {
            if (name.equals(CHECK_SIGNATURE)) {
                for (String code : codes) {
                    stopped.add(name + ":" + code);
                }
            } else {
                stopped.add(name + ":" + IndependentSdJwtVerifier.NOT_RUN);
            }
        }
        return stopped.stream().sorted().toList();
    }

    /**
     * Review round 10, finding 1 (major), the owner's decision of 2026-12-07 ("spec compliance is important"): the
     * issuer JWS's and the KB-JWT's header and payload were read by org.json, which decodes UTF-8 with replacement and
     * takes an unquoted token or a leading zero as a string, so on {@code 16fb6d89} {@code "foo":bar}, {@code "foo":01}
     * and a 0xFF byte passed in all four with no problem. RFC 7515 5.2 step 3: "Verify that the resulting octet sequence
     * is a UTF-8-encoded representation of a completely valid JSON object conforming to RFC 7159 [RFC7159]"; RFC 7519
     * 7.2 step 10 says the same of the claims set. Each part is read by the verifier's own strict reader before anything
     * else reads it: an issuer part that is no JSON object stops every check at {@code sdjwt.signature:notJson} (RFC
     * 9901 7.1: "processing MUST be aborted"), a KB-JWT part fails {@code sdjwt.kb:notJson}; neither is declarable.
     */
    @Test
    void everyJwsHeaderAndPayloadIsAStrictUtf8JsonObject() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String x5c = SdJwtFixture.certificateBase64(fixture.leaf);
        String header = "{\"typ\":\"dc+sd-jwt\",\"alg\":\"ES256\",\"x5c\":[\"" + x5c + "\"]}";
        String payload = fixture.claims().toString();
        java.security.PrivateKey issuer = fixture.issuerKey.getPrivate();
        String credential = fixture.credential();
        java.security.PrivateKey holder = fixture.holder.toECPrivateKey();
        String kbHeader = "{\"typ\":\"kb+jwt\",\"alg\":\"ES256\"}";
        String kbClaims = kbClaims(credential);
        Map<String, Form> parts = new LinkedHashMap<>();
        for (Form form : lenientMembers()) {
            parts.put("header, " + form.label(), new Form("header", splice(header, form.bytes()), form.reason()));
            parts.put("payload, " + form.label(), new Form("payload", splice(payload, form.bytes()), form.reason()));
            parts.put("KB header, " + form.label(), new Form("KB header", splice(kbHeader, form.bytes()), form.reason()));
            parts.put("KB payload, " + form.label(), new Form("KB payload", splice(kbClaims, form.bytes()), form.reason()));
        }
        for (Form form : notObjects()) {
            for (String part : List.of("header", "payload", "KB header", "KB payload")) {
                parts.put(part + ", " + form.label(), new Form(part, form.bytes(), form.reason()));
            }
        }
        for (Map.Entry<String, Form> entry : parts.entrySet()) {
            Form part = entry.getValue();
            String encoded = SdJwtFixture.base64Url(part.bytes());
            switch (part.label()) {
                case "header", "payload" -> {
                    boolean isHeader = part.label().equals("header");
                    String signed = signSegments(isHeader ? encoded : b64(header), isHeader ? b64(payload) : encoded,
                            issuer) + "~";
                    VerificationReport report = verifier.verify(signed, fixture.holder, Optional.of(fixture.ca),
                            Optional.of(kb(signed, signSegments(b64(kbHeader), b64(kbClaims(signed)), holder))), at,
                            Options.strict());
                    assertEquals(stoppedAtTheSignature("notJson"), failures(report), entry.getKey() + ": " + report);
                    assertProblem(report, CHECK_SIGNATURE, "notJson", "the issuer JWS " + part.label() + "'s bytes ",
                            entry.getKey());
                    assertProblem(report, CHECK_SIGNATURE, "notJson", part.reason(), entry.getKey());
                    assertProblem(report, CHECK_SIGNATURE, "notJson", isHeader ? "RFC 7515 5.2 step 3"
                            : "RFC 7519 7.2 step 10", "the clause is quoted: " + entry.getKey());
                    assertProblem(report, CHECK_KB, IndependentSdJwtVerifier.NOT_RUN, "processing MUST be aborted",
                            "nothing else reads it: " + entry.getKey());
                }
                default -> {
                    boolean isHeader = part.label().equals("KB header");
                    String kbJwt = signSegments(isHeader ? encoded : b64(kbHeader), isHeader ? b64(kbClaims) : encoded,
                            holder);
                    VerificationReport report = verifier.verify(credential, fixture.holder, Optional.of(fixture.ca),
                            Optional.of(kb(credential, kbJwt)), at, Options.strict());
                    assertEquals(List.of("sdjwt.kb:notJson"), failures(report), entry.getKey() + ": " + report);
                    assertProblem(report, CHECK_KB, "notJson", "the KB-JWT " + (isHeader ? "header" : "payload")
                            + "'s bytes ", entry.getKey());
                    assertProblem(report, CHECK_KB, "notJson", part.reason(), entry.getKey());
                    assertProblem(report, CHECK_KB, "notJson", isHeader ? "RFC 7515 5.2 step 3" : "RFC 7519 7.2 step 10",
                            "the clause is quoted: " + entry.getKey());
                }
            }
        }
        // both issuer parts at once: one problem naming both; beside a padded part, both codes
        byte[] ff = lenientMembers().get(6).bytes();
        VerificationReport both = verifier.verify(signSegments(SdJwtFixture.base64Url(splice(header, ff)),
                SdJwtFixture.base64Url(splice(payload, ",\"foo\":bar".getBytes(StandardCharsets.UTF_8))), issuer) + "~",
                fixture.holder, Optional.of(fixture.ca), Optional.empty(), at, Options.strict());
        assertEquals(stoppedAtTheSignature("notJson"), failures(both), both.toString());
        assertProblem(both, CHECK_SIGNATURE, "notJson", "the issuer JWS header's bytes are no UTF-8 byte sequence", "1");
        assertProblem(both, CHECK_SIGNATURE, "notJson", "; the issuer JWS payload's bytes are no RFC 8259 JSON object",
                "2");
        VerificationReport padded = verifier.verify(signSegments(padded(b64(paddable(header))), SdJwtFixture.base64Url(
                splice(payload, ff)), issuer) + "~", fixture.holder, Optional.of(fixture.ca), Optional.empty(), at,
                Options.strict());
        assertEquals(stoppedAtTheSignature("notBase64url", "notJson"), failures(padded), padded.toString());
        assertEquals(List.of("notBase64url", "notJson"), kbCodes(fixture, credential, kb(credential, signSegments(
                padded(b64(paddable(kbHeader))), SdJwtFixture.base64Url(splice(kbClaims, ff)), holder)), Options.strict()));
        // strict is not narrow: RFC 8259 whitespace, escapes and non-ASCII UTF-8 are JSON
        String spaced = " {\n\t\"typ\" : \"dc\\u002bsd-jwt\" ,\r\n \"alg\":\"ES256\", \"x5c\":[\"" + x5c + "\"] } ";
        String named = payload.substring(0, payload.length() - 1) + ",\"given_name\":\"Zo\u00eb \\u00e9\\uD83D\\uDE00\"}";
        String strict = signSegments(b64(spaced), b64(named), issuer) + "~";
        assertEquals(List.of(), failures(verify(fixture, strict, Optional.of(fixture.ca), Options.strict())));
        assertEquals(List.of(), kbCodes(fixture, credential, kb(credential, signSegments(b64(" { \"typ\" : \"kb\\u002bjwt\","
                + "\"alg\":\"ES256\"}\n"), b64(kbClaims), holder)), Options.strict()));
        assertTrue(IndependentSdJwtVerifier.NEVER_DECLARABLE.containsAll(List.of("sdjwt.signature:notJson",
                "sdjwt.kb:notJson")));
    }

    /**
     * Review round 10, finding 2 (major): an {@code aud} in the issuer payload was ignored, so on {@code 16fb6d89} a
     * credential for {@code https://another-verifier.example}, or with {@code "aud":17}, passed. RFC 7519 4.1.3: "If the
     * principal processing the claim does not identify itself with a value in the "aud" claim when this claim is
     * present, then the JWT MUST be rejected"; RFC 9901 7.1 step 6 checks "nbf, exp, and aud in the processed payload, if
     * present". The verifier identifies itself by the audience it asked its presentation for (RFC 9901 4.3), compared as
     * a case-sensitive string; a value that is no StringOrURI or array of them is {@code audInvalid} (declarable), and a
     * verifier not among the values is {@code audMismatch} (never declarable). SD-JWT VC -28 2.2.2.3 permits {@code aud}.
     */
    @Test
    void anIssuerAudMustNameThisVerifier() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String payload = fixture.claims().toString();
        String me = "\"" + SdJwtFixture.AUDIENCE + "\"";
        List<String> mismatch = List.of("sdjwt.validity:audMismatch");
        List<String> invalid = List.of("sdjwt.validity:audInvalid");
        List<String> neither = List.of("sdjwt.validity:audInvalid", "sdjwt.validity:audMismatch");
        Map<String, List<String>> cases = new LinkedHashMap<>();
        cases.put(me, List.of());
        cases.put("[" + me + "]", List.of());
        cases.put("[\"https://another-verifier.example\"," + me + "]", List.of());
        cases.put("[\"verifier\"," + me + "]", List.of()); // a StringOrURI without ':' may be any string
        cases.put("\"https://another-verifier.example\"", mismatch);
        cases.put("\"https://Verifier.example.org\"", mismatch); // case-sensitive (RFC 7519 2)
        cases.put("\"https://verifier.example.org/\"", mismatch); // with no canonicalization
        cases.put("\"verifier\"", mismatch);
        cases.put("[]", mismatch);
        cases.put("[\"https://another-verifier.example\"]", mismatch);
        cases.put("17", neither);
        cases.put("null", neither);
        cases.put("true", neither);
        cases.put("{\"aud\":" + me + "}", neither);
        cases.put("\"a:b c\"", neither); // it holds ':', so it MUST be a URI (RFC 7519 2), and a space is none
        cases.put("[" + me + ",17]", invalid);
        cases.put("[" + me + ",null]", invalid);
        cases.put("[" + me + ",[" + me + "]]", invalid);
        cases.put("[" + me + ",\"a:b c\"]", invalid);
        for (Map.Entry<String, List<String>> entry : cases.entrySet()) {
            String credential = SdJwtFixture.signRaw(payload.substring(0, payload.length() - 1) + ",\"aud\":"
                    + entry.getKey() + "}", fixture.issuerKey, fixture.leaf) + "~";
            VerificationReport report = verify(fixture, credential, Optional.of(fixture.ca), Options.strict());
            assertEquals(entry.getValue(), failures(report), "aud " + entry.getKey() + ": " + report);
            if (entry.getValue().contains("sdjwt.validity:audMismatch")) {
                assertProblem(report, IndependentSdJwtVerifier.CHECK_VALIDITY, "audMismatch", "does not name this "
                        + "verifier (" + SdJwtFixture.AUDIENCE + ", the audience of its presentation request)", entry.getKey());
                assertProblem(report, IndependentSdJwtVerifier.CHECK_VALIDITY, "audMismatch", "RFC 7519 4.1.3: \"If the "
                        + "principal processing the claim does not identify itself", "the clause is quoted");
            }
            if (entry.getValue().contains("sdjwt.validity:audInvalid")) {
                assertProblem(report, IndependentSdJwtVerifier.CHECK_VALIDITY, "audInvalid", "is no StringOrURI or array "
                        + "of them", entry.getKey());
            }
        }
        // the processed payload's aud (RFC 9901 7.1 step 6): an entry may be disclosable (9.7), and one withheld is none
        String entry = SdJwtFixture.arrayDisclosure("aud", SdJwtFixture.AUDIENCE);
        // signed raw: Nimbus's claims set refuses an aud array holding an object
        String disclosable = SdJwtFixture.signRaw(fixture.claims().put("aud", new JSONArray().put(new JSONObject()
                .put("...", SdJwtFixture.digest(entry)))).toString(), fixture.issuerKey, fixture.leaf) + "~";
        assertEquals(List.of(), failures(verify(fixture, disclosable + entry + "~", Optional.of(fixture.ca),
                Options.strict())));
        assertEquals(mismatch, failures(verify(fixture, disclosable, Optional.of(fixture.ca), Options.strict())));
        // without a presentation the verifier has no audience to identify itself with
        String addressed = SdJwtFixture.signRaw(payload.substring(0, payload.length() - 1) + ",\"aud\":" + me + "}",
                fixture.issuerKey, fixture.leaf) + "~";
        VerificationReport unpresented = verifier.verify(addressed, fixture.holder, Optional.of(fixture.ca),
                Optional.empty(), at, Options.strict());
        assertEquals(List.of("sdjwt.kb:noPresentation", "sdjwt.validity:audMismatch"), failures(unpresented));
        assertProblem(unpresented, IndependentSdJwtVerifier.CHECK_VALIDITY, "audMismatch", "this verifier was given no "
                + "presentation", "the reason is named");
        assertEquals(List.of("sdjwt.kb:noPresentation"), failures(verifier.verify(fixture.credential(), fixture.holder,
                Optional.of(fixture.ca), Optional.empty(), at, Options.strict())), "no aud, nothing to identify with");
        assertTrue(IndependentSdJwtVerifier.NEVER_DECLARABLE.contains("sdjwt.validity:audMismatch"));
        assertFalse(IndependentSdJwtVerifier.NEVER_DECLARABLE.contains("sdjwt.validity:audInvalid"));
    }

    /**
     * Review round 10, finding 3 (major): {@code "status":null} was read as an absent status by the verifier's own check
     * (on {@code 16fb6d89} only Multipaz's {@code validateVc} finding failed it). Token Status List -21 6.2: "status:
     * REQUIRED. The status (status) claim MUST specify a JSON Object that contains at least one reference to a status
     * mechanism": a present status that is no object, null included, is {@code notObject}; only an absent one is fine.
     */
    @Test
    void aPresentStatusIsAnObjectNullIncluded() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String payload = fixture.claims().toString();
        for (String status : List.of("null", "\"x\"", "false", "0", "[]", "[{\"status_list\":{}}]")) {
            String credential = SdJwtFixture.signRaw(payload.substring(0, payload.length() - 1) + ",\"status\":" + status + "}",
                    fixture.issuerKey, fixture.leaf) + "~";
            VerificationReport report = verify(fixture, credential, Optional.of(fixture.ca), Options.strict());
            assertEquals(List.of("sdjwt.status:notObject"), failures(report), "status " + status + ": " + report);
            List<String> messages = report.check(IndependentSdJwtVerifier.CHECK_STATUS).problems().stream()
                    .map(VerificationReport.Problem::message).toList();
            assertTrue(messages.stream().anyMatch(message -> message.startsWith("status is " + status + ", not a JSON "
                    + "object: Token Status List -21 6.2: \"status: REQUIRED. The status (status) claim MUST specify a "
                    + "JSON Object")), "the verifier's own check, not only Multipaz's: " + messages);
        }
        VerificationReport absent = verify(fixture, fixture.credential(), Optional.of(fixture.ca), Options.strict());
        assertEquals(List.of(), failures(absent));
        assertMessage(absent, IndependentSdJwtVerifier.CHECK_STATUS, "no status entry");
    }

    /**
     * Review round 10, finding 4 (minor): an http(s) status uri with userinfo passed. RFC 9110 4.2.4: "A sender MUST NOT
     * generate the userinfo subcomponent (and its "@" delimiter) when an "http" or "https" URI reference is generated
     * within a message as a target URI or field value", and a recipient "SHOULD parse for userinfo and treat its presence
     * as an error". The uri is still RFC 3986 (3.2.1), so it is {@code uriUserinfo}, declarable, not {@code uriInvalid}.
     */
    @Test
    void anHttpStatusUriCarriesNoUserinfo() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        Map<String, List<String>> uris = new LinkedHashMap<>();
        uris.put("https://user:pw@issuer.example.org/l", List.of("sdjwt.status:uriUserinfo"));
        uris.put("https://@issuer.example.org/l", List.of("sdjwt.status:uriUserinfo")); // an empty userinfo and its '@'
        uris.put("HTTPS://u@issuer.example.org/l", List.of("sdjwt.status:uriUserinfo")); // the scheme is case-insensitive
        uris.put("http://user@issuer.example.org/l", List.of("sdjwt.status:uriNotHttps", "sdjwt.status:uriUserinfo"));
        uris.put("Http://u@issuer.example.org/l", List.of("sdjwt.status:uriNotHttps", "sdjwt.status:uriUserinfo"));
        uris.put("ftp://user@issuer.example.org/l", List.of("sdjwt.status:uriNotHttps")); // RFC 9110 is http(s) only
        uris.put("https://issuer.example.org/l@x", List.of()); // an '@' in the path is no userinfo
        uris.put("https://issuer.example.org/l?u@x#f@y", List.of());
        uris.put("https://us%g0er@issuer.example.org/l", List.of("sdjwt.status:uriInvalid")); // invalid comes first
        for (Map.Entry<String, List<String>> entry : uris.entrySet()) {
            VerificationReport report = verify(fixture, fixture.credential(null, body -> body.put("status",
                    statusList(3, entry.getKey()))), Optional.of(fixture.ca), Options.strict());
            assertEquals(entry.getValue(), failures(report), "uri " + entry.getKey() + ": " + report);
            if (entry.getValue().contains("sdjwt.status:uriUserinfo")) {
                assertProblem(report, IndependentSdJwtVerifier.CHECK_STATUS, "uriUserinfo", "RFC 9110 4.2.4: \"A sender "
                        + "MUST NOT generate the userinfo subcomponent", entry.getKey());
            }
        }
        assertFalse(IndependentSdJwtVerifier.NEVER_DECLARABLE.contains("sdjwt.status:uriUserinfo"));
    }

    /**
     * Review round 10, finding 6 (minor): the KB-JWT window's bounds in the callback Multipaz {@code SdJwtKb.verify} is
     * given were reached by no test at an integer verification time, so {@code >= 0} could be {@code > 0} and {@code <=
     * 0} could be {@code < 0}. An integer {@code iat} exactly {@code at - 300} and exactly {@code at + 60} is inside the
     * window, in the verifier's own check and in Multipaz's.
     */
    @Test
    void theKbJwtWindowIncludesItsIntegerBoundsInMultipazToo() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String credential = fixture.credential();
        long now = at.getEpochSecond();
        Map<String, List<String>> iats = new LinkedHashMap<>();
        iats.put(String.valueOf(now - 300), List.of()); // exactly the 5-minute window's lower bound
        iats.put(String.valueOf(now + 60), List.of()); // exactly the 60 s skew's upper bound
        iats.put(String.valueOf(now - 301), List.of("iatTooOld", "multipaz"));
        iats.put(String.valueOf(now + 61), List.of("iatFuture", "multipaz"));
        for (Map.Entry<String, List<String>> entry : iats.entrySet()) {
            VerificationReport report = verifier.verify(credential, fixture.holder, Optional.of(fixture.ca), Optional.of(
                    rawPresentation(fixture, credential, entry.getKey())), at, Options.strict());
            assertEquals(entry.getValue(), report.check(CHECK_KB).codes().stream().sorted().toList(), "a KB-JWT iat of "
                    + entry.getKey() + " at " + at + ": " + report);
            if (entry.getValue().isEmpty()) {
                assertMessage(report, CHECK_KB, "Multipaz SdJwtKb.verify accepts it");
            }
        }
    }

    /**
     * Review round 10, nit 9: a number beyond BigDecimal's 32-bit scale was kept by org.json as a string or rounded to a
     * double, so an {@code idx} of {@code 1e999999999999} was {@code idxNotInteger}, one of {@code 1e-999999999999} the
     * integer 0, an {@code exp} of {@code 1e999999999999} {@code expNotNumber}, and an {@code iat} of {@code 1e2000000000}
     * ran the JVM out of memory writing its message. A number is read exactly whatever its exponent ({@link
     * IndependentSdJwtVerifier.JsonNumber}): RFC 8259 6 lets an implementation set limits, and this one sets none.
     */
    @Test
    void aJsonNumberOfAnyExponentIsReadExactly() throws Exception {
        IndependentSdJwtVerifier.JsonNumber huge = IndependentSdJwtVerifier.JsonNumber.parse("1e999999999999");
        assertTrue(huge.isInteger());
        assertEquals(1, huge.signum());
        assertNull(huge.bigDecimal());
        assertEquals("1e999999999999", huge.toString());
        assertEquals(Double.POSITIVE_INFINITY, huge.doubleValue());
        assertEquals(huge, number("1E+999999999999"));
        assertEquals(huge, number("10e999999999998"));
        assertEquals(huge.hashCode(), number("10.000e999999999998").hashCode());
        assertFalse(number("1e-999999999999").isInteger());
        assertEquals(-1, number("-1e-999999999999").signum());
        assertEquals(0, number("-0e5").signum());
        assertTrue(number("0e-999999999999").isInteger());
        assertTrue(number("150e-1").isInteger());
        assertFalse(number("15e-1").isInteger());
        assertEquals(number("1000"), number("1.000e3"));
        assertEquals(number("1500"), IndependentSdJwtVerifier.JsonNumber.of(new java.math.BigDecimal("1.50E+3")));
        assertEquals("1500", number("1.5e3").toString());
        assertEquals("0.015", number("1.5e-2").toString());
        assertEquals("0", number("-0.0e7").toString());
        assertEquals("1796621440.5", number("17966214405e-1").toString());
        assertEquals("1" + "0".repeat(64), number("1e64").toString());
        assertEquals("1e65", number("1e65").toString());
        assertEquals("1e-65", number("1e-65").toString());
        assertEquals(0, new java.math.BigDecimal("1.5").compareTo(number("1.5").bigDecimal()));
        assertNotNull(number("1e2147483648").bigDecimal());
        assertNull(number("1e-2147483648").bigDecimal());
        for (String nan : List.of("NaN", "Infinity", "-Infinity", "1e", "", "-", "1.2.3", "0x10")) {
            assertThrows(NumberFormatException.class, () -> IndependentSdJwtVerifier.JsonNumber.parse(nan), nan);
        }
        List<String> ordered = List.of("-1.0000000001e999999999999", "-1e999999999999", "-9e999999999998", "-1e65", "-1.5",
                "-1e-999999999999", "0", "1e-999999999999", "2e-999999999999", "1e-999999999998", "0.5", "1",
                "1.0000000000000000000000001", "9.99e999999999998", "1e999999999999", "1.0000000001e999999999999");
        for (int i = 0; i < ordered.size(); i++) {
            for (int j = 0; j < ordered.size(); j++) {
                assertEquals(Integer.compare(i, j), Integer.signum(number(ordered.get(i)).compareTo(number(ordered.get(j)))),
                        ordered.get(i) + " against " + ordered.get(j));
            }
        }
        // the strict reader builds org.json's values, and a number beyond BigDecimal as a JsonNumber
        JSONArray read = (JSONArray) IndependentSdJwtVerifier.Rfc8259.read("[1, 3000000000, 99999999999999999999, 1.5, "
                + "1e999999999999, \"\\u00e9\\n\\uD83D\\uDE00\\/\", true, false, null, {\"a\":{}}, -0]");
        assertEquals(List.of(1, 3000000000L, new java.math.BigInteger("99999999999999999999"),
                new java.math.BigDecimal("1.5"), huge, "\u00e9\n\uD83D\uDE00/", true, false, JSONObject.NULL), read.toList()
                .subList(0, 9).stream().map(value -> value == null ? JSONObject.NULL : value).toList());
        assertTrue(read.getJSONObject(9).getJSONObject("a").isEmpty());
        assertEquals(0, read.get(10));
        for (String repeated : List.of("{\"a\":1,\"a\":1}", "{\"a\":{\"b\":1,\"b\":2}}", "[{\"a\":null,\"a\":null}]",
                "{\"a\":1, \"\\u0061\":2}")) {
            IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                    () -> IndependentSdJwtVerifier.Rfc8259.read(repeated), repeated);
            assertTrue(refused.getMessage().contains("is already a member of its object"), refused.getMessage());
        }
        assertEquals(2, ((JSONObject) IndependentSdJwtVerifier.Rfc8259.read("{\"a\":{\"b\":1},\"c\":{\"b\":2}}")).length());
        // the diagnostic text of a NumericDate never expands its exponent (round-10 review: 1e500000000 ran out of memory)
        for (String literal : List.of("1e500000000", "-1e500000000", "1e2000000000", "1e-500000000", "-1e-2000000000",
                "1e100000", "1e300000", "1e1000000", "-1e1000000", "1e10000000", "1e-1000000", // Opus round 10: 1e5..1e7 hung
                "1e19", "9.99e18", "1e-10", "1e-9")) {
            String text = org.junit.jupiter.api.Assertions.assertTimeoutPreemptively(java.time.Duration.ofSeconds(2),
                    () -> IndependentSdJwtVerifier.date(number(literal)), literal);
            assertTrue(text.startsWith(number(literal).toString()), literal + " -> " + text);
        }
        assertEquals("0.0000000001 (1970-01-01T00:00:00Z, to the nanosecond)", IndependentSdJwtVerifier.date(number("1e-10")));
        assertEquals("0.000000001 (1970-01-01T00:00:00.000000001Z)", IndependentSdJwtVerifier.date(number("1e-9")));
        assertEquals("1500 (1970-01-01T00:25:00Z)", IndependentSdJwtVerifier.date(number("1.5e3")));
        assertEquals("10000000000000000000", IndependentSdJwtVerifier.date(number("1e19"))); // beyond Instant
        // dates of any exponent, through the verifier
        SdJwtFixture fixture = new SdJwtFixture();
        String payload = fixture.claims().toString();
        Map<String, List<String>> dates = new LinkedHashMap<>();
        dates.put("\"exp\":1e999999999999", List.of());
        dates.put("\"exp\":-1e999999999999", List.of("sdjwt.validity:expired"));
        dates.put("\"exp\":1e-999999999999", List.of("sdjwt.validity:expired")); // just after the epoch
        dates.put("\"exp\":1e-2000000000", List.of("sdjwt.validity:expired")); // a scale BigDecimal holds
        dates.put("\"exp\":-0", List.of("sdjwt.validity:expired"));
        dates.put("\"nbf\":1e999999999999", List.of("sdjwt.validity:nbfFuture"));
        dates.put("\"iat\":1e2000000000", List.of("sdjwt.validity:iatFuture")); // OutOfMemoryError on 16fb6d89
        dates.put("\"iat\":-1e2000000000", List.of());
        dates.put("\"iat\":2e999999999999,\"exp\":1e999999999999", List.of("sdjwt.validity:expBeforeIat",
                "sdjwt.validity:iatFuture"));
        for (Map.Entry<String, List<String>> entry : dates.entrySet()) {
            String credential = SdJwtFixture.signRaw(payload.substring(0, payload.length() - 1) + "," + entry.getKey()
                    + "}", fixture.issuerKey, fixture.leaf) + "~";
            long started = System.nanoTime();
            VerificationReport report = verify(fixture, credential, Optional.of(fixture.ca), Options.strict());
            assertTrue(System.nanoTime() - started < java.util.concurrent.TimeUnit.SECONDS.toNanos(20), entry.getKey());
            assertEquals(entry.getValue(), failures(report), entry.getKey() + ": " + report);
        }
    }

    /**
     * Review round 10: the validity bounds, now compared as {@link IndependentSdJwtVerifier.JsonNumber}s, exactly at
     * each bound and in another notation: {@code iat} and {@code nbf} may be up to the 60 s skew ahead, {@code exp} must
     * be after the verification time and after {@code iat} and {@code nbf}. Multipaz {@code validateVc} flags any
     * {@code nbf} after the verification time, with no skew, so an {@code nbf} case is read by the verifier's own
     * message as well as by the code.
     */
    @Test
    void theValidityBoundsAreExactInAnyNotation() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        String payload = fixture.claims().toString();
        long now = at.getEpochSecond();
        Map<String, List<String>> cases = new LinkedHashMap<>();
        cases.put("\"iat\":" + (now + 60), List.of());
        cases.put("\"iat\":" + scientific(now + 60), List.of());
        cases.put("\"iat\":" + (now + 61), List.of("sdjwt.validity:iatFuture"));
        List<String> multipazNbf = List.of("sdjwt.validity:nbfFuture"); // Multipaz's, not the verifier's (below)
        cases.put("\"nbf\":" + (now + 60), multipazNbf);
        cases.put("\"nbf\":" + (now + 60) + "0e-1", multipazNbf);
        cases.put("\"nbf\":" + (now + 61), List.of("sdjwt.validity:nbfFuture"));
        cases.put("\"exp\":" + now, List.of("sdjwt.validity:expired"));
        cases.put("\"exp\":" + scientific(now), List.of("sdjwt.validity:expired"));
        cases.put("\"exp\":" + (now + 1), List.of());
        cases.put("\"iat\":" + (now + 30) + ",\"exp\":" + scientific(now + 30), List.of("sdjwt.validity:expBeforeIat"));
        cases.put("\"iat\":" + (now + 30) + ",\"exp\":" + (now + 31), List.of());
        cases.put("\"nbf\":" + (now + 30) + ",\"exp\":" + scientific(now + 30), List.of("sdjwt.validity:expBeforeNbf",
                "sdjwt.validity:nbfFuture"));
        cases.put("\"nbf\":" + (now + 30) + ",\"exp\":" + (now + 31), multipazNbf);
        for (Map.Entry<String, List<String>> entry : cases.entrySet()) {
            String credential = SdJwtFixture.signRaw(payload.substring(0, payload.length() - 1) + "," + entry.getKey()
                    + "}", fixture.issuerKey, fixture.leaf) + "~";
            VerificationReport report = verify(fixture, credential, Optional.of(fixture.ca), Options.strict());
            assertEquals(entry.getValue(), failures(report), entry.getKey() + " at " + at + ": " + report);
            boolean ownNbf = report.check(IndependentSdJwtVerifier.CHECK_VALIDITY).problems().stream().anyMatch(
                    problem -> problem.code().equals("nbfFuture") && problem.message().startsWith("nbf "));
            assertEquals(entry.getKey().equals("\"nbf\":" + (now + 61)), ownNbf, "the verifier's own nbfFuture, "
                    + entry.getKey() + ": " + report);
        }
    }

    /** {@code seconds} as {@code d.ddddddddde9}, the same number in another notation. */
    static String scientific(long seconds) {
        return new java.math.BigDecimal(seconds).movePointLeft(9).toPlainString() + "e9";
    }

    static IndependentSdJwtVerifier.JsonNumber number(String literal) {
        return IndependentSdJwtVerifier.JsonNumber.parse(literal);
    }

    /** {@code certificate} with its signatureValue replaced by {@code signature}: the TBSCertificate stays as it was. */
    static X509Certificate withSignature(X509Certificate certificate, byte[] signature) throws Exception {
        org.bouncycastle.asn1.x509.Certificate parsed = org.bouncycastle.asn1.x509.Certificate.getInstance(
                certificate.getEncoded());
        byte[] encoded = new org.bouncycastle.asn1.DERSequence(new org.bouncycastle.asn1.ASN1Encodable[] {
                parsed.getTBSCertificate(), parsed.getSignatureAlgorithm(),
                new org.bouncycastle.asn1.DERBitString(signature)}).getEncoded();
        return (X509Certificate) java.security.cert.CertificateFactory.getInstance("X.509")
                .generateCertificate(new java.io.ByteArrayInputStream(encoded));
    }

    /** A compact JWS over exactly these two encoded parts, padding and all, ES256-signed by {@code key}. */
    static String signSegments(String header, String payload, java.security.PrivateKey key) throws Exception {
        java.security.Signature signer = java.security.Signature.getInstance("SHA256withECDSAinP1363Format");
        signer.initSign(key);
        signer.update((header + "." + payload).getBytes(StandardCharsets.US_ASCII));
        return header + "." + payload + "." + SdJwtFixture.base64Url(signer.sign());
    }

    static String b64(String json) {
        return SdJwtFixture.base64Url(json.getBytes(StandardCharsets.UTF_8));
    }

    /** {@code encoded} with the '=' padding RFC 4648 4 would add. */
    static String padded(String encoded) {
        return encoded + "=".repeat((4 - encoded.length() % 4) % 4);
    }

    /** {@code json} with trailing whitespace (RFC 8259 2) until its base64url needs padding. */
    static String paddable(String json) {
        String out = json;
        while (b64(out).length() % 4 == 0) {
            out = out + " ";
        }
        return out;
    }

    /** The KB-JWT claims for {@code credential} at the verification time, as JSON text. */
    String kbClaims(String credential) throws Exception {
        return "{\"iat\":" + at.getEpochSecond() + ",\"aud\":\"" + SdJwtFixture.AUDIENCE + "\",\"nonce\":\""
                + SdJwtFixture.NONCE + "\",\"sd_hash\":\"" + SdJwtFixture.digest(credential, "SHA-256") + "\"}";
    }

    /** The holder's presentation of {@code credential} with this KB-JWT, written as given. */
    static IndependentSdJwtVerifier.KeyBinding kb(String credential, String kbJwt) {
        return new IndependentSdJwtVerifier.KeyBinding(credential + kbJwt, SdJwtFixture.NONCE, SdJwtFixture.AUDIENCE);
    }

    /** {@code compact} with its signature part padded as RFC 4648 4 would pad it. */
    static String paddedSignature(String compact) {
        int dot = compact.lastIndexOf('.');
        return compact.substring(0, dot + 1) + padded(compact.substring(dot + 1));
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
