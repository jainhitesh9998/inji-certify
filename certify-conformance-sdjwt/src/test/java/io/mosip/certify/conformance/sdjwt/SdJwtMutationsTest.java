/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
package io.mosip.certify.conformance.sdjwt;

import io.mosip.certify.testkit.mdoc.VerificationReport;
import io.mosip.certify.testkit.sdjwt.IndependentSdJwtVerifier;
import io.mosip.certify.testkit.sdjwt.Options;
import io.mosip.certify.testkit.sdjwt.SdJwtSamples;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * The gate's own negative tests: a mutation of a recorded sample must fail on the code that names its defect. The samples
 * the product emits have no such defect (each declares at most {@code cnf:notJwk}), so nothing else proves a check can
 * fail.
 *
 * <p>Each mutation is written to {@code target/sdjwt-mutations/} as {@code <name>.sdjwt} with the {@code <name>.expect}
 * file N-02b's Python verifier reads, and copies the base sample's {@code .holder.jwk}, {@code .typ} and {@code .gaps}
 * sidecars so a reader that knows nothing about this code can verify it the same way. Because the issuer's private keys
 * are not available here, a mutation that changes the payload or header also breaks the signature; the expected code is
 * still asserted, and the mutation is only ever used to prove that its check fires.
 */
class SdJwtMutationsTest {

    static final Path SAMPLES = SdJwtSampleConformanceTest.ROOT.resolve(Path.of("certify-service", "target", "sdjwt-samples"));
    static final Path DIRECTORY = Path.of("target", "sdjwt-mutations");
    static final String KEYMANAGER = "IssuanceGoldenTest-oid4vci";
    static final String X509_FILE = "PkiSdJwtIssuanceTest-x509file";

    /** One mutation: its name, the sample it starts from, the {@code check:code} it must fail on and the change. */
    record Mutation(String name, String base, String expect, UnaryOperator<String> change) {

        String id() {
            return name + " -> " + expect;
        }
    }

    static final List<Mutation> MUTATIONS = List.of(
            new Mutation("flipped-signature", KEYMANAGER, "sdjwt.signature:invalid", SdJwtMutationsTest::flipSignature),
            new Mutation("dropped-sd-digest", KEYMANAGER, "sdjwt.disclosures:orphan",
                    sample -> editPayload(sample, payload -> dropOneDigest(payload))),
            new Mutation("extra-disclosure", KEYMANAGER, "sdjwt.disclosures:orphan", SdJwtMutationsTest::addDisclosure),
            new Mutation("typ-vc-sd-jwt-on-oid4vci", KEYMANAGER, "sdjwt.header.typ:wrong",
                    sample -> editHeader(sample, header -> header.put("typ", "vc+sd-jwt"))),
            new Mutation("alg-none", KEYMANAGER, "sdjwt.header.alg:notAllowed",
                    sample -> editHeader(sample, header -> header.put("alg", "none"))),
            new Mutation("self-signed-leaf", X509_FILE, "x5c.noSelfSigned:selfSigned:0",
                    sample -> onlyTheAnchor(sample)),
            new Mutation("anchor-in-x5c", X509_FILE, "x5c.noSelfSigned:selfSigned:1",
                    sample -> leafAndAnchor(sample)));

    @TestFactory
    Stream<DynamicTest> everyMutationFailsOnItsOwnCode() {
        Assumptions.assumeTrue(Files.isDirectory(SAMPLES),
                "no SD-JWT samples under " + SAMPLES + ": the tests that issue credentials did not run in this build");
        try {
            Files.createDirectories(DIRECTORY);
        } catch (IOException e) {
            throw new UncheckedIOException("cannot create " + DIRECTORY, e);
        }
        return MUTATIONS.stream().map(mutation -> DynamicTest.dynamicTest(mutation.id(), () -> verify(mutation)));
    }

    static void verify(Mutation mutation) throws IOException {
        SdJwtSamples.Sample sample = SdJwtSamples.read(SAMPLES.resolve(mutation.base() + SdJwtSamples.SDJWT));
        String mutated = mutation.change().apply(sample.compact());
        write(mutation, sample, mutated);
        VerificationReport report = new IndependentSdJwtVerifier().verify(mutated, sample.holder(), sample.anchor(),
                Instant.now(), Options.strict(sample.typ()));
        assertEquals(IndependentSdJwtVerifier.CHECKS,
                report.checks().stream().map(VerificationReport.Check::name).toList(),
                mutation.name() + ": the verifier did not run every check");
        List<String> reported = report.failures().stream()
                .flatMap(check -> check.codes().stream().map(code -> check.name() + ":" + code)).toList();
        assertTrue(reported.contains(mutation.expect()), mutation.name() + " must fail on " + mutation.expect()
                + "; the report says " + reported + System.lineSeparator() + report);
        System.out.println("[sdjwt-conformance] mutation " + mutation.name() + " failed on " + mutation.expect()
                + " (all: " + reported + ")");
    }

    /** Writes the mutated credential and its sidecars, so N-02b's Python verifier reads the same set. */
    static void write(Mutation mutation, SdJwtSamples.Sample sample, String mutated) throws IOException {
        Path sdjwt = DIRECTORY.resolve(mutation.name() + SdJwtSamples.SDJWT);
        Files.writeString(sdjwt, mutated, StandardCharsets.UTF_8);
        Files.writeString(DIRECTORY.resolve(mutation.name() + ".expect"), mutation.expect() + System.lineSeparator(),
                StandardCharsets.UTF_8);
        Files.writeString(DIRECTORY.resolve(mutation.name() + SdJwtSamples.HOLDER_JWK),
                sample.holder().toPublicJWK().toJSONString(), StandardCharsets.UTF_8);
        Files.writeString(DIRECTORY.resolve(mutation.name() + SdJwtSamples.TYP), sample.typ() + "\n",
                StandardCharsets.UTF_8);
        sample.gaps().gaps().values().forEach(gap -> {
            try {
                Files.writeString(DIRECTORY.resolve(mutation.name() + SdJwtSamples.GAPS),
                        gap.line() + "\n", StandardCharsets.UTF_8,
                        java.nio.file.StandardOpenOption.CREATE, java.nio.file.StandardOpenOption.APPEND);
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        });
        sample.anchor().ifPresent(anchor -> {
            try {
                Files.writeString(DIRECTORY.resolve(mutation.name() + SdJwtSamples.ANCHOR_PEM),
                        "-----BEGIN CERTIFICATE-----\n" + Base64.getMimeEncoder(64, new byte[] {'\n'})
                                .encodeToString(anchor.getEncoded()) + "\n-----END CERTIFICATE-----\n",
                        StandardCharsets.UTF_8);
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        });
    }

    // ---- the mutations -------------------------------------------------------------------------------------------

    /** One bit of the issuer's signature, so the JWS no longer verifies under the x5c leaf. */
    static String flipSignature(String sample) {
        List<String> parts = segments(sample);
        String[] jws = parts.get(0).split("\\.", -1);
        byte[] signature = Base64.getUrlDecoder().decode(jws[2]);
        signature[signature.length / 2] ^= 0x01;
        jws[2] = Base64.getUrlEncoder().withoutPadding().encodeToString(signature);
        parts.set(0, String.join(".", jws));
        return join(parts);
    }

    /** Removes one {@code _sd} digest, so the disclosure it addressed is an orphan. */
    static void dropOneDigest(JSONObject payload) {
        JSONArray digests = payload.getJSONArray("_sd");
        digests.remove(digests.length() - 1);
        payload.put("_sd", digests);
    }

    /** Appends a disclosure that no {@code _sd} array addresses. */
    static String addDisclosure(String sample) {
        List<String> parts = segments(sample);
        String disclosure = Base64.getUrlEncoder().withoutPadding().encodeToString(
                "[\"a-made-up-salt\",\"extraClaim\",\"nobody disclosed this\"]".getBytes(StandardCharsets.UTF_8));
        parts.add(parts.size() - 1, disclosure);
        return join(parts);
    }

    /** A self-signed leaf: the deployment's own anchor in the leaf position. */
    static String onlyTheAnchor(String sample) {
        Path base = SAMPLES.resolve(X509_FILE + SdJwtSamples.SDJWT);
        SdJwtSamples.Sample recorded = SdJwtSamples.read(base);
        String anchor = certificateBase64(recorded.anchor().orElseThrow());
        return editHeader(sample, header -> header.put("x5c", new JSONArray().put(anchor)));
    }

    /** HAIP's defect: the trust anchor inside the credential's {@code x5c}, after the leaf. */
    static String leafAndAnchor(String sample) {
        JSONArray chain = header(sample).getJSONArray("x5c");
        String anchor = certificateBase64(SdJwtSamples.read(SAMPLES.resolve(X509_FILE + SdJwtSamples.SDJWT))
                .anchor().orElseThrow());
        return editHeader(sample, header -> header.put("x5c", chain.put(anchor)));
    }

    // ---- header and payload surgery ------------------------------------------------------------------------------

    static String certificateBase64(java.security.cert.X509Certificate certificate) {
        try {
            return Base64.getEncoder().encodeToString(certificate.getEncoded());
        } catch (java.security.cert.CertificateEncodingException e) {
            throw new IllegalStateException(e);
        }
    }

    static List<String> segments(String sample) {
        String[] parts = sample.strip().split("~", -1);
        if (parts.length < 2 || parts[0].split("\\.").length != 3) {
            fail("not an SD-JWT compact serialization: " + sample);
        }
        List<String> segments = new ArrayList<>(List.of(parts));
        return segments;
    }

    static String join(List<String> segments) {
        return String.join("~", segments);
    }

    static JSONObject header(String sample) {
        return new JSONObject(new String(Base64.getUrlDecoder().decode(
                segments(sample).get(0).split("\\.", -1)[0]), StandardCharsets.UTF_8));
    }

    static JSONObject payload(String sample) {
        return new JSONObject(new String(Base64.getUrlDecoder().decode(
                segments(sample).get(0).split("\\.", -1)[1]), StandardCharsets.UTF_8));
    }

    static String editHeader(String sample, java.util.function.Consumer<JSONObject> change) {
        return edit(sample, header(sample), change, 0);
    }

    static String editPayload(String sample, java.util.function.Consumer<JSONObject> change) {
        return edit(sample, payload(sample), change, 1);
    }

    private static String edit(String sample, JSONObject json, java.util.function.Consumer<JSONObject> change, int index) {
        change.accept(json);
        List<String> parts = segments(sample);
        String[] jws = parts.get(0).split("\\.", -1);
        jws[index] = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(json.toString().getBytes(StandardCharsets.UTF_8));
        parts.set(0, String.join(".", jws));
        return join(parts);
    }

    static Optional<String> expect(String name) {
        Path path = DIRECTORY.resolve(name + ".expect");
        if (!Files.isRegularFile(path)) {
            return Optional.empty();
        }
        try {
            return Optional.of(Files.readString(path).trim());
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
