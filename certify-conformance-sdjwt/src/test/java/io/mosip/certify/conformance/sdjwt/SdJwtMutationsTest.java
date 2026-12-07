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
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * The gate's own negative tests: a mutation of a recorded sample must fail on the code that names its defect. The samples
 * the product emits have none of these defects (their {@code .gaps} declare the problems they do have), so nothing else
 * proves a check can fail on Certify's own bytes.
 *
 * <p>Each mutation is written to {@code target/sdjwt-mutations/} as {@code <name>.sdjwt} with the {@code <name>.expect}
 * file N-02b's Python verifier reads, and copies the base sample's {@code .holder.jwk}, {@code .clock}, {@code .typ},
 * {@code .gaps} and {@code .anchor.pem} sidecars so a reader that knows nothing about this code can verify it the same
 * way. Every earlier file of the mutation is deleted first, so a rerun writes the same set and the same bytes. A
 * mutation carries no presentation: the holder's KB-JWT signs the bytes it presented, which a mutation changes, so
 * {@code sdjwt.kb} reports {@code noPresentation} beside the expected code. A mutation is held to its {@code .expect}
 * code only, never to its {@code .gaps}: {@code noPresentation} is never declarable
 * ({@link IndependentSdJwtVerifier#NEVER_DECLARABLE}), so the copied sidecar could not accept it and must not be asked to. Because the issuer's private keys are not
 * available here, a mutation that changes the payload or header also breaks the signature; the expected code is still
 * asserted, and the mutation is only ever used to prove that its check fires.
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
                    sample -> leafAndAnchor(sample)),
            new Mutation("unrelated-issuer-in-x5c", KEYMANAGER, "x5c.anchor:issuerNameMismatch",
                    sample -> leafAndUnrelatedCertificate(sample)));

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
        write(DIRECTORY, mutation, sample, mutated);
        VerificationReport report = new IndependentSdJwtVerifier().verify(mutated, sample.holder(), sample.anchor(),
                Optional.empty(), sample.clock(), Options.strict(sample.typ()));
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

    /**
     * Writes the mutated credential and its sidecars into {@code directory}, so N-02b's Python verifier reads the same
     * set. Every file of an earlier run of this mutation is deleted first: each file is written whole, never appended to,
     * and a sidecar the base sample no longer has does not linger.
     */
    static void write(Path directory, Mutation mutation, SdJwtSamples.Sample sample, String mutated) throws IOException {
        Files.createDirectories(directory);
        try (Stream<Path> files = Files.list(directory)) {
            for (Path stale : files.filter(path -> path.getFileName().toString().startsWith(mutation.name() + "."))
                    .toList()) {
                Files.delete(stale);
            }
        }
        Files.writeString(directory.resolve(mutation.name() + SdJwtSamples.SDJWT), mutated, StandardCharsets.UTF_8);
        Files.writeString(directory.resolve(mutation.name() + ".expect"), mutation.expect() + "\n", StandardCharsets.UTF_8);
        Files.writeString(directory.resolve(mutation.name() + SdJwtSamples.HOLDER_JWK),
                sample.holder().toPublicJWK().toJSONString(), StandardCharsets.UTF_8);
        Files.writeString(directory.resolve(mutation.name() + SdJwtSamples.CLOCK), sample.clock() + "\n",
                StandardCharsets.UTF_8);
        Files.writeString(directory.resolve(mutation.name() + SdJwtSamples.TYP), sample.typ() + "\n",
                StandardCharsets.UTF_8);
        StringBuilder gaps = new StringBuilder("# Accepted gaps of ").append(mutation.base())
                .append(", the sample this mutation starts from; the mutation adds ").append(mutation.expect())
                .append(" (").append(mutation.name()).append(".expect).\n");
        sample.gaps().gaps().values().forEach(gap -> gaps.append(gap.line()).append('\n'));
        Files.writeString(directory.resolve(mutation.name() + SdJwtSamples.GAPS), gaps.toString(), StandardCharsets.UTF_8);
        if (sample.anchor().isPresent()) {
            try {
                Files.writeString(directory.resolve(mutation.name() + SdJwtSamples.ANCHOR_PEM),
                        "-----BEGIN CERTIFICATE-----\n" + Base64.getMimeEncoder(64, new byte[] {'\n'})
                                .encodeToString(sample.anchor().get().getEncoded()) + "\n-----END CERTIFICATE-----\n",
                        StandardCharsets.UTF_8);
            } catch (java.security.cert.CertificateEncodingException e) {
                throw new IllegalStateException(e);
            }
        }
    }

    /** Review round 1, m3: a rerun writes the same files with the same bytes, and nothing of an earlier run remains. */
    @Test
    void writingAMutationTwiceGivesTheSameFiles(@TempDir Path directory) throws Exception {
        SdJwtSamples.Sample sample = new SdJwtSamples.Sample("Synthetic-oid4vci", directory.resolve("x.sdjwt"),
                "eyJhbGciOiJFUzI1NiJ9.e30.c2ln~", new ECKeyGenerator(Curve.P_256).generate().toPublicJWK(),
                Optional.empty(), Instant.parse("2026-12-07T00:00:00Z"), Options.TYP_DC_SD_JWT,
                IndependentSdJwtVerifier.noGaps()
                        .gap("cnf", "kidOnly", "the formatter binds cnf.kid")
                        .gap("sdjwt.kb", "noCnfJwk", "no cnf.jwk to verify the presentation against"),
                Optional.empty());
        Mutation mutation = new Mutation("synthetic", "Synthetic-oid4vci", "sdjwt.signature:invalid", UnaryOperator.identity());
        Files.writeString(directory.resolve("synthetic.anchor.pem"), "left by an earlier run whose base had an anchor");
        Files.writeString(directory.resolve("synthetic-other.sdjwt"), "another mutation's file");

        write(directory, mutation, sample, sample.compact());
        Map<String, String> first = contents(directory);
        write(directory, mutation, sample, sample.compact());
        Map<String, String> second = contents(directory);

        assertEquals(first, second);
        assertEquals(List.of("synthetic-other.sdjwt", "synthetic.clock", "synthetic.expect", "synthetic.gaps",
                "synthetic.holder.jwk", "synthetic.sdjwt", "synthetic.typ"), List.copyOf(second.keySet()),
                "the stale anchor is gone; another mutation's file is not touched");
        assertEquals(2, second.get("synthetic.gaps").lines().filter(line -> !line.startsWith("#")).count(),
                "each gap once: " + second.get("synthetic.gaps"));
        assertEquals(sample.gaps().gaps().keySet(), IndependentSdJwtVerifier.parseGaps(second.get("synthetic.gaps"),
                "synthetic.gaps").gaps().keySet(), "the sidecar reads back as the base's gaps");
    }

    static Map<String, String> contents(Path directory) throws IOException {
        Map<String, String> contents = new LinkedHashMap<>();
        try (Stream<Path> files = Files.list(directory)) {
            for (Path file : files.sorted().toList()) {
                contents.put(file.getFileName().toString(), Files.readString(file));
            }
        }
        return contents;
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

    /**
     * Review round 5, major 2: the keymanager leaf followed by the x509-file sample's leaf, which did not issue it. The
     * keymanager samples have no anchor, and the chain's own break must not hide behind their declared
     * {@code x5c.anchor:noAnchorSupplied}.
     */
    static String leafAndUnrelatedCertificate(String sample) {
        JSONArray chain = header(sample).getJSONArray("x5c");
        String unrelated = header(SdJwtSamples.read(SAMPLES.resolve(X509_FILE + SdJwtSamples.SDJWT)).compact())
                .getJSONArray("x5c").getString(0);
        return editHeader(sample, header -> header.put("x5c", chain.put(unrelated)));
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
