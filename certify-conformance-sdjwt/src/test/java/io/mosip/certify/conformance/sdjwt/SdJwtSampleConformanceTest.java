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
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.TreeSet;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * The merge gate of N-02a (gap G50): every SD-JWT VC the product's own tests issue is re-verified here by the independent
 * verifier — Multipaz parses the compact serialization, processes the disclosures, verifies the issuer JWS and checks
 * the holder's presentation against the credential's {@code cnf.jwk}; the samples carry the holder public key, the
 * presentation the producer signed with the holder key it held in memory (never on disk), the time the credential was
 * received, the typ the surface declares and (when the deployment has one) the trust anchor for the chain decision. Nothing in this module knows how a credential is written, so a formatter
 * change cannot make the check agree with itself.
 *
 * <p>Every check runs on the bytes as received; each sample is held to exactly the problem codes its producer declared in
 * the {@code .gaps} sidecar: a reported problem whose {@code <check>:<code>} is not declared fails, and a declared code
 * that is no longer reported fails too, so the fix that closes a gap removes its line in the same change and one accepted
 * problem cannot hide another one in the same check.
 *
 * <p>The samples are produced by tests in {@code certify-service} and read from its {@code target/sdjwt-samples}
 * directory. This module is listed after {@code certify-service} in the parent POM, so a reactor build runs the producing
 * tests first. With {@code CI} set the run must find exactly the expected samples, all written after this build started
 * ({@code sdjwt.samples.buildStart}, the reactor's {@code maven.build.timestamp}); locally a sample older than the build
 * is reported and skipped, never verified as if it were current.
 */
class SdJwtSampleConformanceTest {

    static final Path ROOT = Path.of("..");
    static final List<Path> SAMPLE_DIRECTORIES = List.of(Path.of("certify-service", "target", "sdjwt-samples"));

    /**
     * Every sample a full build must produce, as {@code <module>/<TestClass>-<surface>}. A new producer adds its line
     * here, so CI cannot lose a sample without failing. {@code IssuanceGoldenCoreTest} inherits the golden tests, so both
     * issuance paths through the legacy and the {@code /oid4vci} surfaces appear twice — once as the compatibility
     * service, once as the core.
     */
    static final List<String> EXPECTED_SAMPLES = List.of(
            "certify-service/D13GoldenReplayTest-d13",
            "certify-service/IssuanceGoldenCoreTest-legacy",
            "certify-service/IssuanceGoldenCoreTest-oid4vci",
            "certify-service/IssuanceGoldenTest-legacy",
            "certify-service/IssuanceGoldenTest-oid4vci",
            "certify-service/PkiSdJwtIssuanceTest-x509file");

    static final boolean CI = System.getenv("CI") != null;

    /** One sample found on disk: its module-qualified name, its .sdjwt and whether this build wrote it. */
    record Found(String id, Path sdjwt, boolean fresh) {}

    @Test
    void ciProducedExactlyTheExpectedSamplesInThisBuild() {
        Assumptions.assumeTrue(CI, "local run: the expected-sample and freshness gate runs with CI set");
        Optional<Instant> buildStart = buildStart();
        assertTrue(buildStart.isPresent(), "sdjwt.samples.buildStart is not set: run through Maven (surefire passes "
                + "maven.build.timestamp), or the freshness of the samples cannot be decided");
        List<Found> found = found(buildStart);
        assertEquals(new TreeSet<>(EXPECTED_SAMPLES), new TreeSet<>(found.stream().map(Found::id).toList()),
                "the build must produce exactly the expected SD-JWT samples: a missing one means a producing test did not "
                        + "run, an extra one must be added to EXPECTED_SAMPLES");
        List<String> stale = found.stream().filter(sample -> !sample.fresh()).map(Found::id).toList();
        assertEquals(List.of(), stale, "samples (or sidecars) older than this build (" + buildStart.get()
                + "): they were not written by the tests that just ran");
    }

    @TestFactory
    Stream<DynamicTest> everySampleVerifiesWithExactlyItsDeclaredGaps() {
        Optional<Instant> buildStart = buildStart();
        List<Found> found = found(buildStart);
        List<Found> current = found.stream().filter(Found::fresh).toList();
        found.stream().filter(sample -> !sample.fresh()).forEach(sample -> System.out.println("[sdjwt-conformance] stale "
                + "sample, older than this build and not verified: " + sample.sdjwt()));
        if (current.isEmpty()) {
            String message = "no current SD-JWT samples under " + SAMPLE_DIRECTORIES + ": the tests that issue credentials "
                    + "did not run in this build";
            if (CI) {
                fail(message);
            }
            // locally, `mvn -pl certify-conformance-sdjwt test` alone has nothing to check; say so instead of passing
            Assumptions.assumeTrue(false, message);
        }
        return current.stream().map(sample -> DynamicTest.dynamicTest(sample.id(), () -> verify(sample)));
    }

    static void verify(Found found) {
        SdJwtSamples.Sample sample = SdJwtSamples.read(found.sdjwt());
        VerificationReport report = verify(sample);
        assertEquals(IndependentSdJwtVerifier.CHECKS,
                report.checks().stream().map(VerificationReport.Check::name).toList(),
                found.id() + ": the verifier did not run every check");
        sample.gaps().assertMatches(report, found.id());
        System.out.println("[sdjwt-conformance] " + found.id() + " accepted " + report.checks().stream()
                .flatMap(check -> check.codes().stream().map(code -> check.name() + ":" + code)).toList() + "; " + report);
    }

    /**
     * Every check, on the bytes as received, with the typ the surface declares, the sample's own anchor and the holder's
     * presentation, at the time the producer received the credential ({@code .clock}): validity and the KB-JWT window
     * are decided at that instant, so a sample verifies the same way whenever the gate runs.
     */
    static VerificationReport verify(SdJwtSamples.Sample sample) {
        return new IndependentSdJwtVerifier().verify(sample.compact(), sample.holder(), sample.anchor(),
                sample.keyBinding(), sample.clock(), Options.strict(sample.typ()));
    }

    static List<Found> found(Optional<Instant> buildStart) {
        List<Found> found = new ArrayList<>();
        for (Path directory : SAMPLE_DIRECTORIES) {
            Path absolute = ROOT.resolve(directory);
            if (!Files.isDirectory(absolute)) {
                continue;
            }
            try (Stream<Path> files = Files.list(absolute)) {
                for (Path sdjwt : files.filter(SdJwtSamples::isSample).sorted().toList()) {
                    String name = sdjwt.getFileName().toString();
                    String id = directory.getName(0) + "/" + name.substring(0, name.length() - SdJwtSamples.SDJWT.length());
                    found.add(new Found(id, sdjwt, buildStart.map(start -> writtenSince(sdjwt, start)).orElse(true)));
                }
            } catch (IOException e) {
                throw new UncheckedIOException("cannot list " + absolute, e);
            }
        }
        return found;
    }

    /** True when the sample and every sidecar next to it were written at or after {@code start}. */
    static boolean writtenSince(Path sdjwt, Instant start) {
        for (Path file : SdJwtSamples.files(sdjwt)) {
            try {
                if (Files.getLastModifiedTime(file).toInstant().isBefore(start)) {
                    return false;
                }
            } catch (IOException e) {
                throw new UncheckedIOException("cannot read the modification time of " + file, e);
            }
        }
        return true;
    }

    /** The reactor build's start, which surefire passes from {@code maven.build.timestamp} (whole seconds, UTC). */
    static Optional<Instant> buildStart() {
        String value = System.getProperty("sdjwt.samples.buildStart");
        if (value == null || value.isBlank() || value.contains("${")) {
            return Optional.empty();
        }
        return Optional.of(Instant.parse(value));
    }
}
