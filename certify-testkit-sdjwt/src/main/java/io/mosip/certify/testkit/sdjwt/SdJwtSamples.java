/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
package io.mosip.certify.testkit.sdjwt;

import com.nimbusds.jose.jwk.JWK;
import io.mosip.certify.testkit.mdoc.AcceptedGaps;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.text.ParseException;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;

/**
 * A recorded SD-JWT VC plus everything the independent verifier needs to check it: the bytes as the wallet received
 * them, the holder key the proof asked for, the typ the surface declares, the problems the sample is known to have and —
 * when the deployment has one — the trust anchor the issuer's chain has to reach.
 *
 * <p>Files, side by side in one directory, named {@code <TestClass>-<surface>}:
 * <ul>
 *     <li>{@code <name>.sdjwt} — the compact serialization exactly as issued, UTF-8;</li>
 *     <li>{@code <name>.holder.jwk} — the holder public JWK the proof carried, which the credential's {@code cnf} is
 *     expected to name;</li>
 *     <li>{@code <name>.typ} — the {@code typ} the surface declares ({@code dc+sd-jwt}, or {@code vc+sd-jwt} on the
 *     draft-13 compatibility surface);</li>
 *     <li>{@code <name>.gaps} — the problems this sample is known to have ({@link AcceptedGaps}, one
 *     {@code <check>:<code> # <reason>} line each);</li>
 *     <li>{@code <name>.anchor.pem} — the trust anchor the verifier is given, when the deployment has one: a
 *     {@code without-anchor} x5c never carries it (HAIP), so the producing test hands it over.</li>
 * </ul>
 *
 * <p>Plain text plus sidecars keep the samples free of Java-only knowledge: N-02b's Python verifier reads the same
 * directory. Production code never sees this class; it lives in the test-only {@code certify-testkit-sdjwt}.
 */
public final class SdJwtSamples {

    public static final String SDJWT = ".sdjwt";
    public static final String HOLDER_JWK = ".holder.jwk";
    public static final String TYP = ".typ";
    public static final String GAPS = ".gaps";
    public static final String ANCHOR_PEM = ".anchor.pem";

    /** One sample on disk. */
    public record Sample(String name, Path path, String compact, JWK holder, String typ, AcceptedGaps gaps,
                         Optional<X509Certificate> anchor) {}

    private SdJwtSamples() {}

    /** Reads a sample back from its {@code .sdjwt} file and the sidecars next to it; every sidecar but the anchor is required. */
    public static Sample read(Path sdjwt) {
        String file = sdjwt.getFileName().toString();
        if (!file.endsWith(SDJWT)) {
            throw new IllegalArgumentException(sdjwt + " is not a " + SDJWT + " sample");
        }
        String name = file.substring(0, file.length() - SDJWT.length());
        Path directory = sdjwt.getParent();
        try {
            String compact = Files.readString(sdjwt, StandardCharsets.UTF_8).strip();
            JWK holder = JWK.parse(Files.readString(sidecar(directory, name, HOLDER_JWK)));
            String typ = Files.readString(sidecar(directory, name, TYP)).strip();
            Path gapsFile = sidecar(directory, name, GAPS);
            AcceptedGaps gaps = AcceptedGaps.parse(Files.readString(gapsFile), gapsFile.toString(),
                    IndependentSdJwtVerifier.PROBLEM_CODES);
            Path anchor = directory.resolve(name + ANCHOR_PEM);
            return new Sample(name, sdjwt, compact, holder, typ, gaps,
                    Files.isRegularFile(anchor) ? Optional.of(readPem(anchor)) : Optional.empty());
        } catch (IOException e) {
            throw new UncheckedIOException("cannot read the SD-JWT sample " + sdjwt, e);
        } catch (ParseException e) {
            throw new IllegalArgumentException("cannot parse a sidecar of " + sdjwt, e);
        }
    }

    /** Every file that belongs to the sample whose {@code .sdjwt} is {@code sdjwt}, the {@code .sdjwt} first. */
    public static List<Path> files(Path sdjwt) {
        String file = sdjwt.getFileName().toString();
        String name = file.substring(0, file.length() - SDJWT.length());
        return Stream.of(SDJWT, HOLDER_JWK, TYP, GAPS, ANCHOR_PEM)
                .map(suffix -> sdjwt.resolveSibling(name + suffix))
                .filter(Files::isRegularFile)
                .toList();
    }

    private static Path sidecar(Path directory, String name, String suffix) {
        Path path = directory.resolve(name + suffix);
        if (!Files.isRegularFile(path)) {
            throw new IllegalStateException("the SD-JWT sample " + name + " has no " + suffix + " sidecar: the producing "
                    + "test must write it" + (GAPS.equals(suffix) ? ", even when it accepts no gap" : ""));
        }
        return path;
    }

    private static X509Certificate readPem(Path path) {
        try (var in = Files.newInputStream(path)) {
            return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
        } catch (IOException e) {
            throw new UncheckedIOException("cannot read " + path, e);
        } catch (CertificateException e) {
            throw new IllegalArgumentException("cannot parse the certificate in " + path, e);
        }
    }
}
