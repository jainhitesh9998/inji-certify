/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
package io.mosip.certify.testkit.sdjwt;

import com.nimbusds.jose.jwk.JWK;
import io.mosip.certify.testkit.mdoc.AcceptedGaps;
import org.json.JSONObject;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.text.ParseException;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;

/**
 * A recorded SD-JWT VC plus everything the independent verifier needs to check it: the bytes as the wallet received
 * them, the holder key the proof asked for, a presentation the holder signed, the typ the surface declares, the time it
 * was received, the problems the sample is known to have and — when the deployment has one — the trust anchor.
 *
 * <p>Files, side by side in one directory, named {@code <TestClass>-<surface>}:
 * <ul>
 *     <li>{@code <name>.sdjwt} — the compact serialization exactly as issued, UTF-8, read back byte for byte;</li>
 *     <li>{@code <name>.holder.jwk} — the holder <b>public</b> JWK the proof carried (a private one is refused: invariant
 *     I3, no holder secret on disk);</li>
 *     <li>{@code <name>.kb.sdjwt} and {@code <name>.kb.json} — the holder's presentation (the credential with every
 *     disclosure, then a {@code kb+jwt} the producer signed with the holder key it holds in memory) and the
 *     {@code {"nonce", "aud"}} it answers;</li>
 *     <li>{@code <name>.clock} — the ISO-8601 instant the producer received the credential: the sample is verified at
 *     that time, so validity and the KB-JWT window do not drift with the build;</li>
 *     <li>{@code <name>.typ} — the {@code typ} the surface declares ({@code dc+sd-jwt}, or {@code vc+sd-jwt} on the
 *     draft-13 compatibility surface);</li>
 *     <li>{@code <name>.gaps} — the problems this sample is known to have ({@link AcceptedGaps}, one
 *     {@code <check>:<code> # <reason>} line each, read by {@link IndependentSdJwtVerifier#parseGaps}, which refuses a
 *     {@link IndependentSdJwtVerifier#NEVER_DECLARABLE} code);</li>
 *     <li>{@code <name>.anchor.pem} — the trust anchor the verifier is given, when the deployment has one.</li>
 * </ul>
 *
 * <p>Plain text plus sidecars keep the samples free of Java-only knowledge: N-02b's Python verifier reads the same
 * directory. Production code never sees this class; it lives in the test-only {@code certify-testkit-sdjwt}.
 */
public final class SdJwtSamples {

    public static final String SDJWT = ".sdjwt";
    public static final String HOLDER_JWK = ".holder.jwk";
    public static final String KB_SDJWT = ".kb.sdjwt";
    public static final String KB_JSON = ".kb.json";
    public static final String CLOCK = ".clock";
    public static final String TYP = ".typ";
    public static final String GAPS = ".gaps";
    public static final String ANCHOR_PEM = ".anchor.pem";

    /** One sample on disk. */
    public record Sample(String name, Path path, String compact, JWK holder, Optional<IndependentSdJwtVerifier.KeyBinding>
            keyBinding, Instant clock, String typ, AcceptedGaps gaps, Optional<X509Certificate> anchor) {}

    private SdJwtSamples() {}

    /** True for a sample's {@code .sdjwt}; a presentation ({@code .kb.sdjwt}) ends in {@code .sdjwt} too and is not one. */
    public static boolean isSample(Path path) {
        String file = path.getFileName().toString();
        return file.endsWith(SDJWT) && !file.endsWith(KB_SDJWT);
    }

    /**
     * Reads a sample back from its {@code .sdjwt} file and the sidecars next to it. Every sidecar is required but the
     * anchor and the presentation, whose absence the verifier reports ({@code sdjwt.kb:noPresentation}).
     */
    public static Sample read(Path sdjwt) {
        String file = sdjwt.getFileName().toString();
        if (!isSample(sdjwt)) {
            throw new IllegalArgumentException(sdjwt + " is not a " + SDJWT + " sample (a " + KB_SDJWT
                    + " is the presentation of one)");
        }
        String name = file.substring(0, file.length() - SDJWT.length());
        Path directory = sdjwt.getParent();
        try {
            String compact = Files.readString(sdjwt, StandardCharsets.UTF_8);
            JWK holder = JWK.parse(Files.readString(sidecar(directory, name, HOLDER_JWK)));
            if (holder.isPrivate()) {
                throw new IllegalStateException(name + HOLDER_JWK + " carries the holder's private key; a sample keeps the "
                        + "public JWK only (invariant I3: no holder secret is ever written to disk)");
            }
            Instant clock = Instant.parse(Files.readString(sidecar(directory, name, CLOCK)).strip());
            String typ = Files.readString(sidecar(directory, name, TYP)).strip();
            Path gapsFile = sidecar(directory, name, GAPS);
            AcceptedGaps gaps = IndependentSdJwtVerifier.parseGaps(Files.readString(gapsFile), gapsFile.toString());
            Path anchor = directory.resolve(name + ANCHOR_PEM);
            return new Sample(name, sdjwt, compact, holder, keyBinding(directory, name), clock, typ, gaps,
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
        return Stream.of(SDJWT, HOLDER_JWK, KB_SDJWT, KB_JSON, CLOCK, TYP, GAPS, ANCHOR_PEM)
                .map(suffix -> sdjwt.resolveSibling(name + suffix))
                .filter(Files::isRegularFile)
                .toList();
    }

    private static Optional<IndependentSdJwtVerifier.KeyBinding> keyBinding(Path directory, String name) throws IOException {
        Path presentation = directory.resolve(name + KB_SDJWT);
        if (!Files.isRegularFile(presentation)) {
            return Optional.empty();
        }
        JSONObject expected = new JSONObject(Files.readString(sidecar(directory, name, KB_JSON)));
        return Optional.of(new IndependentSdJwtVerifier.KeyBinding(Files.readString(presentation, StandardCharsets.UTF_8),
                expected.getString("nonce"), expected.getString("aud")));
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
