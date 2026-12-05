package io.mosip.certify.golden;

import com.nimbusds.jose.jwk.JWK;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Stream;

/**
 * Writes what {@code certify-conformance-sdjwt} re-verifies after the service tests: the SD-JWT VC exactly as a wallet
 * received it (the compact serialization), the holder public JWK the issuance proof carried, the {@code typ} the surface
 * declares, the problems the sample is known to have ({@code .gaps}) and, when the deployment has a trust anchor, that
 * anchor as PEM. Files are named {@code <TestClass>-<surface>}, so a subclass such as {@code IssuanceGoldenCoreTest}
 * writes its own samples instead of overwriting its parent's. Plain text plus sidecars keep the samples readable by tools
 * that know nothing about this code (docs/design/21-national-id-and-trust-samples.md N-02a, gap G50).
 *
 * <p>This module deliberately has no dependency on {@code certify-testkit-sdjwt}, not even in test scope: the verifier's
 * Kotlin runtime must stay off certify-service's classpath (the same rule M-01's sample writer follows). The sidecar
 * format is the testkit's {@code AcceptedGaps}: one {@code <check>:<code> # <reason>} line per problem, the codes of
 * {@code IndependentSdJwtVerifier.PROBLEM_CODES}; the conformance module refuses an unknown check or code, a bare check
 * name and a line without a reason, and fails on a reported problem not declared here as well as on a declared one no
 * longer reported.
 */
public final class SdJwtSampleWriter {

    public static final Path DIRECTORY = Path.of("target", "sdjwt-samples");

    /** Producers whose earlier samples this JVM already removed. */
    private static final Set<String> CLEANED = ConcurrentHashMap.newKeySet();

    /** One accepted problem: the verifier's check, one of its problem codes and why it cannot pass yet. */
    public record Gap(String check, String code, String reason) {

        public String line() {
            return check + ":" + code + " # " + reason;
        }
    }

    /**
     * The keymanager-signed samples: a master-key-signed leaf alone in {@code x5c}, whose subject is the deployment's
     * common name instead of a SAN, and a holder binding the formatter writes as {@code cnf.kid}.
     */
    public static final List<Gap> KEYMANAGER_GAPS = List.of(
            new Gap("x5c.anchor", "noAnchorSupplied",
                    "G13: the keymanager x5chain is the master-signed leaf alone and the deployment has no trust anchor to "
                            + "hand the verifier; N-03/N-05 add the SD-JWT issuer CA and its publication"),
            new Gap("x5c.san", "issMismatch",
                    "the keymanager leaf names the deployment's common name (www.mosip.io in the test profile, "
                            + "www.example.com locally) in its subject CN and carries no SAN, so it does not cover the "
                            + "issuer identifier it signs for; N-03's issuer CA profile puts both SANs in it"),
            new Gap("cnf", "notJwk",
                    "F17/N-03: the formatter binds the holder as cnf.kid (did:jwk), and SD-JWT VC and HAIP bind through "
                            + "cnf.jwk; a standard stack cannot verify the key binding from the credential alone"));

    /** The {@code x509-file} dev CA sample: an anchor-free chain to a configured CA, and the same {@code cnf.kid}. */
    public static final List<Gap> X509_FILE_GAPS = List.of(
            new Gap("cnf", "notJwk",
                    "F17/N-03: the formatter binds the holder as cnf.kid (did:jwk), and SD-JWT VC and HAIP bind through "
                            + "cnf.jwk; a standard stack cannot verify the key binding from the credential alone"));

    private SdJwtSampleWriter() {}

    /**
     * Writes the sample {@code <producer>-<surface>}. The first write of a producer in this JVM deletes that producer's
     * earlier samples, so a renamed or dropped sample cannot linger from an older build.
     *
     * @param anchor the trust anchor the verifier is given (an anchor-free {@code x5c} does not carry it), or null
     */
    public static void write(Class<?> producer, String surface, String credential, JWK holder, String typ, List<Gap> gaps,
                      X509Certificate anchor) throws IOException, CertificateEncodingException {
        String name = producer.getSimpleName() + "-" + surface;
        Files.createDirectories(DIRECTORY);
        if (CLEANED.add(producer.getName())) {
            try (Stream<Path> files = Files.list(DIRECTORY)) {
                for (Path stale : files.filter(p -> p.getFileName().toString().startsWith(producer.getSimpleName() + "-")).toList()) {
                    Files.delete(stale);
                }
            }
        }
        Files.writeString(DIRECTORY.resolve(name + ".sdjwt"), credential);
        Files.writeString(DIRECTORY.resolve(name + ".holder.jwk"), holder.toPublicJWK().toJSONString());
        Files.writeString(DIRECTORY.resolve(name + ".typ"), typ);
        StringBuilder sidecar = new StringBuilder("# Accepted gaps of the SD-JWT VC sample ").append(name)
                .append(" (docs/design/21-national-id-and-trust-samples.md N-02a), written by ")
                .append(producer.getName()).append(".\n")
                .append("# One problem per line, \"<check>:<code> # <reason>\" (IndependentSdJwtVerifier.PROBLEM_CODES).\n")
                .append("# certify-conformance-sdjwt fails on a reported problem not listed here and on a listed one no longer reported.\n");
        gaps.forEach(gap -> sidecar.append(gap.line()).append('\n'));
        Files.writeString(DIRECTORY.resolve(name + ".gaps"), sidecar.toString());
        if (anchor != null) {
            Files.writeString(DIRECTORY.resolve(name + ".anchor.pem"), "-----BEGIN CERTIFICATE-----\n"
                    + Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(anchor.getEncoded())
                    + "\n-----END CERTIFICATE-----\n");
        }
    }
}
