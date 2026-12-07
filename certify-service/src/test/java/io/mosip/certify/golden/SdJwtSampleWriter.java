package io.mosip.certify.golden;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.json.JSONObject;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Stream;

/**
 * Writes what {@code certify-conformance-sdjwt} re-verifies after the service tests: the SD-JWT VC exactly as a wallet
 * received it (the compact serialization), the holder public JWK the issuance proof carried, the holder's presentation
 * of it (every disclosure plus a {@code kb+jwt} signed here, in memory, with the holder key the test generated), the
 * {@code nonce} and {@code aud} that presentation answers, the time the credential was received, the {@code typ} the
 * surface declares, the problems the sample is known to have ({@code .gaps}) and, when the deployment has a trust anchor,
 * that anchor as PEM. Files are named {@code <TestClass>-<surface>}, so a subclass such as {@code IssuanceGoldenCoreTest}
 * writes its own samples instead of overwriting its parent's (docs/design/21-national-id-and-trust-samples.md N-02a,
 * gap G50).
 *
 * <p>The holder's private key never reaches disk (invariant I3): the {@code .holder.jwk} is its public half and the
 * presentation carries only a signature. Signing a presentation is the wallet's side, never the issuer's.
 *
 * <p>This module deliberately has no dependency on {@code certify-testkit-sdjwt}, not even in test scope: the verifier's
 * Kotlin runtime must stay off certify-service's classpath (the same rule M-01's sample writer follows). The sidecar
 * format is the testkit's {@code AcceptedGaps}: one {@code <check>:<code> # <reason>} line per problem, the codes of
 * {@code IndependentSdJwtVerifier.PROBLEM_CODES}; the conformance module refuses an unknown check or code, a bare check
 * name, a line without a reason and a code that is never declarable ({@code IndependentSdJwtVerifier.NEVER_DECLARABLE}:
 * {@code sdjwt.kb:signatureUnchecked}, {@code noPresentation} and {@code notPresentation}, a key binding nobody checked;
 * {@code cnf:jwkMalformed}, a {@code cnf.jwk} that binds no key; {@code cnf:privateKey}, a published private key), and
 * fails on a reported problem not declared here as well as on a declared one no longer reported.
 */
public final class SdJwtSampleWriter {

    public static final Path DIRECTORY = Path.of("target", "sdjwt-samples");
    /** The verifier the presentations are made for; any https identifier serves, the check is that the KB-JWT names it. */
    static final String AUDIENCE = "https://verifier.example.org/n-02a";

    /** Producers whose earlier samples this JVM already removed. */
    private static final Set<String> CLEANED = ConcurrentHashMap.newKeySet();
    /** RFC 9901 4.1.1: the IANA names the sd_hash may be computed with; nothing else stands in for an unknown one. */
    private static final Map<String, String> SD_ALGS = Map.of("sha-256", "SHA-256", "sha-384", "SHA-384",
            "sha-512", "SHA-512");

    /** One accepted problem: the verifier's check, one of its problem codes and why it cannot pass yet. */
    public record Gap(String check, String code, String reason) {

        public String line() {
            return check + ":" + code + " # " + reason;
        }
    }

    private static final String CNF_KID = "F3/N-03: the formatter binds the holder as cnf.kid (did:jwk) with no cnf.jwk, "
            + "and SD-JWT VC and HAIP bind through cnf.jwk; a standard stack cannot verify the key binding from the "
            + "credential alone";
    private static final Gap NO_CNF_JWK = new Gap("sdjwt.kb", "noCnfJwk", "F3/N-03: with no cnf.jwk, Multipaz "
            + "SdJwtKb.verify cannot check the holder's presentation; the harness checks its claims and signature under "
            + "the did:jwk, and the gate reports the binding as unverified");
    private static final Gap NO_SAN = new Gap("x5c.san", "noSan", "the signing leaf carries no URI or dNSName SAN, so "
            + "nothing binds iss to it (SD-JWT VC -28 2.5 leaves the binding to the recipient's policy; this gate's is "
            + "D-N15, a URI SAN equal to iss or a dNSName equal to its host, never the subject CN); N-03/N-04 issue a "
            + "SAN-bearing signer");

    /**
     * The keymanager-signed samples: a master-key-signed leaf alone in {@code x5c} that is itself a CA (CA:TRUE pathlen:1,
     * keyCertSign), whose subject is the deployment's common name instead of a SAN, and a holder binding the formatter
     * writes as {@code cnf.kid}.
     */
    public static final List<Gap> KEYMANAGER_GAPS = List.of(
            new Gap("x5c.anchor", "noAnchorSupplied",
                    "G13: the keymanager x5chain is the master-signed leaf alone and the deployment has no trust anchor to "
                            + "hand the verifier; N-03/N-05 add the SD-JWT issuer CA and its publication"),
            new Gap("x5c.leafProfile", "isCa",
                    "keymanager issues the signing certificate as a CA (basicConstraints CA:TRUE, pathlen 1): an end-entity "
                            + "credential signer must not be one (RFC 5280 4.2.1.9); N-03/N-04a's SD-JWT signer profile"),
            new Gap("x5c.leafProfile", "keyCertSign",
                    "the keymanager signing certificate asserts keyCertSign beside digitalSignature (RFC 5280 4.2.1.3); "
                            + "N-03/N-04a's SD-JWT signer profile"),
            NO_SAN,
            new Gap("cnf", "kidOnly", CNF_KID),
            NO_CNF_JWK);

    /**
     * The {@code x509-file} dev CA sample: an anchor-free chain to a configured CA, no SAN, the same {@code cnf.kid}, and
     * a leaf whose basicConstraints Multipaz 0.102.0 cannot read, so its {@code validateVc} second opinion does not run.
     */
    public static final List<Gap> X509_FILE_GAPS = List.of(NO_SAN, new Gap("cnf", "kidOnly", CNF_KID), NO_CNF_JWK,
            new Gap("sdjwt.multipaz", "validateSkipped", "the x509-file signer encodes cA FALSE as an empty "
                    + "basicConstraints SEQUENCE (the DER default, valid per RFC 5280 4.2.1.9), which Multipaz 0.102.0 "
                    + "X509Cert.getBasicConstraints cannot read, so SdJwt.validateVc's second opinion does not run and the "
                    + "JDK checks stand alone; the line goes when Multipaz reads it or N-03/N-04's signer omits the "
                    + "extension"));

    private SdJwtSampleWriter() {}

    /**
     * Writes the sample {@code <producer>-<surface>}. The first write of a producer in this JVM deletes that producer's
     * earlier samples, so a renamed or dropped sample cannot linger from an older build.
     *
     * @param holder the holder key the issuance proof carried, private half included: it signs the presentation here and
     *               only its public half is written
     * @param anchor the trust anchor the verifier is given (an anchor-free {@code x5c} does not carry it), or null
     */
    public static void write(Class<?> producer, String surface, String credential, JWK holder, String typ, List<Gap> gaps,
                      X509Certificate anchor) throws IOException, CertificateEncodingException {
        Instant clock = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        String name = producer.getSimpleName() + "-" + surface;
        Files.createDirectories(DIRECTORY);
        if (CLEANED.add(producer.getName())) {
            try (Stream<Path> files = Files.list(DIRECTORY)) {
                for (Path stale : files.filter(p -> p.getFileName().toString().startsWith(producer.getSimpleName() + "-")).toList()) {
                    Files.delete(stale);
                }
            }
        }
        String nonce = "n-02a-" + UUID.randomUUID();
        Files.writeString(DIRECTORY.resolve(name + ".sdjwt"), credential);
        Files.writeString(DIRECTORY.resolve(name + ".holder.jwk"), holder.toPublicJWK().toJSONString());
        Files.writeString(DIRECTORY.resolve(name + ".kb.sdjwt"), present(credential, holder, nonce, clock));
        Files.writeString(DIRECTORY.resolve(name + ".kb.json"), new JSONObject().put("nonce", nonce).put("aud", AUDIENCE)
                .toString());
        Files.writeString(DIRECTORY.resolve(name + ".clock"), clock + "\n");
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

    /**
     * The holder's presentation (RFC 9901 4.3): the credential as issued, every disclosure kept, then a {@code kb+jwt}
     * with {@code iat}, {@code aud}, {@code nonce} and {@code sd_hash} over everything up to and including the last
     * {@code ~}, signed ES256 with the holder's P-256 key.
     */
    static String present(String credential, JWK holder, String nonce, Instant iat) {
        if (!credential.endsWith("~")) {
            throw new IllegalArgumentException("an SD-JWT as issued ends with '~'; this credential does not");
        }
        try {
            String payload = new String(Base64.getUrlDecoder().decode(credential.split("\\.", 3)[1]), StandardCharsets.UTF_8);
            Object sdAlg = new JSONObject(payload).opt("_sd_alg");
            String digest = SD_ALGS.get(sdAlg == null ? "sha-256" : String.valueOf(sdAlg));
            if (digest == null || sdAlg != null && !(sdAlg instanceof String)) {
                throw new IllegalArgumentException("_sd_alg " + sdAlg + " is not an RFC 9901 hash name; no sd_hash can be made");
            }
            String sdHash = Base64.getUrlEncoder().withoutPadding().encodeToString(
                    MessageDigest.getInstance(digest).digest(credential.getBytes(StandardCharsets.UTF_8)));
            SignedJWT kbJwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.ES256).type(new JOSEObjectType("kb+jwt")).build(),
                    new JWTClaimsSet.Builder().audience(AUDIENCE).issueTime(Date.from(iat)).claim("nonce", nonce)
                            .claim("sd_hash", sdHash).build());
            kbJwt.sign(new ECDSASigner(holder.toECKey()));
            return credential + kbJwt.serialize();
        } catch (JOSEException | NoSuchAlgorithmException e) {
            throw new IllegalStateException("cannot sign the holder's presentation", e);
        }
    }
}
