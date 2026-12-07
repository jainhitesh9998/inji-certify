/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
package io.mosip.certify.testkit.sdjwt;

import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.json.JSONArray;
import org.json.JSONObject;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Date;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

/**
 * A credential the verifier's own tests control end to end: an issuer CA, a leaf it signed (self-issued only when a test
 * asks for it), a holder key, one disclosure and a JWS the fixture signs, and the holder's presentation of it. Nothing
 * here is Certify's issuer code — these fixtures exist so each check can be made to fail on its own code, which the
 * samples the product emits never do.
 *
 * <p>The leaf carries no basicConstraints extension (absent: not a CA), so Multipaz's {@code validate} runs on it; a test
 * that needs the empty basicConstraints SEQUENCE BouncyCastle writes for CA:FALSE builds that leaf itself.
 */
final class SdJwtFixture {

    static final String ISS = "https://issuer.example.org";
    static final String VCT = "https://issuer.example.org/vct/fixture/v1.json";
    static final String SAN_URI = ISS;
    static final String NONCE = "a-fresh-nonce";
    static final String AUDIENCE = "https://verifier.example.org";
    private static final AtomicLong SERIAL = new AtomicLong(System.currentTimeMillis());

    final KeyPair caKey;
    final X509Certificate ca;
    final KeyPair issuerKey;
    final X509Certificate leaf;
    final ECKey holder;
    final String disclosure;
    final String disclosureDigest;

    SdJwtFixture() throws Exception {
        caKey = keyPair();
        ca = certificate(caKey, "CN=Fixture CA", caKey, true, null, null);
        issuerKey = keyPair();
        leaf = certificate(issuerKey, "CN=Fixture Issuer", caKey, false, "issuer.example.org", SAN_URI);
        KeyPair holderKey = keyPair();
        holder = new ECKey.Builder(Curve.P_256, (ECPublicKey) holderKey.getPublic())
                .privateKey((ECPrivateKey) holderKey.getPrivate()).build();
        disclosure = disclosure("fullName", "Fixture Holder");
        disclosureDigest = digest(disclosure);
    }

    /** The fixture's own claims, with the two callbacks changing one side each. */
    String credential(Consumer<JSONObject> header, Consumer<JSONObject> body) throws Exception {
        JSONObject payload = new JSONObject();
        payload.put("iss", ISS);
        payload.put("vct", VCT);
        payload.put("cnf", new JSONObject().put("jwk", new JSONObject(holder.toPublicJWK().toJSONString())));
        payload.put("_sd", new JSONArray().put(disclosureDigest));
        payload.put("dateOfBirth", "1990-01-01");
        if (body != null) {
            body.accept(payload);
        }
        return sign(header, payload, issuerKey, leaf) + "~" + disclosure + "~";
    }

    String credential() throws Exception {
        return credential(null, null);
    }

    /** A credential with exactly {@code payload} and {@code disclosures}, signed by the fixture's leaf. */
    String issue(JSONObject payload, String... disclosures) throws Exception {
        return sign(null, payload, issuerKey, leaf) + "~" + (disclosures.length == 0 ? "" : String.join("~", disclosures) + "~");
    }

    /** The fixture's base claims without any digest: iss, vct and cnf.jwk. */
    JSONObject claims() {
        return new JSONObject().put("iss", ISS).put("vct", VCT)
                .put("cnf", new JSONObject().put("jwk", new JSONObject(holder.toPublicJWK().toJSONString())));
    }

    /** An SD-JWT with the given header and payload JSON, signed by {@code key} over {@code cert}'s x5c. */
    static String sign(Consumer<JSONObject> header, JSONObject payload, KeyPair key, X509Certificate cert) throws Exception {
        JSONObject headerJson = new JSONObject();
        headerJson.put("typ", "dc+sd-jwt");
        headerJson.put("alg", "ES256");
        if (cert != null) {
            headerJson.put("x5c", new JSONArray().put(certificateBase64(cert)));
        }
        if (header != null) {
            header.accept(headerJson);
        }
        SignedJWT jwt = new SignedJWT(JWSHeader.parse(headerJson.toString()), JWTClaimsSet.parse(payload.toString()));
        jwt.sign(new ECDSASigner((ECPrivateKey) key.getPrivate()));
        return jwt.serialize();
    }

    /**
     * An SD-JWT whose payload bytes are exactly {@code payloadJson}, signed by {@code key} over {@code cert}'s x5c: for a
     * claim Nimbus's claims parser would refuse (a non-string {@code iss}).
     */
    static String signRaw(String payloadJson, KeyPair key, X509Certificate cert) throws Exception {
        JSONObject headerJson = new JSONObject().put("typ", "dc+sd-jwt").put("alg", "ES256")
                .put("x5c", new JSONArray().put(certificateBase64(cert)));
        JWSObject jws = new JWSObject(JWSHeader.parse(headerJson.toString()), new Payload(payloadJson));
        jws.sign(new ECDSASigner((ECPrivateKey) key.getPrivate()));
        return jws.serialize();
    }

    /**
     * The credential with one header member changed and the signature left as it was: the signature then fails too, which
     * is what a header mutation does. The payload bytes are untouched, so a check that reads only the payload still runs.
     */
    static String withHeader(String credential, Consumer<JSONObject> mutate) {
        String[] parts = credential.split("~", -1);
        String[] jws = parts[0].split("\\.");
        JSONObject header = new JSONObject(new String(Base64.getUrlDecoder().decode(jws[0]), StandardCharsets.UTF_8));
        mutate.accept(header);
        StringBuilder out = new StringBuilder(base64Url(header.toString().getBytes(StandardCharsets.UTF_8)))
                .append('.').append(jws[1]).append('.').append(jws[2]);
        for (int i = 1; i < parts.length; i++) {
            out.append('~').append(parts[i]);
        }
        return out.toString();
    }

    // ---- disclosures ---------------------------------------------------------------------------------------------

    /** A disclosure's salt: 16 bytes or more, as RFC 9901 4.2.1 recommends (Multipaz refuses fewer). */
    static String salt(String label) {
        return base64Url(("fixture-salt-" + label + "-0123456789").getBytes(StandardCharsets.UTF_8));
    }

    /** An object-property disclosure {@code [salt, name, value]}. */
    static String disclosure(String name, Object value) {
        return base64Url(new JSONArray().put(salt(name)).put(name).put(value).toString().getBytes(StandardCharsets.UTF_8));
    }

    /** An array-element disclosure {@code [salt, value]}. */
    static String arrayDisclosure(String label, Object value) {
        return base64Url(new JSONArray().put(salt(label)).put(value).toString().getBytes(StandardCharsets.UTF_8));
    }

    /** The sha-256 digest that addresses a disclosure. */
    static String digest(String disclosure) throws Exception {
        return digest(disclosure, "SHA-256");
    }

    static String digest(String text, String algorithm) throws Exception {
        return base64Url(MessageDigest.getInstance(algorithm).digest(text.getBytes(StandardCharsets.US_ASCII)));
    }

    // ---- the holder's presentation -------------------------------------------------------------------------------

    /** The holder's presentation of {@code credential} at {@code at}, for {@link #NONCE} and {@link #AUDIENCE}. */
    IndependentSdJwtVerifier.KeyBinding present(String credential, Instant at) throws Exception {
        return present(credential, holder, at, null, null);
    }

    /**
     * A presentation signed by {@code signer}, the KB-JWT header and claims changed by the two callbacks after the
     * defaults ({@code typ kb+jwt}, ES256; {@code iat}, {@code aud}, {@code nonce}, {@code sd_hash} under the
     * credential's {@code _sd_alg}). The holder side of the round trip: a wallet signs this, never the issuer.
     */
    static IndependentSdJwtVerifier.KeyBinding present(String credential, ECKey signer, Instant at,
                                                       Consumer<JSONObject> header, Consumer<JSONObject> claims)
            throws Exception {
        if (!credential.endsWith("~")) {
            throw new IllegalArgumentException("only a credential ending in '~' can be presented");
        }
        JSONObject payload = new JSONObject(new String(Base64.getUrlDecoder().decode(credential.split("\\.", 3)[1]),
                StandardCharsets.UTF_8));
        Object sdAlg = payload.opt("_sd_alg");
        String algorithm = sdAlg == null || "sha-256".equals(sdAlg) ? "SHA-256" : "sha-384".equals(sdAlg) ? "SHA-384"
                : "sha-512".equals(sdAlg) ? "SHA-512" : null;
        if (algorithm == null) {
            throw new IllegalArgumentException("_sd_alg " + sdAlg + " is not an RFC 9901 hash name");
        }
        JSONObject kbHeader = new JSONObject().put("typ", "kb+jwt").put("alg", "ES256");
        JSONObject kbClaims = new JSONObject().put("iat", at.getEpochSecond()).put("aud", AUDIENCE).put("nonce", NONCE)
                .put("sd_hash", digest(credential, algorithm));
        if (header != null) {
            header.accept(kbHeader);
        }
        if (claims != null) {
            claims.accept(kbClaims);
        }
        SignedJWT kbJwt = new SignedJWT(JWSHeader.parse(kbHeader.toString()), JWTClaimsSet.parse(kbClaims.toString()));
        kbJwt.sign(new ECDSASigner(signer));
        return new IndependentSdJwtVerifier.KeyBinding(credential + kbJwt.serialize(), NONCE, AUDIENCE);
    }

    // ---- key material --------------------------------------------------------------------------------------------

    static KeyPair keyPair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new java.security.spec.ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair();
    }

    @FunctionalInterface
    interface Extensions {
        void add(JcaX509v3CertificateBuilder builder) throws Exception;
    }

    /**
     * A CA (self-signed, basicConstraints cA TRUE, keyCertSign) or a leaf the fixture CA signed (no basicConstraints,
     * keyUsage digitalSignature), with optional dNSName and URI SANs.
     */
    static X509Certificate certificate(KeyPair key, String subject, KeyPair signer, boolean ca, String dnsName,
                                       String uri) throws Exception {
        return issue(key, subject, signer, ca ? subject : "CN=Fixture CA", builder -> {
            if (ca) {
                builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
                builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
            } else {
                builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
            }
            sans(builder, dnsName, uri);
        });
    }

    /** A certificate for {@code key} named {@code subject}, issued by {@code issuer} and signed by {@code signer}. */
    static X509Certificate issue(KeyPair key, String subject, KeyPair signer, String issuer, Extensions extensions)
            throws Exception {
        return issue(key, subject, signer, issuer, "SHA256withECDSA", extensions);
    }

    /** The same, signed with {@code signatureAlgorithm} (a Bouncy Castle name: SHA256withRSAandMGF1 is RSASSA-PSS). */
    static X509Certificate issue(KeyPair key, String subject, KeyPair signer, String issuer, String signatureAlgorithm,
                                 Extensions extensions) throws Exception {
        Instant now = Instant.now();
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(new X500Name(issuer),
                BigInteger.valueOf(SERIAL.incrementAndGet()), Date.from(now.minus(1, ChronoUnit.DAYS)),
                Date.from(now.plus(365, ChronoUnit.DAYS)), new X500Name(subject), key.getPublic());
        extensions.add(builder);
        BouncyCastleProvider provider = new BouncyCastleProvider();
        return new JcaX509CertificateConverter().setProvider(provider).getCertificate(builder.build(
                new JcaContentSignerBuilder(signatureAlgorithm).setProvider(provider).build(signer.getPrivate())));
    }

    static void sans(JcaX509v3CertificateBuilder builder, String dnsName, String uri) throws Exception {
        if (dnsName == null && uri == null) {
            return;
        }
        GeneralName[] names = uri == null ? new GeneralName[] {new GeneralName(GeneralName.dNSName, dnsName)}
                : dnsName == null ? new GeneralName[] {new GeneralName(GeneralName.uniformResourceIdentifier, uri)}
                : new GeneralName[] {new GeneralName(GeneralName.dNSName, dnsName),
                new GeneralName(GeneralName.uniformResourceIdentifier, uri)};
        builder.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(names));
    }

    /** A certificate's DER as the JWS {@code x5c} array holds it: standard base64, not base64url (RFC 7515 4.1.6). */
    static String certificateBase64(X509Certificate certificate) {
        try {
            return Base64.getEncoder().encodeToString(certificate.getEncoded());
        } catch (java.security.cert.CertificateEncodingException e) {
            throw new IllegalStateException(e);
        }
    }

    static String base64Url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
