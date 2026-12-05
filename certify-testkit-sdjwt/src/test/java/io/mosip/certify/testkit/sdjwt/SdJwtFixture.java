/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
package io.mosip.certify.testkit.sdjwt;

import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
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
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;

/**
 * A credential the verifier's own tests control end to end: an issuer CA, a leaf it signed (self-issued only when a test
 * asks for it), a holder key, one disclosure and a JWS the fixture signs. Nothing here is Certify's issuer code — these
 * fixtures exist so each check can be made to fail on its own code, which the samples the product emits never do.
 */
final class SdJwtFixture {

    static final String ISS = "https://issuer.example.org";
    static final String VCT = "https://issuer.example.org/vct/fixture/v1.json";
    static final String SAN_URI = ISS;

    final KeyPair caKey;
    final X509Certificate ca;
    final KeyPair issuerKey;
    final X509Certificate leaf;
    final KeyPair holderKey;
    final JWK holder;
    final String disclosure;
    final String disclosureDigest;

    SdJwtFixture() throws Exception {
        caKey = keyPair();
        ca = certificate(caKey, "CN=Fixture CA", caKey, true, null, null);
        issuerKey = keyPair();
        leaf = certificate(issuerKey, "CN=Fixture Issuer", caKey, false, "issuer.example.org", SAN_URI);
        holderKey = keyPair();
        holder = new ECKey.Builder(Curve.P_256, (java.security.interfaces.ECPublicKey) holderKey.getPublic())
                .privateKey((java.security.interfaces.ECPrivateKey) holderKey.getPrivate()).build();
        disclosure = base64Url(("[\"salt-value\",\"fullName\",\"Fixture Holder\"]").getBytes(StandardCharsets.UTF_8));
        disclosureDigest = base64Url(sha256(disclosure.getBytes(StandardCharsets.UTF_8)));
    }

    /** A credential with the fixture's own claims; the two callbacks change one side each. */
    String credential(java.util.function.Consumer<org.json.JSONObject> header, java.util.function.Consumer<org.json.JSONObject> body)
            throws Exception {
        org.json.JSONObject payload = new org.json.JSONObject();
        payload.put("iss", ISS);
        payload.put("vct", VCT);
        payload.put("cnf", new org.json.JSONObject().put("jwk", new org.json.JSONObject(holder.toPublicJWK().toJSONString())));
        payload.put("_sd", new org.json.JSONArray().put(disclosureDigest));
        payload.put("dateOfBirth", "1990-01-01");
        if (body != null) {
            body.accept(payload);
        }
        return sign(header, payload, issuerKey, leaf) + "~" + disclosure + "~";
    }

    String credential() throws Exception {
        return credential(null, null);
    }

    /** An SD-JWT with the given header and payload JSON, signed by {@code key} over {@code cert}'s x5c. */
    static String sign(java.util.function.Consumer<org.json.JSONObject> header,
                       org.json.JSONObject payload, KeyPair key, X509Certificate cert) throws Exception {
        org.json.JSONObject headerJson = new org.json.JSONObject();
        headerJson.put("typ", "dc+sd-jwt");
        headerJson.put("alg", "ES256");
        if (cert != null) {
            headerJson.put("x5c", new org.json.JSONArray().put(certificateBase64(cert)));
        }
        if (header != null) {
            header.accept(headerJson);
        }
        JWTClaimsSet claims = JWTClaimsSet.parse(payload.toString());
        SignedJWT jwt = new SignedJWT(JWSHeader.parse(headerJson.toString()), claims);
        jwt.sign(new ECDSASigner((java.security.interfaces.ECPrivateKey) key.getPrivate()));
        return jwt.serialize();
    }

    /**
     * The credential with one header member changed and the signature left as it was: the signature then fails too, which
     * is what a header mutation does. The payload bytes are untouched, so a check that reads only the payload still runs.
     */
    static String withHeader(String credential, java.util.function.Consumer<org.json.JSONObject> mutate) {
        String[] parts = credential.split("~", -1);
        String[] jws = parts[0].split("\\.");
        org.json.JSONObject header = headerOf(parts[0]);
        mutate.accept(header);
        StringBuilder out = new StringBuilder(base64Url(header.toString().getBytes(StandardCharsets.UTF_8)))
                .append('.').append(jws[1]).append('.').append(jws[2]);
        for (int i = 1; i < parts.length; i++) {
            out.append('~').append(parts[i]);
        }
        return out.toString();
    }

    /** The presentation's own signing input, for a test that tampers with one disclosed claim. */
    String presented(String credential, String nonce, String audience, Instant at) {
        return IndependentSdJwtVerifier.present(credential, holder, nonce, audience, at);
    }

    // ---- key material --------------------------------------------------------------------------------------------

    static KeyPair keyPair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new java.security.spec.ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair();
    }

    /** A certificate signed by {@code signer} (itself, when {@code ca} is true), with optional dNSName/URI SANs. */
    static X509Certificate certificate(KeyPair key, String subject, KeyPair signer, boolean ca, String dnsName,
                                       String uri) throws Exception {
        X500Name name = new X500Name(subject);
        X500Name issuer = ca ? name : new X500Name("CN=Fixture CA");
        Instant now = Instant.now();
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(issuer,
                BigInteger.valueOf(now.toEpochMilli()), Date.from(now.minus(1, ChronoUnit.DAYS)),
                Date.from(now.plus(365, ChronoUnit.DAYS)), name, key.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(ca));
        builder.addExtension(Extension.keyUsage, true,
                new KeyUsage(ca ? KeyUsage.keyCertSign : KeyUsage.digitalSignature));
        if (dnsName != null || uri != null) {
            GeneralName[] names = uri == null ? new GeneralName[] {new GeneralName(GeneralName.dNSName, dnsName)}
                    : dnsName == null ? new GeneralName[] {new GeneralName(GeneralName.uniformResourceIdentifier, uri)}
                    : new GeneralName[] {new GeneralName(GeneralName.dNSName, dnsName),
                    new GeneralName(GeneralName.uniformResourceIdentifier, uri)};
            builder.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(names));
        }
        return new JcaX509CertificateConverter().setProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider())
                .getCertificate(builder.build(new JcaContentSignerBuilder("SHA256withECDSA")
                        .setProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider()).build(signer.getPrivate())));
    }

    /** A certificate's DER as the JWS {@code x5c} array holds it: standard base64, not base64url (RFC 7515 4.1.6). */
    static String certificateBase64(X509Certificate certificate) {
        try {
            return java.util.Base64.getEncoder().encodeToString(certificate.getEncoded());
        } catch (java.security.cert.CertificateEncodingException e) {
            throw new IllegalStateException(e);
        }
    }

    static String base64Url(byte[] bytes) {
        return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    static byte[] sha256(byte[] bytes) throws Exception {
        return java.security.MessageDigest.getInstance("SHA-256").digest(bytes);
    }

    /** The header of a compact serialization, decoded, for a test that changes it without re-signing. */
    static org.json.JSONObject headerOf(String jws) {
        return new org.json.JSONObject(new String(java.util.Base64.getUrlDecoder().decode(jws.split("\\.")[0]),
                StandardCharsets.UTF_8));
    }
}
