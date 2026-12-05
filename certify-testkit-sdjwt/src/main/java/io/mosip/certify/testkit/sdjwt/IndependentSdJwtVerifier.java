/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
package io.mosip.certify.testkit.sdjwt;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.mosip.certify.testkit.mdoc.VerificationReport;
import kotlin.coroutines.Continuation;
import kotlin.coroutines.EmptyCoroutineContext;
import kotlin.jvm.functions.Function1;
import kotlin.jvm.functions.Function2;
import kotlinx.coroutines.BuildersKt;
import kotlinx.coroutines.CoroutineScope;
import kotlinx.io.bytestring.ByteStringKt;
import org.json.JSONArray;
import org.json.JSONObject;
import org.multipaz.crypto.Algorithm;
import org.multipaz.crypto.Crypto;
import org.multipaz.crypto.EcCurve;
import org.multipaz.crypto.EcPublicKey;
import org.multipaz.crypto.EcPublicKeyDoubleCoordinate;
import org.multipaz.crypto.JsonWebSignature;
import org.multipaz.crypto.X509Cert;
import org.multipaz.crypto.X509CertChain;
import org.multipaz.sdjwt.Disclosure;
import org.multipaz.sdjwt.SdJwt;
import org.multipaz.sdjwt.SdJwtKb;

import java.io.ByteArrayInputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.Collections;
import java.util.Date;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * An SD-JWT VC verifier built on a library Certify does not maintain, so a formatter change cannot make its own tests
 * pass by agreeing with itself: OpenWallet Foundation <b>Multipaz</b> 0.102.0 reads the compact serialization, hashes the
 * disclosures, verifies the issuer JWS and a key-binding JWT, and parses the {@code x5c} chain; the JDK PKIX validator
 * anchors the chain at the issuer's trust anchor.
 *
 * <p><b>Which libraries may not be oracles.</b> Authlete {@code sd-jwt} <i>builds</i> the issuer's SD-JWTs (finding F17
 * in {@code docs/design/21-national-id-and-trust-samples.md}), and Nimbus is the issuer's own JWS library, so neither
 * can verify them here. Multipaz is the only SD-JWT implementation on this classpath; Nimbus appears solely on the
 * <i>holder</i> side of the KB-JWT round trip, where a test signs a wallet presentation. Reading the header and the
 * payload off the wire is JSON and base64url only — no cryptography, and nothing the issuer's code could agree with.
 *
 * <p>Every rule becomes a named check in a {@link VerificationReport} ({@link #CHECKS}), and every problem a check finds
 * carries a stable code from {@link #PROBLEM_CODES} ({@code x5c.san:issMismatch}, {@code cnf:notJwk}), so an accepted gap
 * names the one defect it accepts and cannot hide another one inside the same check
 * ({@link io.mosip.certify.testkit.mdoc.AcceptedGaps}). Clause by clause: SD-JWT (draft-ietf-oauth-selective-disclosure-jwt,
 * RFC 9901) for the compact serialization, {@code _sd}/{@code _sd_alg} and the KB-JWT; SD-JWT VC
 * (draft-ietf-oauth-sd-jwt-vc) for {@code vct}, {@code cnf} and the {@code iss}/SAN rule; RFC 7800 for {@code cnf};
 * HAIP for the asymmetric-only algorithm set and the anchor-free {@code x5c}; draft-ietf-oauth-status-list for
 * {@code status.status_list}.
 *
 * <p>See {@code docs/design/21-national-id-and-trust-samples.md} section 5.3 (N-02a, gap G50). Multipaz is pinned in the
 * parent POM; its Kotlin dependencies stay inside {@code certify-testkit-sdjwt}.
 */
public final class IndependentSdJwtVerifier {

    public static final String CHECK_COMPACT = "sdjwt.compact";
    public static final String CHECK_TYP = "sdjwt.header.typ";
    public static final String CHECK_ALG = "sdjwt.header.alg";
    public static final String CHECK_X5C = "sdjwt.x5c";
    public static final String CHECK_NO_SELF_SIGNED = "x5c.noSelfSigned";
    public static final String CHECK_SIGNATURE = "sdjwt.signature";
    public static final String CHECK_ANCHOR = "x5c.anchor";
    public static final String CHECK_SAN = "x5c.san";
    public static final String CHECK_DISCLOSURES = "sdjwt.disclosures";
    public static final String CHECK_VCT = "sdjwt.vct";
    public static final String CHECK_CNF = "cnf";
    public static final String CHECK_VALIDITY = "sdjwt.validity";
    public static final String CHECK_STATUS = "sdjwt.status";
    public static final String CHECK_KB = "sdjwt.kb";

    /** Every check, in report order. A credential that cannot be split at all reports all of them as failed. */
    public static final List<String> CHECKS = List.of(CHECK_COMPACT, CHECK_TYP, CHECK_ALG, CHECK_X5C,
            CHECK_NO_SELF_SIGNED, CHECK_SIGNATURE, CHECK_ANCHOR, CHECK_SAN, CHECK_DISCLOSURES, CHECK_VCT, CHECK_CNF,
            CHECK_VALIDITY, CHECK_STATUS, CHECK_KB);

    /**
     * The problem codes each check reports. A code ending in {@code :*} takes a parameter (a certificate index, a
     * {@code pkix} reason). These are the only codes a {@code .gaps} line may name; N-02b's Python verifier carries the
     * same table.
     */
    public static final Map<String, List<String>> PROBLEM_CODES = problemCodes();

    /** Reported when a check throws unexpectedly; a harness defect or a malformed input, never an accepted gap. */
    public static final String ERROR = "error";
    /** Reported by every check when the credential cannot be split into an issuer JWS and disclosures. */
    public static final String NOT_RUN = "notRun";

    /** HAIP and SD-JWT VC: asymmetric algorithms only. {@code none} and the HMAC family are never acceptable. */
    public static final List<String> ALLOWED_ALGS = List.of("ES256", "ES384", "ES512", "EdDSA");
    private static final Set<String> KNOWN_SD_ALGS = Set.of("sha-256", "sha-384", "sha-512");
    private static final String DID_JWK_PREFIX = "did:jwk:";
    private static final String KB_TYP = "kb+jwt";
    /** iat may lead the verifier's clock this far: the samples are signed by a host whose clock may lead the test's. */
    private static final long CLOCK_SKEW_SECONDS = 60;
    private static final Pattern CODE = Pattern.compile("([A-Za-z][A-Za-z0-9]*)(?::([A-Za-z0-9_.\\-/]+))?");
    /** A subject CN that names a host: at least two labels of host characters. */
    private static final Pattern DNS_NAME = Pattern.compile(
            "[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+");

    private static Map<String, List<String>> problemCodes() {
        Map<String, List<String>> codes = new LinkedHashMap<>();
        codes.put(CHECK_COMPACT, List.of("notCompact", "noTrailingTilde", "emptyDisclosure"));
        codes.put(CHECK_TYP, List.of("missing", "wrong"));
        codes.put(CHECK_ALG, List.of("missing", "notAllowed"));
        codes.put(CHECK_X5C, List.of("missing", "notArray", "empty", "unreadable"));
        codes.put(CHECK_NO_SELF_SIGNED, List.of("selfSigned:*"));
        codes.put(CHECK_SIGNATURE, List.of("noCertificate", "invalid"));
        codes.put(CHECK_ANCHOR, List.of("noAnchorSupplied", "onlyAnchor", "notIssuedBy:*", "notAnchored", "notValidAt:*",
                "pkix:*"));
        codes.put(CHECK_SAN, List.of("noIss", "issMismatch"));
        codes.put(CHECK_DISCLOSURES, List.of("unknownSdAlg", "nonString", "notDisclosure", "orphan", "duplicateDigest"));
        codes.put(CHECK_VCT, List.of("missing", "notText"));
        codes.put(CHECK_CNF, List.of("missing", "notObject", "notJwk", "privateKey", "notTheHolderKey"));
        codes.put(CHECK_VALIDITY, List.of("iatNotNumber", "iatFuture", "expNotNumber", "expBeforeIat"));
        codes.put(CHECK_STATUS, List.of("notObject", "noStatusList", "idxNotInteger", "idxNegative", "uriMissing",
                "uriNotHttps"));
        codes.put(CHECK_KB, List.of("notPresentation", "missing", "typ", "alg", "sdHashMismatch", "nonceMismatch",
                "audMismatch", "iatMissing", "iatFuture", "signatureInvalid", "multipaz"));
        if (!List.copyOf(codes.keySet()).equals(CHECKS)) {
            throw new IllegalStateException("PROBLEM_CODES must list every check in report order");
        }
        return Collections.unmodifiableMap(codes);
    }

    /** True when {@code code} is one {@code check} reports: a registered code, or a parameterised one with its parameter. */
    public static boolean isProblemCode(String check, String code) {
        List<String> codes = PROBLEM_CODES.get(check);
        Matcher matcher = code == null ? null : CODE.matcher(code);
        if (codes == null || matcher == null || !matcher.matches()) {
            return false;
        }
        return matcher.group(2) == null ? codes.contains(code) : codes.contains(matcher.group(1) + ":*");
    }

    /**
     * Verifies an SD-JWT VC as a wallet received it.
     *
     * @param compactSerialization the credential exactly as issued ({@code <jws>~<disclosure>...~}, or a presentation
     *                             whose last segment is a KB-JWT)
     * @param holder               the holder public key the issuance proof carried, or {@code null} when unknown
     * @param anchor               the issuer's trust anchor, when the deployment has one: an anchor-free {@code x5c}
     *                             (HAIP) never carries it, so it is supplied out of band
     */
    public VerificationReport verify(String compactSerialization, JWK holder, Optional<X509Certificate> anchor,
                                     Instant at, Options options) {
        Doc doc;
        try {
            doc = Doc.parse(compactSerialization);
        } catch (Throwable e) {
            rethrowIfFatal(e);
            String reason = "not run: the credential could not be split (" + describe(e) + ")";
            List<VerificationReport.Check> unparsed = new ArrayList<>();
            for (String name : CHECKS) {
                unparsed.add(name.equals(CHECK_COMPACT) ? VerificationReport.Check.fail(name, "notCompact", describe(e))
                        : VerificationReport.Check.fail(name, NOT_RUN, reason));
            }
            return new VerificationReport(unparsed);
        }
        List<VerificationReport.Check> checks = new ArrayList<>();
        checks.add(run(CHECK_COMPACT, doc::structure));
        checks.add(run(CHECK_TYP, p -> doc.typ(p, options)));
        checks.add(run(CHECK_ALG, doc::alg));
        checks.add(run(CHECK_X5C, doc::x5c));
        checks.add(run(CHECK_NO_SELF_SIGNED, doc::noSelfSigned));
        checks.add(run(CHECK_SIGNATURE, doc::signature));
        checks.add(run(CHECK_ANCHOR, p -> doc.anchor(p, anchor, at)));
        checks.add(run(CHECK_SAN, doc::san));
        checks.add(run(CHECK_DISCLOSURES, doc::disclosures));
        checks.add(run(CHECK_VCT, doc::vct));
        checks.add(run(CHECK_CNF, p -> doc.cnf(p, holder)));
        checks.add(run(CHECK_VALIDITY, p -> doc.validity(p, at)));
        checks.add(run(CHECK_STATUS, doc::status));
        checks.add(run(CHECK_KB, p -> doc.keyBinding(p, at)));
        return new VerificationReport(checks);
    }

    /**
     * Verifies a key-binding presentation: the issuer's part as received plus a {@code kb+jwt}. The KB-JWT is held to its
     * own header ({@code typ kb+jwt}, an allowed {@code alg}), its claims ({@code iat}, {@code aud}, {@code nonce},
     * {@code sd_hash} over the presentation) and its signature by the holder key; when the credential's {@code cnf}
     * carries a JWK, Multipaz's own {@code SdJwtKb.verify} is the second opinion on the same presentation, and it is what
     * rejects a wrong nonce, audience or sd_hash.
     */
    public VerificationReport verifyKb(String presentation, JWK holder, String nonce, String audience, Instant at) {
        return new VerificationReport(List.of(run(CHECK_KB, p -> {
            Presentation kb;
            try {
                kb = Presentation.split(presentation);
            } catch (Throwable e) {
                rethrowIfFatal(e);
                p.add("notPresentation", "the presentation does not split into a credential and a kb+jwt: " + describe(e));
                return null;
            }
            return kb.verify(p, holder, nonce, audience, at);
        })));
    }

    /**
     * The presentation a wallet sends: the credential as issued (trailing {@code ~} included) plus a {@code kb+jwt}
     * signed by {@code holder} over {@code sd_hash}. Signing a presentation is the holder's side, never the issuer's.
     */
    public static String present(String credential, JWK holder, String nonce, String audience, Instant at) {
        String trimmed = credential == null ? "" : credential.strip();
        if (trimmed.split("~", -1)[0].split("\\.", -1).length != 3) {
            throw new IllegalArgumentException("not an SD-JWT compact serialization: the first segment is not a JWS");
        }
        String presentation = trimmed.endsWith("~") ? trimmed : trimmed + "~";
        Algorithm digest = digestAlgorithmOf(presentation);
        String sdHash = base64Url(await(c -> Crypto.INSTANCE.digest(digest, utf8(presentation), c)));
        ECKey ec;
        try {
            ec = holder.toECKey();
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("the KB-JWT round trip signs with an EC holder key; got "
                    + holder.getKeyType(), e);
        }
        try {
            JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.ES256).type(new JOSEObjectType(KB_TYP)).build();
            JWTClaimsSet claims = new JWTClaimsSet.Builder()
                    .audience(audience)
                    .issueTime(Date.from(at))
                    .claim("nonce", nonce)
                    .claim("sd_hash", sdHash)
                    .build();
            SignedJWT kbJwt = new SignedJWT(header, claims);
            kbJwt.sign(new ECDSASigner(ec));
            return presentation + kbJwt.serialize();
        } catch (com.nimbusds.jose.JOSEException e) {
            throw new IllegalStateException("cannot sign the KB-JWT", e);
        }
    }

    // ---- the check runner ----------------------------------------------------------------------------------------

    @FunctionalInterface
    interface Probe {
        /** Adds every problem it finds to {@code problems} and returns what it verified when there is none. */
        String run(Problems problems) throws Exception;
    }

    /** The problems one check found, by code, in the order found; the same code twice keeps both messages. */
    static final class Problems {

        private final String check;
        private final Map<String, String> found = new LinkedHashMap<>();

        Problems(String check) {
            this.check = check;
        }

        void add(String code, String message) {
            if (!ERROR.equals(code) && !isProblemCode(check, code)) {
                throw new IllegalStateException("the harness reports the unregistered problem code " + check + ":" + code
                        + "; add it to IndependentSdJwtVerifier.PROBLEM_CODES");
            }
            found.merge(code, message, (a, b) -> a.equals(b) ? a : a + "; " + b);
        }

        boolean isEmpty() {
            return found.isEmpty();
        }

        List<VerificationReport.Problem> list() {
            return found.entrySet().stream()
                    .map(entry -> new VerificationReport.Problem(entry.getKey(), entry.getValue())).toList();
        }
    }

    /**
     * Runs one check. Anything a check throws is that check's {@code error} problem, so one bad credential cannot take
     * the report down; only a VM failure that leaves nothing to report on propagates.
     */
    static VerificationReport.Check run(String name, Probe probe) {
        Problems problems = new Problems(name);
        String message = null;
        try {
            message = probe.run(problems);
        } catch (Throwable e) {
            rethrowIfFatal(e);
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            problems.add(ERROR, describe(e));
        }
        return problems.isEmpty() ? VerificationReport.Check.pass(name, message)
                : VerificationReport.Check.fail(name, problems.list());
    }

    private static void rethrowIfFatal(Throwable e) {
        if (e instanceof VirtualMachineError fatal && !(e instanceof StackOverflowError)) {
            throw fatal;
        }
    }

    static String describe(Throwable e) {
        return e.getMessage() == null ? e.getClass().getName() : e.getClass().getSimpleName() + ": " + e.getMessage();
    }

    static <T> T await(Function<Continuation<? super T>, Object> block) {
        Function2<CoroutineScope, Continuation<? super T>, Object> runner = new Function2<>() {
            @Override
            public Object invoke(CoroutineScope scope, Continuation<? super T> continuation) {
                return block.apply(continuation);
            }
        };
        try {
            @SuppressWarnings("unchecked")
            T result = (T) BuildersKt.runBlocking(EmptyCoroutineContext.INSTANCE, runner);
            return result;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("interrupted while verifying with Multipaz", e);
        }
    }

    /** Multipaz's JWS verification, whose checked signature failure a probe reports as its own problem. */
    private static void verifyJws(String compact, org.multipaz.crypto.PublicKey key) {
        await(c -> {
            try {
                return JsonWebSignature.INSTANCE.verify(compact, key, c);
            } catch (org.multipaz.crypto.SignatureVerificationException e) {
                throw new IllegalStateException(describe(e), e);
            }
        });
    }

    /** Multipaz's own {@code SdJwtKb.verify}: sd_hash, nonce, audience, iat and the KB signature against cnf.jwk. */
    private static void verifyKeyBinding(SdJwtKb kb, org.multipaz.crypto.PublicKey issuerKey,
                                         Function1<String, Boolean> nonceCheck,
                                         Function1<String, Boolean> audienceCheck,
                                         Function1<kotlin.time.Instant, Boolean> iatCheck) {
        await(c -> kb.verify(issuerKey, nonceCheck, audienceCheck, iatCheck, List.of(), c));
    }

    // ---- helpers -------------------------------------------------------------------------------------------------

    static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    static String base64Url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    static String text(JSONObject object, String name) {
        if (object == null || !object.has(name) || object.isNull(name)) {
            return null;
        }
        Object value = object.get(name);
        return value instanceof String string ? string : null;
    }

    /** A numeric date, or null when the member is absent or not an integer. */
    static Long numericDate(JSONObject object, String name) {
        if (object == null || !object.has(name) || object.isNull(name)) {
            return null;
        }
        Object value = object.get(name);
        if (value instanceof Number number) {
            double asDouble = number.doubleValue();
            return asDouble == Math.rint(asDouble) ? number.longValue() : null;
        }
        return null;
    }

    private static Algorithm digestAlgorithmOf(String presentation) {
        try {
            String payload = presentation.split("~", -1)[0].split("\\.")[1];
            String sdAlg = text(new JSONObject(new String(Base64.getUrlDecoder().decode(payload),
                    StandardCharsets.UTF_8)), "_sd_alg");
            return switch (sdAlg == null ? "sha-256" : sdAlg) {
                case "sha-384" -> Algorithm.SHA384;
                case "sha-512" -> Algorithm.SHA512;
                default -> Algorithm.SHA256;
            };
        } catch (RuntimeException e) {
            return Algorithm.SHA256;
        }
    }

    /** An EC public key as Multipaz's {@code EcPublicKey}, for the holder and the KB-JWT. */
    static EcPublicKey multipazKey(JWK holder) {
        ECKey ec = holder.toECKey();
        EcCurve curve = switch (ec.getCurve().getName()) {
            case "P-256" -> EcCurve.P256;
            case "P-384" -> EcCurve.P384;
            case "P-521" -> EcCurve.P521;
            default -> throw new IllegalArgumentException("unsupported holder curve " + ec.getCurve().getName());
        };
        return ecKey(curve, ec.getX().decode(), ec.getY().decode());
    }

    /**
     * The same for a certificate's key. Multipaz's own {@code x5c} reader is preferred (it also reads an OKP leaf); this
     * is the fallback for a credential Multipaz refuses, so that one defect does not silence the signature check.
     */
    static EcPublicKey multipazKey(PublicKey key) {
        if (!(key instanceof ECPublicKey ec)) {
            throw new IllegalArgumentException("not an EC public key: " + key.getAlgorithm());
        }
        int bits = ec.getParams().getCurve().getField().getFieldSize();
        EcCurve curve = switch (bits) {
            case 256 -> EcCurve.P256;
            case 384 -> EcCurve.P384;
            case 521 -> EcCurve.P521;
            default -> throw new IllegalArgumentException("unsupported curve of " + bits + " bits");
        };
        return ecKey(curve, ec.getW().getAffineX().toByteArray(), ec.getW().getAffineY().toByteArray());
    }

    private static EcPublicKey ecKey(EcCurve curve, byte[] x, byte[] y) {
        int size = (curve.getBitSize() + 7) / 8;
        return new EcPublicKeyDoubleCoordinate(curve, fixedLength(x, size), fixedLength(y, size));
    }

    private static byte[] fixedLength(byte[] coordinate, int size) {
        byte[] out = new byte[size];
        int copy = Math.min(coordinate.length, size);
        System.arraycopy(coordinate, coordinate.length - copy, out, size - copy, copy);
        return out;
    }

    static String shorten(String value) {
        if (value == null) {
            return "null";
        }
        return value.length() <= 24 ? value : value.substring(0, 21) + "...";
    }

    // ---- the parsed credential -----------------------------------------------------------------------------------

    /** A parsed SD-JWT: the wire split and decoded once; every rule is a check on it. */
    static final class Doc {

        private final String text;
        private final String issuerJws;
        private final JSONObject header;
        private final JSONObject payload;
        private final List<String> disclosures;
        private final String kbJwt;
        private final String presentation;
        private final boolean trailingTilde;
        private final List<String> structureProblems = new ArrayList<>();
        private final List<X509Certificate> certificates = new ArrayList<>();
        private String x5cProblem;
        private Algorithm digestAlgorithm = Algorithm.SHA256;
        private String sdAlgName = "sha-256";
        /** Multipaz's model of the same bytes, or why it refused them: the {@code sdjwt.compact} check. */
        private SdJwt multipaz;
        private String multipazFailure;

        private Doc(String text, String issuerJws, JSONObject header, JSONObject payload, List<String> disclosures,
                    String kbJwt, boolean trailingTilde) {
            this.text = text;
            this.issuerJws = issuerJws;
            this.header = header;
            this.payload = payload;
            this.disclosures = List.copyOf(disclosures);
            this.kbJwt = kbJwt;
            this.trailingTilde = trailingTilde;
            StringBuilder builder = new StringBuilder(issuerJws).append('~');
            disclosures.forEach(disclosure -> builder.append(disclosure).append('~'));
            this.presentation = builder.toString();
        }

        /** Splits the received text: the only failures here are a text that is not an SD-JWT at all. */
        static Doc parse(String received) {
            String text = received == null ? "" : received.strip();
            String[] parts = text.split("~", -1);
            if (parts.length == 0 || parts[0].isEmpty() || parts[0].split("\\.", -1).length != 3) {
                throw new IllegalArgumentException("not <jws>~<disclosure>...~: the first segment is not a JWS");
            }
            boolean trailing = text.endsWith("~");
            String kbJwt = null;
            int end = parts.length;
            if (trailing) {
                end = parts.length - 1;
            } else if (parts.length > 1 && parts[parts.length - 1].split("\\.", -1).length == 3) {
                kbJwt = parts[parts.length - 1];
                end = parts.length - 1;
            }
            List<String> disclosures = new ArrayList<>();
            List<String> structureProblems = new ArrayList<>();
            for (int i = 1; i < end; i++) {
                if (parts[i].isEmpty()) {
                    structureProblems.add("emptyDisclosure");
                } else {
                    disclosures.add(parts[i]);
                }
            }
            if (!trailing && kbJwt == null) {
                structureProblems.add("noTrailingTilde");
            }
            Doc doc = new Doc(text, parts[0], json(parts[0], 0), json(parts[0], 1), disclosures, kbJwt, trailing);
            doc.structureProblems.addAll(structureProblems);
            doc.readOptional();
            return doc;
        }

        private static JSONObject json(String jws, int index) {
            try {
                String segment = jws.split("\\.", -1)[index];
                return new JSONObject(new String(Base64.getUrlDecoder().decode(segment), StandardCharsets.UTF_8));
            } catch (RuntimeException e) {
                throw new IllegalArgumentException("segment " + index + " of the issuer JWS is not base64url JSON: "
                        + describe(e), e);
            }
        }

        /** Everything the checks share that a defect can spoil: {@code _sd_alg}, the x5c, Multipaz's own read. */
        private void readOptional() {
            String sdAlg = text(payload, "_sd_alg");
            if (sdAlg != null) {
                sdAlgName = sdAlg;
                digestAlgorithm = switch (sdAlg) {
                    case "sha-256" -> Algorithm.SHA256;
                    case "sha-384" -> Algorithm.SHA384;
                    case "sha-512" -> Algorithm.SHA512;
                    default -> null;
                };
            }
            JSONArray x5c = header.optJSONArray("x5c");
            if (x5c != null) {
                for (int i = 0; i < x5c.length(); i++) {
                    try {
                        certificates.add((X509Certificate) CertificateFactory.getInstance("X.509")
                                .generateCertificate(new ByteArrayInputStream(Base64.getDecoder().decode(x5c.getString(i)))));
                    } catch (GeneralSecurityException | RuntimeException e) {
                        x5cProblem = "x5c entry " + i + " is not a DER certificate: " + describe(e);
                        certificates.clear();
                        break;
                    }
                }
            }
            try {
                multipaz = await(c -> SdJwt.Companion.fromCompactSerialization(presentation, c));
            } catch (Throwable e) {
                rethrowIfFatal(e);
                multipazFailure = describe(e);
            }
        }

        /** Multipaz's own {@code x5c} model, which also reads an OKP leaf certificate Multipaz parsed. */
        private org.multipaz.crypto.PublicKey multipazLeafKey() {
            X509CertChain chain = multipaz == null ? null : multipaz.getX5c();
            if (chain == null || chain.getCertificates().isEmpty()) {
                return null;
            }
            X509Cert leaf = chain.getCertificates().get(0);
            return leaf.getPublicKey();
        }

        // ---- check 1 ---------------------------------------------------------------------------------------------

        /** The compact serialization: the trailing {@code ~}, no empty segment, and Multipaz reads it. */
        String structure(Problems problems) {
            if (structureProblems.contains("noTrailingTilde")) {
                problems.add("noTrailingTilde", "the presentation ends without '~' and without a kb+jwt: a wallet cannot "
                        + "tell where the disclosures end");
            }
            if (structureProblems.contains("emptyDisclosure")) {
                problems.add("emptyDisclosure", "the presentation has an empty segment ('~~'): an empty disclosure is not "
                        + "a base64url disclosure");
            }
            if (multipazFailure != null) {
                problems.add("notCompact", "Multipaz SdJwt.fromCompactSerialization refuses the presentation: " + multipazFailure);
                return null;
            }
            return "Multipaz reads the issuer JWS and " + disclosures.size() + " disclosure(s)"
                    + (kbJwt == null ? ", trailing '~'" : " plus a kb+jwt");
        }

        // ---- check 2 ---------------------------------------------------------------------------------------------

        /** The header {@code typ} the surface declares. */
        String typ(Problems problems, Options options) {
            String typ = text(header, "typ");
            if (typ == null) {
                problems.add("missing", "the JWS header carries no typ; SD-JWT VC wants dc+sd-jwt (draft-13 vc+sd-jwt)");
                return null;
            }
            String bare = typ.startsWith("application/") ? typ.substring("application/".length()) : typ;
            if (!bare.equals(options.expectedTyp())) {
                problems.add("wrong", "typ is " + typ + "; this surface declares " + options.expectedTyp()
                        + " (a draft-13 vc+sd-jwt typ on an /oid4vci credential is the 0.14.0 alias leaking through)");
                return null;
            }
            return "typ " + typ;
        }

        // ---- check 3 ---------------------------------------------------------------------------------------------

        /** The signature algorithm, from the asymmetric allow-list (never none, never HS*). */
        String alg(Problems problems) {
            String alg = text(header, "alg");
            if (alg == null) {
                problems.add("missing", "the JWS header carries no alg");
                return null;
            }
            if (!ALLOWED_ALGS.contains(alg)) {
                problems.add("notAllowed", "alg " + alg + " is not one of " + ALLOWED_ALGS
                        + "; HAIP allows asymmetric algorithms only, so none and the HMAC family are never acceptable");
                return null;
            }
            return "alg " + alg;
        }

        // ---- check 4 ---------------------------------------------------------------------------------------------

        /** {@code x5c} present and readable, leaf first (the signature and chain checks hold the order). */
        String x5c(Problems problems) {
            JSONArray x5c = header.optJSONArray("x5c");
            if (!header.has("x5c")) {
                problems.add("missing", "the JWS header carries no x5c: a wallet cannot build the issuer's key from the "
                        + "credential (HAIP SD-JWT VC: x5c present, no anchor)");
                return null;
            }
            if (x5c == null) {
                problems.add("notArray", "x5c is not an array of base64-encoded certificates: " + header.get("x5c"));
                return null;
            }
            if (x5c.isEmpty()) {
                problems.add("empty", "x5c is an empty array");
                return null;
            }
            if (x5cProblem != null) {
                problems.add("unreadable", x5cProblem);
                return null;
            }
            return "x5c carries " + certificates.size() + " certificate(s), leaf "
                    + certificates.get(0).getSubjectX500Principal();
        }

        // ---- check 5 ---------------------------------------------------------------------------------------------

        /** No self-signed certificate in {@code x5c} (HAIP: the trust anchor stays out of the credential). */
        String noSelfSigned(Problems problems) {
            for (int i = 0; i < certificates.size(); i++) {
                X509Certificate certificate = certificates.get(i);
                if (certificate.getSubjectX500Principal().equals(certificate.getIssuerX500Principal())) {
                    problems.add("selfSigned:" + i, "x5c certificate " + i + " (" + certificate.getSubjectX500Principal()
                            + ") is self-issued (HAIP: the anchor must not be in x5c)");
                }
            }
            return certificates.isEmpty() ? "no x5c certificate to inspect" : "no self-signed certificate in x5c";
        }

        // ---- check 6 ---------------------------------------------------------------------------------------------

        /** The issuer JWS verifies with the x5c leaf, through Multipaz's JWS implementation. */
        String signature(Problems problems) {
            org.multipaz.crypto.PublicKey key = multipazLeafKey();
            if (key == null) {
                if (certificates.isEmpty()) {
                    problems.add("noCertificate", "no x5c leaf certificate to verify the issuer JWS with");
                    return null;
                }
                try {
                    key = multipazKey(certificates.get(0).getPublicKey());
                } catch (RuntimeException e) {
                    problems.add("noCertificate", "the x5c leaf key cannot be used by Multipaz: " + describe(e));
                    return null;
                }
            }
            try {
                verifyJws(issuerJws, key);
            } catch (Throwable e) {
                rethrowIfFatal(e);
                problems.add("invalid", "Multipaz JsonWebSignature.verify rejects the issuer JWS under the x5c leaf: "
                        + describe(e));
                return null;
            }
            return "verified " + text(header, "alg") + " over the signing input with the x5c leaf"
                    + (certificates.isEmpty() ? "" : " " + certificates.get(0).getSubjectX500Principal());
        }

        // ---- check 7 ---------------------------------------------------------------------------------------------

        /** Every certificate issued by the next, the last by the supplied anchor, then JDK PKIX. */
        String anchor(Problems problems, Optional<X509Certificate> supplied, Instant at) {
            if (supplied.isEmpty()) {
                problems.add("noAnchorSupplied", "no trust anchor supplied: the chain-to-anchor decision cannot be made "
                        + "(HAIP keeps the anchor out of x5c, so the verifier must be given it)");
                return null;
            }
            X509Certificate anchor = supplied.get();
            if (certificates.isEmpty()) {
                problems.add("pkix:UNSPECIFIED", "x5c carries no certificate to chain to " + anchor.getSubjectX500Principal());
                return null;
            }
            List<X509Certificate> path = new ArrayList<>(certificates);
            if (path.get(path.size() - 1).equals(anchor)) {
                path.remove(path.size() - 1);
            }
            if (path.isEmpty()) {
                problems.add("onlyAnchor", "x5c carries only the anchor");
                return null;
            }
            for (int i = 0; i + 1 < path.size(); i++) {
                if (!issuedBy(path.get(i), path.get(i + 1))) {
                    problems.add("notIssuedBy:" + i, "x5c certificate " + i + " is not issued by certificate " + (i + 1));
                }
            }
            if (!issuedBy(path.get(path.size() - 1), anchor)) {
                problems.add("notAnchored", path.get(path.size() - 1).getSubjectX500Principal() + " is not issued by the "
                        + "anchor " + anchor.getSubjectX500Principal());
            }
            for (int i = 0; i < path.size(); i++) {
                if (!validAt(path.get(i), at)) {
                    problems.add("notValidAt:" + i, path.get(i).getSubjectX500Principal() + " is not valid at " + at);
                }
            }
            if (!validAt(anchor, at)) {
                problems.add("notValidAt:anchor", "the anchor " + anchor.getSubjectX500Principal() + " is not valid at " + at);
            }
            try {
                PKIXParameters parameters = new PKIXParameters(Set.of(new TrustAnchor(anchor, null)));
                parameters.setRevocationEnabled(false);
                parameters.setDate(Date.from(at));
                CertPathValidator.getInstance("PKIX").validate(CertificateFactory.getInstance("X.509")
                        .generateCertPath(new ArrayList<java.security.cert.Certificate>(path)), parameters);
            } catch (CertPathValidatorException e) {
                problems.add("pkix:" + e.getReason(), "JDK PKIX: " + describe(e));
            } catch (GeneralSecurityException e) {
                problems.add("pkix:UNSPECIFIED", "JDK PKIX: " + describe(e));
            }
            return "x5c validates to " + anchor.getSubjectX500Principal() + " at " + at;
        }

        // ---- check 8 ---------------------------------------------------------------------------------------------

        /**
         * {@code iss} against the names the leaf carries. A URI SAN equal to {@code iss} passes; otherwise {@code iss}'s
         * host must equal a dNSName SAN. A leaf with no URI/dNSName SAN makes its claim through a subject CN that is a
         * DNS name (the pre-SAN practice keymanager's {@code CN=www.example.com} still follows, and the reason N-03
         * replaces it); a CN that cannot be a host name claims no host, so there is nothing to contradict {@code iss}.
         */
        String san(Problems problems) {
            String iss = text(payload, "iss");
            if (iss == null) {
                problems.add("noIss", "the payload carries no iss; nothing names the issuer whose key signed it");
                return null;
            }
            if (certificates.isEmpty()) {
                problems.add("issMismatch", "no x5c leaf certificate to compare iss with");
                return null;
            }
            URI uri;
            try {
                uri = new URI(iss);
            } catch (Exception e) {
                problems.add("issMismatch", "iss " + iss + " is not a URI: " + describe(e));
                return null;
            }
            String host = uri.getHost();
            Set<String> uriSans = new LinkedHashSet<>();
            Set<String> dnsSans = new LinkedHashSet<>();
            Collection<List<?>> names;
            try {
                names = certificates.get(0).getSubjectAlternativeNames();
            } catch (java.security.cert.CertificateParsingException e) {
                problems.add("issMismatch", "the leaf's subjectAltName cannot be read: " + describe(e));
                return null;
            }
            if (names != null) {
                for (List<?> name : names) {
                    if (name.size() < 2 || !(name.get(0) instanceof Integer type) || !(name.get(1) instanceof String value)) {
                        continue;
                    }
                    if (type == 6) {
                        uriSans.add(value);
                    } else if (type == 2) {
                        dnsSans.add(value);
                    }
                }
            }
            if (uriSans.contains(iss)) {
                return "iss " + iss + " is a URI SAN of the leaf";
            }
            if (host != null && dnsSans.stream().anyMatch(name -> name.equalsIgnoreCase(host))) {
                return "the host of iss (" + host + ") is a dNSName SAN of the leaf";
            }
            if (!uriSans.isEmpty() || !dnsSans.isEmpty()) {
                problems.add("issMismatch", "iss " + iss + " matches no name the leaf carries (URI SANs " + uriSans
                        + ", dNSName SANs " + dnsSans + ")");
                return null;
            }
            String hostClaim = claimedHost(commonName(certificates.get(0)));
            if (hostClaim != null) {
                if (host != null && hostClaim.equalsIgnoreCase(host)) {
                    return "no SAN; the subject CN names the host of iss (" + hostClaim + ")";
                }
                problems.add("issMismatch", "the leaf names " + hostClaim + " in its subject CN (it has no SAN) but iss is "
                        + iss + ": the certificate does not belong to the issuer identifier it signs for");
                return null;
            }
            return "the leaf carries no SAN and a subject CN that is not a DNS name, so nothing contradicts iss (" + iss
                    + "); N-03's issuer CA profile puts a URI SAN equal to iss and a dNSName SAN of its host in the leaf";
        }

        // ---- check 9 ---------------------------------------------------------------------------------------------

        /**
         * Every disclosure hashes, under {@code _sd_alg}, into exactly one {@code _sd} digest. A disclosure no
         * {@code _sd} array carries is an orphan; a digest that appears twice addresses two things at once.
         */
        String disclosures(Problems problems) {
            String declared = text(payload, "_sd_alg");
            if (declared != null && !KNOWN_SD_ALGS.contains(declared)) {
                problems.add("unknownSdAlg", "_sd_alg " + declared + " is not one of " + KNOWN_SD_ALGS);
            }
            if (digestAlgorithm == null) {
                return null; // unknown _sd_alg: no digest can be computed, and that is the problem reported
            }
            Map<String, Integer> digests = new TreeMap<>();
            collectDigests(payload, digests, problems);
            for (String disclosure : disclosures) {
                Disclosure parsed;
                try {
                    parsed = Disclosure.Companion.fromDisclosureString(disclosure);
                } catch (Throwable e) {
                    rethrowIfFatal(e);
                    problems.add("notDisclosure", "the segment " + shorten(disclosure) + " is not a [salt, name, value] "
                            + "disclosure: " + describe(e));
                    continue;
                }
                String digest;
                try {
                    digest = await(c -> parsed.calculateDigest(digestAlgorithm, c));
                } catch (Throwable e) {
                    rethrowIfFatal(e);
                    problems.add("notDisclosure", "Multipaz cannot hash the disclosure of " + parsed.getClaimName() + ": "
                            + describe(e));
                    continue;
                }
                if (digests.getOrDefault(digest, 0) == 0) {
                    problems.add("orphan", "the disclosure of " + parsed.getClaimName() + " (digest " + shorten(digest)
                            + ") is in no _sd array: no verifier can match it to a claim");
                }
            }
            for (Map.Entry<String, Integer> entry : digests.entrySet()) {
                if (entry.getValue() > 1) {
                    problems.add("duplicateDigest", "the digest " + shorten(entry.getKey()) + " appears " + entry.getValue()
                            + " times in the _sd arrays: one disclosure would be presented twice");
                }
            }
            return disclosures.size() + " disclosure(s) hash into " + digests.size() + " _sd digest(s) under " + sdAlgName;
        }

        private void collectDigests(Object element, Map<String, Integer> digests, Problems problems) {
            if (element instanceof JSONObject object) {
                for (Iterator<String> keys = object.keys(); keys.hasNext(); ) {
                    String key = keys.next();
                    Object value = object.get(key);
                    if ("_sd".equals(key) && value instanceof JSONArray array) {
                        for (int i = 0; i < array.length(); i++) {
                            Object entry = array.get(i);
                            if (entry instanceof String digest) {
                                digests.merge(digest, 1, Integer::sum);
                            } else {
                                problems.add("nonString", "an _sd entry is not a base64url digest string: " + entry);
                            }
                        }
                    } else {
                        collectDigests(value, digests, problems);
                    }
                }
            } else if (element instanceof JSONArray array) {
                for (int i = 0; i < array.length(); i++) {
                    collectDigests(array.get(i), digests, problems);
                }
            }
        }

        // ---- check 10 --------------------------------------------------------------------------------------------

        /** {@code vct} present (SD-JWT VC: the credential type is mandatory). */
        String vct(Problems problems) {
            if (!payload.has("vct") || payload.isNull("vct")) {
                problems.add("missing", "the payload carries no vct: a wallet cannot tell which credential type this is");
                return null;
            }
            String vct = text(payload, "vct");
            if (vct == null || vct.isBlank()) {
                problems.add("notText", "vct is not a non-empty string: " + payload.get("vct"));
                return null;
            }
            return "vct " + vct;
        }

        // ---- check 11 --------------------------------------------------------------------------------------------

        /**
         * {@code cnf.jwk} present (RFC 7800, HAIP: {@code cnf} naming only a {@code kid} or a DID leaves a standard
         * SD-JWT VC stack unable to verify the presentation's key binding), and the key it names is the holder's.
         */
        String cnf(Problems problems, JWK holder) {
            if (!payload.has("cnf") || payload.isNull("cnf")) {
                problems.add("missing", "the payload carries no cnf: the credential is not bound to a holder key (RFC 7800)");
                return null;
            }
            if (!(payload.get("cnf") instanceof JSONObject cnf)) {
                problems.add("notObject", "cnf is not a JSON object: " + payload.get("cnf"));
                return null;
            }
            if (cnf.has("jwk") && !cnf.isNull("jwk")) {
                JWK named;
                try {
                    named = JWK.parse(cnf.get("jwk").toString());
                } catch (Exception e) {
                    problems.add("notJwk", "cnf.jwk is not a JWK: " + describe(e));
                    return null;
                }
                if (named.isPrivate()) {
                    problems.add("privateKey", "cnf.jwk carries a private key (d): a verifier could sign as the holder");
                }
                if (holder != null && !named.toPublicJWK().equals(holder.toPublicJWK())) {
                    problems.add("notTheHolderKey", "cnf.jwk is not the holder key the issuance proof carried");
                }
                return "cnf.jwk present";
            }
            String kid = text(cnf, "kid");
            if (kid != null && kid.startsWith(DID_JWK_PREFIX) && holder != null) {
                try {
                    String encoded = kid.substring(DID_JWK_PREFIX.length()).split("#")[0].split("\\?")[0];
                    JWK named = JWK.parse(new String(Base64.getUrlDecoder().decode(encoded), StandardCharsets.UTF_8));
                    if (!named.toPublicJWK().equals(holder.toPublicJWK())) {
                        problems.add("notTheHolderKey", "cnf.kid " + shorten(kid) + " is not the did:jwk of the holder key "
                                + "the issuance proof carried");
                    }
                } catch (Exception e) {
                    problems.add("notTheHolderKey", "cnf.kid " + shorten(kid) + " is not a readable did:jwk: " + describe(e));
                }
            }
            problems.add("notJwk", "cnf carries "
                    + (kid == null ? "neither jwk nor kid" : "only a kid (" + shorten(kid) + ")")
                    + ": SD-JWT VC and HAIP bind through cnf.jwk, and a stack without a DID resolver cannot verify this "
                    + "credential's key binding (fixed by N-03)");
            return null;
        }

        // ---- check 12 --------------------------------------------------------------------------------------------

        /** iat and exp when they are present: iat not beyond the skew, exp after iat. */
        String validity(Problems problems, Instant at) {
            Long iat = numericDate(payload, "iat");
            Long exp = numericDate(payload, "exp");
            boolean hasIat = payload.has("iat") && !payload.isNull("iat");
            boolean hasExp = payload.has("exp") && !payload.isNull("exp");
            if (hasIat && iat == null) {
                problems.add("iatNotNumber", "iat is not a numeric date: " + payload.get("iat"));
            } else if (iat != null && iat > at.getEpochSecond() + CLOCK_SKEW_SECONDS) {
                problems.add("iatFuture", "iat " + Instant.ofEpochSecond(iat) + " is more than " + CLOCK_SKEW_SECONDS
                        + "s after the verifier's " + at);
            }
            if (hasExp && exp == null) {
                problems.add("expNotNumber", "exp is not a numeric date: " + payload.get("exp"));
            }
            if (iat != null && exp != null && exp <= iat) {
                problems.add("expBeforeIat", "exp " + Instant.ofEpochSecond(exp) + " is not after iat "
                        + Instant.ofEpochSecond(iat));
            }
            return (iat == null ? "no iat" : "iat " + Instant.ofEpochSecond(iat)) + ", "
                    + (exp == null ? "no exp" : "exp " + Instant.ofEpochSecond(exp));
        }

        // ---- check 13 --------------------------------------------------------------------------------------------

        /** {@code status.status_list {idx, uri}} when a status entry is present (draft-ietf-oauth-status-list 6.2). */
        String status(Problems problems) {
            if (!payload.has("status") || payload.isNull("status")) {
                return "no status entry";
            }
            if (!(payload.get("status") instanceof JSONObject status)) {
                problems.add("notObject", "status is not a JSON object: " + payload.get("status"));
                return null;
            }
            if (!(status.opt("status_list") instanceof JSONObject list)) {
                problems.add("noStatusList", "status carries no status_list object {idx, uri}: " + status.opt("status_list"));
                return null;
            }
            Long index = numericDate(list, "idx");
            if (index == null) {
                problems.add("idxNotInteger", "status_list.idx is not an integer: " + list.opt("idx"));
            } else if (index < 0) {
                problems.add("idxNegative", "status_list.idx " + index + " is negative");
            }
            String uri = text(list, "uri");
            if (uri == null) {
                problems.add("uriMissing", "status_list carries no uri: the wallet cannot fetch the list");
            } else if (!uri.startsWith("https://")) {
                problems.add("uriNotHttps", "status_list.uri " + uri + " is not https: a wallet must not fetch a status "
                        + "list over plain text");
            }
            return "status_list idx " + index + ", uri " + uri;
        }

        // ---- check 14 --------------------------------------------------------------------------------------------

        /**
         * The KB-JWT round trip over this credential's own presentation. The samples bind a DID rather than a JWK, so the
         * presentation is signed with a throwaway holder key: what is verified is the presentation hash, the KB-JWT's own
         * claims and its signature. The binding to the credential's {@code cnf} is {@code sdjwt.cnf}'s (and N-03 makes it
         * pass), and {@code KbJwtRoundTripTest} proves Multipaz's {@code SdJwtKb.verify} accepts and refuses the same
         * round trip against a credential that does carry {@code cnf.jwk}.
         */
        String keyBinding(Problems problems, Instant at) throws Exception {
            String nonce = "conformance-nonce";
            String audience = "https://verifier.example.org";
            JWK holder = ephemeralHolder();
            return Presentation.split(present(presentation, holder, nonce, audience, at))
                    .verify(problems, holder, nonce, audience, at);
        }

        private static String commonName(X509Certificate certificate) {
            try {
                for (javax.naming.ldap.Rdn rdn : new javax.naming.ldap.LdapName(
                        certificate.getSubjectX500Principal().getName()).getRdns()) {
                    if ("CN".equalsIgnoreCase(rdn.getType())) {
                        return String.valueOf(rdn.getValue());
                    }
                }
            } catch (javax.naming.InvalidNameException e) {
                return null;
            }
            return null;
        }

        /**
         * The host name a subject CN claims, when it claims one: keymanager writes {@code www.mosip.io
         * (CERTIFY_VC_SIGN_EC_R1-EC_SECP256R1_SIGN)}, so a trailing parenthesised label is dropped and what remains is
         * held to the DNS-name shape. A CN such as the x509-file dev CA's {@code Inji Certify sdjwt-es256} names no host.
         */
        private static String claimedHost(String commonName) {
            if (commonName == null) {
                return null;
            }
            String candidate = commonName.replaceFirst("\\s*\\([^)]*\\)\\s*$", "").trim();
            return DNS_NAME.matcher(candidate).matches() ? candidate : null;
        }

        private static boolean issuedBy(X509Certificate child, X509Certificate parent) {
            if (!child.getIssuerX500Principal().equals(parent.getSubjectX500Principal())) {
                return false;
            }
            try {
                child.verify(parent.getPublicKey());
                return true;
            } catch (GeneralSecurityException e) {
                return false;
            }
        }

        private static boolean validAt(X509Certificate certificate, Instant at) {
            try {
                certificate.checkValidity(Date.from(at));
                return true;
            } catch (GeneralSecurityException e) {
                return false;
            }
        }
    }

    /**
     * A presentation: the issuer's part as sent plus the {@code kb+jwt}. Verifying it is check {@code sdjwt.kb}; the
     * per-sample check and {@code verifyKb} run exactly this code.
     */
    static final class Presentation {

        private final String text;
        private final String credentialPart;
        private final String kbJwt;
        private final JSONObject header;
        private final JSONObject claims;

        private Presentation(String text, String credentialPart, String kbJwt, JSONObject header, JSONObject claims) {
            this.text = text;
            this.credentialPart = credentialPart;
            this.kbJwt = kbJwt;
            this.header = header;
            this.claims = claims;
        }

        static Presentation split(String received) {
            String text = received == null ? "" : received.strip();
            int last = text.lastIndexOf('~');
            if (last < 0) {
                throw new IllegalArgumentException("no '~', so no presentation and no kb+jwt");
            }
            if (last == text.length() - 1) {
                throw new IllegalArgumentException("the presentation ends with '~': there is no kb+jwt segment");
            }
            String credentialPart = text.substring(0, last + 1);
            String kbJwt = text.substring(last + 1);
            String[] segments = kbJwt.split("\\.", -1);
            if (segments.length != 3) {
                throw new IllegalArgumentException("the last segment is not a compact JWS");
            }
            JSONObject header;
            JSONObject claims;
            try {
                header = new JSONObject(new String(Base64.getUrlDecoder().decode(segments[0]), StandardCharsets.UTF_8));
                claims = new JSONObject(new String(Base64.getUrlDecoder().decode(segments[1]), StandardCharsets.UTF_8));
            } catch (RuntimeException e) {
                throw new IllegalArgumentException("the kb+jwt is not base64url JSON: " + describe(e), e);
            }
            return new Presentation(text, credentialPart, kbJwt, header, claims);
        }

        String verify(Problems problems, JWK holder, String nonce, String audience, Instant at) throws Exception {
            String typ = text(header, "typ");
            if (!KB_TYP.equals(typ)) {
                problems.add("typ", "the KB-JWT typ is " + typ + ", not " + KB_TYP);
            }
            String alg = text(header, "alg");
            if (alg == null || !ALLOWED_ALGS.contains(alg)) {
                problems.add("alg", "the KB-JWT alg " + alg + " is not one of " + ALLOWED_ALGS);
            }
            Long iat = numericDate(claims, "iat");
            if (iat == null) {
                problems.add("iatMissing", "the KB-JWT carries no numeric iat");
            } else if (iat > at.getEpochSecond() + CLOCK_SKEW_SECONDS) {
                problems.add("iatFuture", "the KB-JWT iat " + Instant.ofEpochSecond(iat) + " is in the future");
            }
            if (!audience.equals(text(claims, "aud"))) {
                problems.add("audMismatch", "the KB-JWT aud " + claims.opt("aud") + " is not this verifier (" + audience + ")");
            }
            if (!nonce.equals(text(claims, "nonce"))) {
                problems.add("nonceMismatch", "the KB-JWT nonce " + claims.opt("nonce") + " is not this session's nonce");
            }
            Doc doc;
            try {
                doc = Doc.parse(credentialPart);
            } catch (RuntimeException e) {
                problems.add("notPresentation", "the issuer's part of the presentation does not parse: " + describe(e));
                return null;
            }
            byte[] expected = await(c -> Crypto.INSTANCE.digest(doc.digestAlgorithm, utf8(credentialPart), c));
            String sdHash = text(claims, "sd_hash");
            if (!base64Url(expected).equals(sdHash)) {
                problems.add("sdHashMismatch", "the KB-JWT sd_hash " + shorten(sdHash) + " is not the digest of the "
                        + "presentation (" + shorten(base64Url(expected)) + ")");
            }
            org.multipaz.crypto.PublicKey key = holder != null ? multipazKey(holder)
                    : doc.multipaz == null ? null : doc.multipaz.getKbKey();
            if (key == null) {
                problems.add("signatureInvalid", "no holder key to verify the KB-JWT with: cnf names no JWK and the caller "
                        + "supplied none");
                return null;
            }
            try {
                verifyJws(kbJwt, key);
            } catch (Throwable e) {
                rethrowIfFatal(e);
                problems.add("signatureInvalid", "Multipaz JsonWebSignature.verify rejects the KB-JWT: " + describe(e));
            }
            SdJwtKb kb;
            try {
                kb = await(c -> SdJwtKb.Companion.fromCompactSerialization(text, c));
            } catch (Throwable e) {
                rethrowIfFatal(e);
                problems.add("notPresentation", "Multipaz does not read the presentation: " + describe(e));
                return null;
            }
            // Multipaz's SdJwtKb.verify binds the KB-JWT to the credential's cnf.jwk, so it is the second opinion exactly
            // when the holder that signed this presentation is the key the credential names
            boolean cnfNamesTheSigner = holder != null && doc.multipaz != null
                    && doc.multipazLeafKey() != null && multipazKey(holder).equals(doc.multipaz.getKbKey());
            if (cnfNamesTheSigner) {
                try {
                    org.multipaz.crypto.PublicKey issuerKey = doc.multipazLeafKey();
                    long latest = at.getEpochSecond() + CLOCK_SKEW_SECONDS;
                    Function1<String, Boolean> nonceCheck = candidate -> candidate.equals(nonce);
                    Function1<String, Boolean> audienceCheck = candidate -> candidate.equals(audience);
                    Function1<kotlin.time.Instant, Boolean> iatCheck = instant -> instant.getEpochSeconds() <= latest;
                    verifyKeyBinding(kb, issuerKey, nonceCheck, audienceCheck, iatCheck);
                } catch (Throwable e) {
                    rethrowIfFatal(e);
                    problems.add("multipaz", "Multipaz SdJwtKb.verify rejects the presentation: " + describe(e));
                }
            }
            return "the kb+jwt over this " + doc.disclosures.size() + " disclosure(s) verifies with the holder key"
                    + (cnfNamesTheSigner ? " and with Multipaz's SdJwtKb.verify against cnf.jwk"
                    : " (Multipaz SdJwtKb.verify needs cnf.jwk to name a key whose private half the verifier has; this "
                    + "credential names no JWK, which sdjwt.cnf reports and N-03 fixes)");
        }
    }

    /** A throwaway holder key pair for the KB-JWT round trip: the samples bind a DID, not a private key. */
    private static JWK ephemeralHolder() {
        try {
            java.security.KeyPairGenerator generator = java.security.KeyPairGenerator.getInstance("EC");
            generator.initialize(new java.security.spec.ECGenParameterSpec("secp256r1"));
            java.security.KeyPair pair = generator.generateKeyPair();
            ECPublicKey publicKey = (ECPublicKey) pair.getPublic();
            java.security.interfaces.ECPrivateKey privateKey = (java.security.interfaces.ECPrivateKey) pair.getPrivate();
            return new ECKey.Builder(Curve.P_256,
                    Base64URL.encode(fixedLength(publicKey.getW().getAffineX().toByteArray(), 32)),
                    Base64URL.encode(fixedLength(publicKey.getW().getAffineY().toByteArray(), 32)))
                    .d(Base64URL.encode(fixedLength(privateKey.getS().toByteArray(), 32)))
                    .build();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("cannot generate a holder key for the KB-JWT round trip", e);
        }
    }
}
