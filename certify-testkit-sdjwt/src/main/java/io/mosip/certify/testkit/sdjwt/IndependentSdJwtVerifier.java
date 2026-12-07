/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
package io.mosip.certify.testkit.sdjwt;

import com.nimbusds.jose.jwk.JWK;
import io.mosip.certify.testkit.mdoc.AcceptedGaps;
import io.mosip.certify.testkit.mdoc.VerificationReport;
import kotlin.coroutines.Continuation;
import kotlin.coroutines.EmptyCoroutineContext;
import kotlin.jvm.functions.Function1;
import kotlin.jvm.functions.Function2;
import kotlinx.coroutines.BuildersKt;
import kotlinx.coroutines.CoroutineScope;
import kotlinx.io.bytestring.ByteStringKt;
import kotlinx.serialization.json.Json;
import kotlinx.serialization.json.JsonElementKt;
import kotlinx.serialization.json.JsonObject;
import org.json.JSONArray;
import org.json.JSONObject;
import org.json.JSONTokener;
import org.multipaz.crypto.Algorithm;
import org.multipaz.crypto.Crypto;
import org.multipaz.crypto.JsonWebSignature;
import org.multipaz.crypto.X509Cert;
import org.multipaz.sdjwt.Disclosure;
import org.multipaz.sdjwt.SdJwt;
import org.multipaz.sdjwt.SdJwtKb;
import org.multipaz.validation.ValidationFinding;
import org.multipaz.validation.ValidationResult;

import java.io.ByteArrayInputStream;
import java.math.BigDecimal;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * An SD-JWT VC verifier built on a library Certify does not maintain, so a formatter change cannot make its own tests
 * pass by agreeing with itself. OpenWallet Foundation <b>Multipaz</b> 0.102.0 reads the compact serialization as received
 * ({@code SdJwt.fromCompactSerialization}); verifies the issuer JWS under the {@code x5c} leaf key and processes the
 * disclosures in one call ({@code SdJwt.verify(leafKey)}); validates the credential ({@code SdJwt.validateVc}); verifies
 * the KB-JWT's signature ({@code JsonWebSignature.verify}) under the holder key {@code cnf} binds: {@code cnf.jwk}, or,
 * only when {@code cnf} has no {@code jwk} member at all, the key a {@code did:jwk} {@code cnf.kid} encodes (an unreadable
 * {@code cnf.jwk} binds no key, and the kid beside it is never consulted); and, only when the credential carries a
 * readable {@code cnf.jwk}, verifies the
 * whole presentation ({@code SdJwtKb.verify}: the KB-JWT under {@code cnf.jwk}, {@code sd_hash}, {@code nonce},
 * {@code aud}, {@code iat} and the issuer JWS under the leaf key). The JDK reads the {@code x5c} profile and anchors the
 * chain (PKIX), and without an anchor still processes every {@code x5c} certificate under a provisional one. The rules
 * are those of draft-ietf-oauth-sd-jwt-vc-28; HAIP 1.0 (9.4) pins -13, which states the same claim and issuer-key rules
 * apart from {@code aka_vcts}.
 *
 * <p><b>Which libraries may not be oracles.</b> Authlete {@code sd-jwt} <i>builds</i> the issuer's SD-JWTs (finding F17
 * in {@code docs/design/21-national-id-and-trust-samples.md}) and Nimbus is the issuer's own JWS library, so neither
 * verifies anything here; Nimbus only parses the holder's JWK for a comparison, and the holder-side KB-JWT is signed by
 * the producing test. Reading the header and payload off the wire is base64url and the verifier's own strict RFC 8259
 * reader ({@link Rfc8259}, review round 10); org.json only holds the values it builds.
 *
 * <p><b>Two opinions per rule.</b> Each check applies its rule (RFC 9901, SD-JWT VC, RFC 5280, HAIP), and every finding
 * Multipaz's own {@code validateVc} reports is mapped to the check whose rule it is ({@link #MULTIPAZ_FINDINGS}) and
 * reported under that check's code: a problem either verifier finds fails the check, so the gate is at least as strict
 * as Multipaz, and a Multipaz finding without a mapping fails {@code sdjwt.multipaz:unmapped} rather than vanishing. Every
 * problem carries a stable code ({@link #PROBLEM_CODES}), so a {@code .gaps} line accepts one defect and cannot hide
 * another in the same check ({@link io.mosip.certify.testkit.mdoc.AcceptedGaps}).
 *
 * <p>See {@code docs/design/21-national-id-and-trust-samples.md} section 5.3 (N-02a, gap G50).
 */
public final class IndependentSdJwtVerifier {

    public static final String CHECK_COMPACT = "sdjwt.compact";
    public static final String CHECK_TYP = "sdjwt.header.typ";
    public static final String CHECK_ALG = "sdjwt.header.alg";
    public static final String CHECK_X5C = "sdjwt.x5c";
    public static final String CHECK_NO_SELF_SIGNED = "x5c.noSelfSigned";
    public static final String CHECK_LEAF_PROFILE = "x5c.leafProfile";
    public static final String CHECK_SIGNATURE = "sdjwt.signature";
    public static final String CHECK_ANCHOR = "x5c.anchor";
    public static final String CHECK_SAN = "x5c.san";
    public static final String CHECK_DISCLOSURES = "sdjwt.disclosures";
    public static final String CHECK_VCT = "sdjwt.vct";
    public static final String CHECK_CNF = "cnf";
    public static final String CHECK_VALIDITY = "sdjwt.validity";
    public static final String CHECK_STATUS = "sdjwt.status";
    public static final String CHECK_KB = "sdjwt.kb";
    public static final String CHECK_MULTIPAZ = "sdjwt.multipaz";

    /** Every check, in report order. A credential that cannot be split at all reports all of them as failed. */
    public static final List<String> CHECKS = List.of(CHECK_COMPACT, CHECK_TYP, CHECK_ALG, CHECK_X5C,
            CHECK_NO_SELF_SIGNED, CHECK_LEAF_PROFILE, CHECK_SIGNATURE, CHECK_ANCHOR, CHECK_SAN, CHECK_DISCLOSURES,
            CHECK_VCT, CHECK_CNF, CHECK_VALIDITY, CHECK_STATUS, CHECK_KB, CHECK_MULTIPAZ);

    /**
     * The problem codes each check reports. A code ending in {@code :*} takes a parameter (a certificate index, a
     * {@code pkix} reason). These are the only codes a {@code .gaps} line may name, and {@link #NEVER_DECLARABLE} are
     * never declarable; N-02b's Python verifier carries the same table.
     */
    public static final Map<String, List<String>> PROBLEM_CODES = problemCodes();

    /**
     * The problems no {@code .gaps} line may ever declare, because each means a rule was not verified at all, the bytes
     * were forged or bound to another credential or key, or the sample must not exist:
     * <ul>
     *   <li>{@code sdjwt.kb:signatureUnchecked}: no holder key could be resolved from {@code cnf}, so nobody checked the
     *       KB-JWT's signature; a presentation another holder signed would look the same, and accepting the code would
     *       accept it.</li>
     *   <li>{@code sdjwt.kb:noPresentation} and {@code sdjwt.kb:notPresentation}: no KB-JWT was supplied, or its last
     *       segment is no JWS, so no key-binding rule ran.</li>
     *   <li>{@code cnf:jwkMalformed}: {@code cnf.jwk} is present but is no JWK, so no key is bound and the kid beside it is
     *       not consulted; declaring it would accept a credential whose presentation no vetted key checked.</li>
     *   <li>{@code sdjwt.signature:invalid}, {@code sdjwt.kb:signatureInvalid}, {@code sdjwt.kb:notThisCredential},
     *       {@code sdjwt.kb:sdHashMismatch} and {@code cnf:notTheHolderKey}: a signature that does not verify, a
     *       presentation of other bytes, or a credential bound to a key the issuance proof did not carry. A gate may never
     *       accept any of them (decision log 2026-12-07, review round 4; non-negotiable 2).</li>
     *   <li>{@code cnf:keysDisagree} and {@code cnf:multipleMethods}: {@code cnf} represents more than one
     *       proof-of-possession key, which RFC 7800 3.1 forbids; which key decides would be the verifier's guess.</li>
     *   <li>{@code cnf:privateKey}: the credential carries a private key, in {@code cnf.jwk} or in a {@code did:jwk}
     *       {@code cnf.kid}; a sample that declared it would publish that key (invariant I3).</li>
     *   <li>{@code x5c.anchor:issuerNameMismatch} and {@code x5c.anchor:issuerSignatureInvalid}: an {@code x5c}
     *       certificate is not issued by the one after it, by name or by signature (RFC 5280 6.1.3 (a)(4), (a)(1)), so
     *       the chain is broken whatever anchor it might be given (review round 5).</li>
     *   <li>{@code sdjwt.disclosures:nestedSdAlg}: an {@code _sd_alg} below the top level (RFC 9901 4.1.1 "MUST NOT be
     *       used in any object nested within the payload"), a second digest algorithm for part of the payload;
     *       {@code sdjwt.disclosures:notDisclosable}: a claim SD-JWT VC or RFC 9901 keeps in the clear was disclosed;
     *       and {@code x5c.san:issMismatch}: a present {@code iss} the signing certificate does not bind. Each is a
     *       credential that must not be issued (review round 5).</li>
     *   <li>{@code sdjwt.signature:crit}, {@code sdjwt.signature:notBase64url}, {@code sdjwt.kb:crit} and
     *       {@code sdjwt.kb:notBase64url}: the issuer JWS or the KB-JWT cannot be validated. RFC 7515 4.1.11: "If any of
     *       the listed extension Header Parameters are not understood and supported by the recipient, then the JWS is
     *       invalid"; 5.2 base64url-decodes each part "following the restriction that no line breaks, whitespace, or
     *       other additional characters have been used", and "If any of the listed steps fails, then the signature or MAC
     *       cannot be validated" (review round 9).</li>
     *   <li>{@code sdjwt.signature:notJson} and {@code sdjwt.kb:notJson}: the issuer JWS's or the KB-JWT's header or
     *       payload is no strict UTF-8 RFC 8259 JSON object. RFC 7515 5.2 step 3 asks the header to be "a UTF-8-encoded
     *       representation of a completely valid JSON object conforming to RFC 7159", and RFC 7519 7.2 step 10 the claims
     *       set the same; "If any of the listed steps fails, then the signature or MAC cannot be validated" (RFC 7515
     *       5.2), and "the JWT MUST be rejected" (RFC 7519 7.2). The owner's decision of 2026-12-07 (review round 10).</li>
     *   <li>{@code sdjwt.disclosures:notDisclosure}, {@code sdjwt.disclosures:saltNotString} and
     *       {@code sdjwt.disclosures:nameNotString}: a Disclosure that is no JSON array of a string salt, a string claim
     *       name and a value. RFC 9901 7.1 step 3.c.ii.1: "If the contents of the respective Disclosure is not a JSON
     *       array of three elements (salt, claim name, claim value), the SD-JWT MUST be rejected" (review round 10).</li>
     *   <li>{@code sdjwt.validity:audMismatch}: the credential carries an {@code aud} this verifier is not among. RFC 7519
     *       4.1.3: "If the principal processing the claim does not identify itself with a value in the "aud" claim when
     *       this claim is present, then the JWT MUST be rejected" (review round 10).</li>
     * </ul>
     * The set travels with the codes as {@link #GAP_REGISTRY}, so no sidecar can be read under this gate's codes without
     * it ({@link AcceptedGaps.Registry}).
     */
    public static final Set<String> NEVER_DECLARABLE = Collections.unmodifiableSet(new LinkedHashSet<>(List.of(
            CHECK_KB + ":signatureUnchecked", CHECK_KB + ":noPresentation", CHECK_KB + ":notPresentation",
            CHECK_CNF + ":jwkMalformed", CHECK_SIGNATURE + ":invalid", CHECK_KB + ":signatureInvalid",
            CHECK_KB + ":notThisCredential", CHECK_KB + ":sdHashMismatch", CHECK_CNF + ":notTheHolderKey",
            CHECK_CNF + ":keysDisagree", CHECK_CNF + ":multipleMethods", CHECK_CNF + ":privateKey",
            CHECK_ANCHOR + ":issuerNameMismatch", CHECK_ANCHOR + ":issuerSignatureInvalid",
            CHECK_DISCLOSURES + ":nestedSdAlg", CHECK_DISCLOSURES + ":notDisclosable", CHECK_SAN + ":issMismatch",
            CHECK_SIGNATURE + ":crit", CHECK_SIGNATURE + ":notBase64url", CHECK_KB + ":crit", CHECK_KB + ":notBase64url",
            CHECK_SIGNATURE + ":notJson", CHECK_KB + ":notJson", CHECK_DISCLOSURES + ":notDisclosure",
            CHECK_DISCLOSURES + ":saltNotString", CHECK_DISCLOSURES + ":nameNotString", CHECK_VALIDITY + ":audMismatch")));

    /**
     * This gate's codes and its never-declarable problems as one value, made while this class initialises.
     * {@link AcceptedGaps.Registry#of} lets the first registry over a check own it, and refuses any later one with other
     * codes or a smaller never-declarable set. A registry of these checks with a smaller set can still be made
     * <i>before</i> this class initialises (a constant such as {@link #CHECK_KB} is inlined by the compiler and does
     * not initialise it); this initialiser's own {@code Registry.of} is then refused, the class fails to load
     * ({@code ExceptionInInitializerError}), and no report of this verifier can be made in that JVM: it fails safe.
     */
    public static final AcceptedGaps.Registry GAP_REGISTRY = AcceptedGaps.Registry.of(PROBLEM_CODES, NEVER_DECLARABLE);

    /** No accepted gap, under this gate's registry: {@link #PROBLEM_CODES} less {@link #NEVER_DECLARABLE}. */
    public static AcceptedGaps noGaps() {
        return AcceptedGaps.none(GAP_REGISTRY);
    }

    /** Reads a {@code .gaps} sidecar under this gate's registry; a line naming a {@link #NEVER_DECLARABLE} code is refused. */
    public static AcceptedGaps parseGaps(String text, String source) {
        return AcceptedGaps.parse(text, source, GAP_REGISTRY);
    }

    /** Reported when a check throws unexpectedly; a harness defect or a malformed input, never an accepted gap. */
    public static final String ERROR = "error";
    /** Reported by every check when the credential cannot be split into an issuer JWS and disclosures. */
    public static final String NOT_RUN = "notRun";

    /** HAIP and SD-JWT VC: asymmetric algorithms only. {@code none} and the HMAC family are never acceptable. */
    public static final List<String> ALLOWED_ALGS = List.of("ES256", "ES384", "ES512", "EdDSA");
    /** RFC 9901 4.1.1: the IANA hash names; anything else is refused, never read as the sha-256 default. */
    private static final Map<String, Algorithm> SD_ALGS = Map.of("sha-256", Algorithm.SHA256, "sha-384",
            Algorithm.SHA384, "sha-512", Algorithm.SHA512);
    /**
     * SD-JWT VC -28 2.2.2.3: the registered claims that, "including any of their subclaims", "MUST NOT be included in
     * Disclosures" (-13 3.2.2.2, the revision HAIP 1.0 pins, lists the same less {@code aka_vcts}). {@code sub} and
     * {@code iat} may be disclosed.
     */
    static final Set<String> NOT_DISCLOSABLE = Set.of("iss", "nbf", "exp", "cnf", "vct", "vct#integrity", "aka_vcts",
            "status");
    /**
     * RFC 9901 9.7's security-critical claim that -28 does not list: {@code aud}, refused as a whole top-level disclosure
     * (an individual array entry MAY be disclosable, 9.7). Multipaz refuses it disclosed, so the gate keeps doing so at
     * the top level, where it is the JWT's own {@code aud}.
     */
    static final String SECURITY_CRITICAL_AUD = "aud";
    /** RFC 9901 4.1.1: {@code _sd_alg} "MUST appear at the top level" and "MUST NOT be used in any object nested within". */
    static final String SD_ALG = "_sd_alg";
    /** SD-JWT VC -28 2.2.2.2: the credential's other types. */
    static final String AKA_VCTS = "aka_vcts";
    /**
     * The JWT Confirmation Methods (IANA registry; RFC 7800 3.2 to 3.5, RFC 8705 3.1, RFC 9203 3.2.1, RFC 9449 6) that
     * each carry or point to a proof-of-possession key of their own. RFC 7800 3.1: {@code cnf} "MUST represent only a
     * single proof-of-possession key", so at most one may be present. {@code kid} and {@code jkt} only name a key and are
     * compared with {@code cnf.jwk} instead; {@code x5u} is no confirmation method at all.
     */
    static final List<String> KEY_METHODS = List.of("jwk", "jwe", "jku", "x5t#S256", "osc");
    private static final Pattern NOT_DISCLOSABLE_FINDING = Pattern.compile("Claim '(.*)' cannot be selectively disclosed");
    private static final String DID_JWK_PREFIX = "did:jwk:";
    private static final String DID_KEY_PREFIX = "did:key:";
    private static final String KB_TYP = "kb+jwt";
    /** iat and nbf may lead the verifier's clock this far: a sample's issuer and its producer test share one host. */
    private static final long CLOCK_SKEW_SECONDS = 60;
    private static final Pattern CODE = Pattern.compile("([A-Za-z][A-Za-z0-9]*)(?::([A-Za-z0-9_.\\-/]+))?");
    /**
     * RFC 9901 4: "BASE64URL = 1*(ALPHA / DIGIT / "-" / "_")", every part of a JWT and every Disclosure; RFC 7515 2 writes
     * base64url "with all trailing '=' characters omitted" (review round 9).
     */
    static final Pattern BASE64URL = Pattern.compile("[A-Za-z0-9_-]+");
    /**
     * The Header Parameter names RFC 7515 4.1 defines for JWS (JWA, RFC 7518, defines none of its own for JWS): a
     * {@code crit} list "MUST NOT include" them (4.1.11).
     */
    static final Set<String> JWS_HEADER_PARAMETERS = Set.of("alg", "jku", "jwk", "kid", "x5u", "x5c", "x5t", "x5t#S256",
            "typ", "cty", "crit");
    /** The output length, in bytes, of each {@code _sd_alg} hash: a digest decodes to exactly this many (RFC 9901 4.2.3). */
    private static final Map<Algorithm, Integer> DIGEST_LENGTHS = Map.of(Algorithm.SHA256, 32, Algorithm.SHA384, 48,
            Algorithm.SHA512, 64);

    private static Map<String, List<String>> problemCodes() {
        Map<String, List<String>> codes = new LinkedHashMap<>();
        codes.put(CHECK_COMPACT, List.of("notCompact", "noTrailingTilde", "emptyDisclosure", "whitespace", "notBase64url"));
        codes.put(CHECK_TYP, List.of("missing", "wrong"));
        codes.put(CHECK_ALG, List.of("missing", "notAllowed"));
        codes.put(CHECK_X5C, List.of("missing", "notArray", "empty", "unreadable"));
        codes.put(CHECK_NO_SELF_SIGNED, List.of("selfSigned:*"));
        codes.put(CHECK_LEAF_PROFILE, List.of("isCa", "keyCertSign", "noDigitalSignature"));
        codes.put(CHECK_SIGNATURE, List.of("noCertificate", "invalid", "crit", "notBase64url", "notJson"));
        codes.put(CHECK_ANCHOR, List.of("issuerNameMismatch", "issuerSignatureInvalid", "issuerNotCa", "pathLenExceeded",
                "notValidAt:*", "noAnchorSupplied", "anchorInX5c", "onlyAnchor", "notAnchored", "pkix:*"));
        codes.put(CHECK_SAN, List.of("noIss", "noSan", "issMismatch", "issUserinfo", "unreadable"));
        codes.put(CHECK_DISCLOSURES, List.of("sdAlgNotString", "unknownSdAlg", "notDisclosure", "sdNotArray", "nonString",
                "duplicateDigest", "duplicateDisclosure", "orphan", "arrayDisclosureInSd", "objectDisclosureInArray",
                "illegalName", "claimExists", "notDisclosable", "nestedSdAlg", "misplacedEllipsis", "weakSalt", "rejected",
                "saltNotString", "nameNotString", "notDigest", "saltReused"));
        codes.put(CHECK_VCT, List.of("missing", "notText", "akaVctsNotArray", "akaVctsEmpty", "akaVctsNotText",
                "akaVctsHasVct"));
        codes.put(CHECK_CNF, List.of("missing", "notObject", "kidOnly", "jwkMalformed", "holderKeyUnresolvable",
                "privateKey", "notTheHolderKey", "keysDisagree", "multipleMethods", "didKeyUnresolvable"));
        codes.put(CHECK_VALIDITY, List.of("iatNotNumber", "iatFuture", "nbfNotNumber", "nbfFuture", "expNotNumber",
                "expired", "expBeforeIat", "expBeforeNbf", "outsideCertValidity", "audInvalid", "audMismatch"));
        codes.put(CHECK_STATUS, List.of("notObject", "noStatusList", "idxNotInteger", "idxNegative", "uriMissing",
                "uriInvalid", "uriNotHttps", "uriUserinfo", "unreadable"));
        codes.put(CHECK_KB, List.of("noPresentation", "notPresentation", "notThisCredential", "noCnfJwk", "typ", "alg",
                "iatMissing", "iatFuture", "iatTooOld", "audMismatch", "nonceMismatch", "sdHashMismatch", "unknownSdAlg",
                "signatureUnchecked", "signatureInvalid", "multipaz", "crit", "notBase64url", "notJson"));
        codes.put(CHECK_MULTIPAZ, List.of("unmapped", "validateSkipped"));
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
     * A presentation the holder made of this credential: the credential as issued, every disclosure included, then a
     * {@code kb+jwt} signed with the holder key, and the {@code nonce} and {@code aud} the verifier asked for (RFC 9901
     * 4.3). The producing test signs it, because only it holds the holder's private key; that key never reaches disk.
     */
    public record KeyBinding(String presentation, String nonce, String audience) {

        public KeyBinding {
            if (presentation == null || nonce == null || audience == null) {
                throw new IllegalArgumentException("a key-binding presentation needs the presentation, a nonce and an aud");
            }
        }
    }

    /**
     * Verifies an SD-JWT VC as a wallet received it.
     *
     * @param received   the credential exactly as issued ({@code <jws>~<disclosure>...~}); its bytes go to Multipaz unchanged
     * @param holder     the holder public key the issuance proof carried, or {@code null} when unknown
     * @param anchor     the issuer's trust anchor, when the deployment has one: an anchor-free {@code x5c} (HAIP) never
     *                   carries it, so it is supplied out of band
     * @param keyBinding the holder's presentation of this credential; without one {@code sdjwt.kb} fails
     * @param at         the verification time: the sample's own clock, so a recorded sample verifies as it did when issued
     */
    public VerificationReport verify(String received, JWK holder, Optional<X509Certificate> anchor,
                                     Optional<KeyBinding> keyBinding, Instant at, Options options) {
        Doc doc;
        try {
            doc = Doc.parse(received, at, options);
        } catch (IssuerJwsNotJson e) {
            // review round 10: RFC 7515 5.2 and RFC 7519 7.2 stop at a header or payload that is no JSON object, and RFC
            // 9901 7.1 aborts the processing, so nothing else reads it (Multipaz included)
            String reason = "not run: the issuer JWS's header or payload is no JSON object (sdjwt.signature:notJson), and "
                    + "RFC 9901 7.1 says \"If any step fails, the SD-JWT is not valid, and processing MUST be aborted\"";
            List<VerificationReport.Check> refused = new ArrayList<>();
            for (String name : CHECKS) {
                refused.add(name.equals(CHECK_SIGNATURE) ? VerificationReport.Check.fail(name, e.problems)
                        : VerificationReport.Check.fail(name, NOT_RUN, reason));
            }
            return new VerificationReport(refused);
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
        Map<String, Probe> probes = new LinkedHashMap<>();
        probes.put(CHECK_COMPACT, doc::structure);
        probes.put(CHECK_TYP, p -> doc.typ(p, options));
        probes.put(CHECK_ALG, doc::alg);
        probes.put(CHECK_X5C, doc::x5c);
        probes.put(CHECK_NO_SELF_SIGNED, doc::noSelfSigned);
        probes.put(CHECK_LEAF_PROFILE, doc::leafProfile);
        probes.put(CHECK_SIGNATURE, doc::signature);
        probes.put(CHECK_ANCHOR, p -> doc.anchor(p, anchor, at));
        probes.put(CHECK_SAN, p -> doc.san(p, options));
        probes.put(CHECK_DISCLOSURES, doc::disclosures);
        probes.put(CHECK_VCT, doc::vct);
        probes.put(CHECK_CNF, p -> doc.cnf(p, holder));
        // the verifier identifies itself by the audience it asked its presentation for (RFC 9901 4.3), and without a
        // presentation by none
        probes.put(CHECK_VALIDITY, p -> doc.validity(p, at, keyBinding.map(KeyBinding::audience).orElse(null)));
        probes.put(CHECK_STATUS, doc::status);
        probes.put(CHECK_KB, p -> doc.keyBinding(p, keyBinding.orElse(null), at, options.kbMaxAge()));
        probes.put(CHECK_MULTIPAZ, doc::multipazOpinion);
        List<VerificationReport.Check> checks = new ArrayList<>();
        probes.forEach((name, probe) -> checks.add(run(name, probe, doc.findings.getOrDefault(name, List.of()))));
        return new VerificationReport(checks);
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
     * Runs one check, then adds what Multipaz's {@code validateVc} found under the same rule. Anything a check throws is
     * that check's {@code error} problem, so one bad credential cannot take the report down.
     */
    static VerificationReport.Check run(String name, Probe probe, List<Finding> multipaz) {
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
        multipaz.forEach(finding -> problems.add(finding.code(), "Multipaz validateVc: " + finding.message()));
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

    /** A JWK as Multipaz reads it ({@code PublicKey.fromJwk}): the holder key the KB-JWT is checked under. */
    private static org.multipaz.crypto.PublicKey multipazKey(JWK jwk) {
        return org.multipaz.crypto.PublicKey.Companion.fromJwk(
                JsonElementKt.getJsonObject(Json.Default.parseToJsonElement(jwk.toPublicJWK().toJSONString())));
    }

    private static kotlin.time.Instant kotlinInstant(Instant at) {
        return kotlin.time.Instant.Companion.fromEpochSeconds(at.getEpochSecond(), at.getNano());
    }

    // ---- helpers -------------------------------------------------------------------------------------------------

    static String text(JSONObject object, String name) {
        Object value = object == null ? null : object.opt(name);
        return value instanceof String string ? string : null;
    }

    /**
     * A NumericDate, or null when the member is absent or no finite JSON number. RFC 7519 2: "A JSON numeric value
     * representing the number of seconds from 1970-01-01T00:00:00Z UTC ... other than that non-integer values can be
     * represented", so a fractional value is read exactly (review round 8); a string, a boolean and null are none.
     */
    static JsonNumber numericDate(JSONObject object, String name) {
        return jsonNumber(object, name);
    }

    /**
     * A member's JSON number exactly as written, or null when the member is absent or no finite JSON number. Nothing is
     * rounded through {@code double} (review round 9: a {@code status_list.idx} of {@code 3.0000000000000001} was read
     * as 3, and {@code -18446744073709551616} wrapped), and no exponent is too large (review round 10: {@link JsonNumber}).
     */
    static JsonNumber jsonNumber(JSONObject object, String name) {
        Object value = object == null ? null : object.opt(name);
        if (value instanceof JsonNumber exact) {
            return exact;
        }
        if (!(value instanceof Number number)) {
            return null;
        }
        try {
            return JsonNumber.parse(number.toString()); // org.json's -0 is the Double -0.0, which reads as 0
        } catch (NumberFormatException e) {
            return null; // NaN or an infinity: no JSON number (RFC 8259 6)
        }
    }

    /** {@code at} as a NumericDate, to the nanosecond. */
    static BigDecimal seconds(Instant at) {
        return BigDecimal.valueOf(at.getEpochSecond()).add(BigDecimal.valueOf(at.getNano(), 9));
    }

    /** {@code duration} in seconds, to the nanosecond. */
    static BigDecimal seconds(Duration duration) {
        return BigDecimal.valueOf(duration.getSeconds()).add(BigDecimal.valueOf(duration.getNano(), 9));
    }

    /**
     * Which parts of a compact JWS are no base64url, or null when all three are (review round 9). RFC 7515 2 defines
     * base64url "with all trailing '=' characters omitted", 5.2 decodes each part "following the restriction that no
     * line breaks, whitespace, or other additional characters have been used" and "If any of the listed steps fails,
     * then the signature or MAC cannot be validated"; RFC 9901 4: "JWT = BASE64URL "." BASE64URL "." BASE64URL".
     */
    static String jwsPartsProblem(String[] parts) {
        List<String> bad = new ArrayList<>();
        String[] names = {"header", "payload", "signature"};
        for (int i = 0; i < names.length && i < parts.length; i++) {
            if (!BASE64URL.matcher(parts[i]).matches()) {
                bad.add("the " + names[i] + " part (" + outsideBase64url(parts[i]) + ")");
            }
        }
        return bad.isEmpty() ? null : String.join(", ", bad) + (bad.size() == 1 ? " is" : " are") + " not base64url: "
                + "RFC 7515 2 writes base64url \"with all trailing '=' characters omitted\", and 5.2 decodes each part "
                + "\"following the restriction that no line breaks, whitespace, or other additional characters have been "
                + "used\" (\"If any of the listed steps fails, then the signature or MAC cannot be validated\"); RFC 9901 4: "
                + "\"JWT = BASE64URL \".\" BASE64URL \".\" BASE64URL\", \"BASE64URL = 1*(ALPHA / DIGIT / \"-\" / \"_\")\"";
    }

    /** Where a would-be base64url value leaves RFC 9901 4's {@code BASE64URL}: empty, or its first other character. */
    static String outsideBase64url(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (!(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_')) {
                return "'" + c + "' (U+" + String.format("%04X", (int) c) + ") at index " + i + " of " + value.length();
            }
        }
        return "empty";
    }

    /**
     * Why a JOSE header's {@code crit} makes the JWS invalid for this verifier, or null when the header has none (review
     * round 9). RFC 7515 4.1.11: "Its value is an array listing the Header Parameter names present in the JOSE Header
     * that use those extensions. If any of the listed extension Header Parameters are not understood and supported by the
     * recipient, then the JWS is invalid. Producers MUST NOT include Header Parameter names defined by this
     * specification or [JWA] for use with JWS, duplicate names, or names that do not occur as Header Parameter names
     * within the JOSE Header in the "crit" list. Producers MUST NOT use the empty list "[]" as the "crit" value.
     * Recipients MAY consider the JWS to be invalid if the critical list contains any Header Parameter names defined by
     * this specification or [JWA] for use with JWS or if any other constraints on its use are violated." This verifier
     * understands no extension, so a well-formed {@code crit} always lists one it does not (the MUST), and every other
     * {@code crit} breaks a producer rule, for which it takes the MAY: any {@code crit} makes the JWS invalid.
     */
    static String critProblem(JSONObject header) {
        if (header == null || !header.has("crit")) {
            return null;
        }
        String rule = " (RFC 7515 4.1.11)";
        Object crit = header.opt("crit");
        if (!(crit instanceof JSONArray names)) {
            return "crit is " + (JSONObject.NULL.equals(crit) ? "null" : crit) + ", not an array" + rule + ": \"Its value "
                    + "is an array listing the Header Parameter names present in the JOSE Header that use those "
                    + "extensions\", and \"This Header Parameter MUST be understood and processed by implementations\", so a "
                    + "crit that cannot be processed leaves the JWS invalid";
        }
        if (names.isEmpty()) {
            return "crit is the empty list" + rule + ": \"Producers MUST NOT use the empty list \"[]\" as the \"crit\" "
                    + "value\", and \"Recipients MAY consider the JWS to be invalid if ... any other constraints on its use "
                    + "are violated\", which this verifier does";
        }
        Set<String> seen = new HashSet<>();
        Set<String> extensions = new LinkedHashSet<>();
        Set<String> registered = new LinkedHashSet<>();
        Set<String> duplicates = new LinkedHashSet<>();
        Set<String> absent = new LinkedHashSet<>();
        List<String> notNames = new ArrayList<>();
        for (Object name : names) {
            if (!(name instanceof String text)) {
                notNames.add(String.valueOf(name));
                continue;
            }
            if (!seen.add(text)) {
                duplicates.add(text);
            }
            (JWS_HEADER_PARAMETERS.contains(text) ? registered : extensions).add(text);
            if (!header.has(text)) {
                absent.add(text);
            }
        }
        List<String> reasons = new ArrayList<>();
        if (!notNames.isEmpty()) {
            reasons.add("it is not an array of Header Parameter names: " + notNames + " are no strings");
        }
        if (!extensions.isEmpty()) {
            reasons.add("it lists the extension(s) " + extensions + ", not understood and supported by this verifier: \"If "
                    + "any of the listed extension Header Parameters are not understood and supported by the recipient, "
                    + "then the JWS is invalid\"");
        }
        if (!registered.isEmpty()) {
            reasons.add("it lists " + registered + ", defined by RFC 7515 for use with JWS, which \"Producers MUST NOT "
                    + "include\", and \"Recipients MAY consider the JWS to be invalid\" for them, as this verifier does");
        }
        if (!duplicates.isEmpty()) {
            reasons.add("it lists " + duplicates + " more than once (producers MUST NOT include \"duplicate names\")");
        }
        if (!absent.isEmpty()) {
            reasons.add("it lists " + absent + ", absent from the header (producers MUST NOT include \"names that do not "
                    + "occur as Header Parameter names within the JOSE Header\")");
        }
        return "crit " + names + " makes the JWS invalid" + rule + ": " + String.join("; ", reasons);
    }

    /**
     * A NumericDate as written, and as an instant when the JDK can hold it. The value is never written out digit by
     * digit ({@link JsonNumber#toString}): review round 10, {@code 1e2000000000} ran the JVM out of memory in
     * {@code BigDecimal.toPlainString}.
     */
    static String date(JsonNumber seconds) {
        if (seconds == null) {
            return "null";
        }
        BigDecimal exact = seconds.bigDecimal();
        if (exact == null) {
            return seconds.toString(); // a scale beyond an int
        }
        // Instant holds about 3.2e16 seconds either way, and nanoseconds are 1e-9: outside 1e-9 <= |x| < 1e19 the
        // instant is either out of range or within the epoch's first nanosecond, and any arithmetic on the value would
        // expand its exponent first (review round 10: "iat":1e500000000 ran a 32 MB heap out of memory here)
        long integerDigits = exact.signum() == 0 ? 0 : (long) exact.precision() - exact.scale();
        if (integerDigits > 19) {
            return seconds.toString();
        }
        if (integerDigits <= -9) { // |x| < 1e-9
            return seconds + " (" + Instant.EPOCH + ", to the nanosecond)";
        }
        try {
            BigDecimal[] parts = exact.divideAndRemainder(BigDecimal.ONE);
            return seconds + " (" + Instant.ofEpochSecond(parts[0].longValueExact(),
                    parts[1].movePointRight(9).longValue()) + ")";
        } catch (ArithmeticException | java.time.DateTimeException e) {
            return seconds.toString();
        }
    }

    static String shorten(String value) {
        if (value == null) {
            return "null";
        }
        return value.length() <= 24 ? value : value.substring(0, 21) + "...";
    }

    private static String base64Url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /**
     * RFC 7515 5.2 step 3, the rule a JOSE header is read under (the issuer JWS's and the KB-JWT's), quoted in each
     * {@code notJson} problem (review round 10).
     */
    static final String JOSE_HEADER_RULE = "RFC 7515 5.2 step 3: \"Verify that the resulting octet sequence is a "
            + "UTF-8-encoded representation of a completely valid JSON object conforming to RFC 7159 [RFC7159]; let the JWS "
            + "Protected Header be this JSON object\", and 5.2: \"If any of the listed steps fails, then the signature or MAC "
            + "cannot be validated\"";
    /** RFC 7519 7.2 step 10, the rule a JWT's claims set is read under (the issuer payload's and the KB-JWT's). */
    static final String CLAIMS_RULE = "RFC 7519 7.2 step 10: \"Verify that the resulting octet sequence is a UTF-8-encoded "
            + "representation of a completely valid JSON object conforming to RFC 7159 [RFC7159]; let the JWT Claims Set be "
            + "this JSON object\", and 7.2: \"If any of the listed steps fail, then the JWT MUST be rejected\"";

    /** Why a JWS part's bytes are no JSON object; the message completes "the ... header's bytes". */
    static final class NotJson extends IllegalArgumentException {
        NotJson(String reason) {
            super(reason);
        }
    }

    /** The issuer JWS's header or payload is no JSON object: {@code sdjwt.signature} reports why, nothing else runs. */
    static final class IssuerJwsNotJson extends IllegalArgumentException {
        final transient List<VerificationReport.Problem> problems;

        IssuerJwsNotJson(List<VerificationReport.Problem> problems) {
            super(problems.toString());
            this.problems = List.copyOf(problems);
        }
    }

    /**
     * A JWS header's or a JWT claims set's decoded bytes as the JSON object RFC 7515 5.2 step 3 and RFC 7519 7.2 step 10
     * ask for, read by this verifier alone, before anything else reads them (review round 10, the owner's decision of
     * 2026-12-07: "spec compliance is important"). They were read by org.json, which decodes UTF-8 with replacement and
     * takes an unquoted token ({@code "foo":bar}) or a leading zero ({@code 01}) as a string, so all three passed in
     * either JWS. The bytes are decoded as strict UTF-8 (RFC 8259 8.1), read by {@link Rfc8259}, and must be one object;
     * a member name repeated in an object is refused too (RFC 7515 4 and RFC 7519 4 have a parser "either reject" it or
     * keep "only the lexically last duplicate member name", and org.json rejected it before, as this reader does).
     *
     * @throws NotJson why the bytes are none
     */
    static JSONObject jsonObject(byte[] bytes) {
        String text;
        try {
            text = StandardCharsets.UTF_8.newDecoder().onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                    .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                    .decode(java.nio.ByteBuffer.wrap(bytes)).toString();
        } catch (java.nio.charset.CharacterCodingException e) {
            throw new NotJson("are no UTF-8 byte sequence (" + describe(e) + "; RFC 8259 8.1: \"JSON text exchanged "
                    + "between systems that are not part of a closed ecosystem MUST be encoded using UTF-8\")");
        }
        Object value;
        try {
            value = Rfc8259.read(text);
        } catch (IllegalArgumentException e) {
            throw new NotJson("are no RFC 8259 JSON object (" + e.getMessage() + ")");
        }
        if (!(value instanceof JSONObject object)) {
            throw new NotJson("are a JSON " + (value instanceof JSONArray ? "array" : value instanceof String ? "string"
                    : value instanceof Boolean ? "boolean" : JSONObject.NULL.equals(value) ? "null" : "number")
                    + ", not an object");
        }
        return object;
    }

    /** {@code bytes} as a JSON object, or null with why they are none added to {@code notJson}. */
    static JSONObject jsonObject(byte[] bytes, String part, String rule, List<String> notJson) {
        try {
            return jsonObject(bytes);
        } catch (NotJson e) {
            notJson.add(part + "'s bytes " + e.getMessage() + ": " + rule);
            return null;
        }
    }

    /**
     * An RFC 8259 JSON text, read strictly: the grammar of RFC 8259 2 to 7 and nothing else, so no unquoted token, single
     * quote, trailing comma, leading zero or comment (review round 9). A Disclosure's bytes are checked with it because
     * the parser Multipaz 0.102.0 hands them to (kotlinx.serialization's {@code parseToJsonElement}) takes an unquoted
     * token such as {@code abc} as a value of its own; since review round 10 it also reads the JWS headers and payloads
     * ({@link #read}), building their values as it goes, so no second parser can read them otherwise. Nesting is limited
     * to 512 levels (RFC 8259 9: "An implementation may set limits on the maximum depth of nesting").
     */
    static final class Rfc8259 {

        private static final int MAX_DEPTH = 512;
        private final String text;
        /** True when the values are built ({@link #read}); {@link #problem} only checks the grammar. */
        private final boolean build;
        private int at;

        private Rfc8259(String text, boolean build) {
            this.text = text;
            this.build = build;
        }

        /** Why {@code text} is no JSON text (RFC 8259 2: {@code JSON-text = ws value ws}), or null when it is one. */
        static String problem(String text) {
            try {
                new Rfc8259(text, false).text();
                return null;
            } catch (IllegalArgumentException e) {
                return e.getMessage();
            }
        }

        /**
         * {@code text}'s value, as org.json holds one: a {@code JSONObject}, {@code JSONArray}, {@code String},
         * {@code Boolean} or {@code JSONObject.NULL}, and a number as an {@code Integer}, {@code Long} or
         * {@code BigInteger} when written without a fraction or an exponent, a {@code BigDecimal} when written with one,
         * and a {@link JsonNumber} when its exponent is beyond BigDecimal's (review round 10). A member name an object
         * repeats is refused.
         *
         * @throws IllegalArgumentException why {@code text} is no JSON text, or the repeated name
         */
        static Object read(String text) {
            return new Rfc8259(text, true).text();
        }

        private Object text() {
            whitespace();
            Object value = value(0);
            whitespace();
            if (at != text.length()) {
                throw expected("the end of the text");
            }
            return value;
        }

        private Object value(int depth) {
            if (depth >= MAX_DEPTH) {
                throw new IllegalArgumentException("nesting deeper than " + MAX_DEPTH + " levels");
            }
            char c = at < text.length() ? text.charAt(at) : 0;
            return switch (c) {
                case '{' -> members(depth, '}', true);
                case '[' -> members(depth, ']', false);
                case '"' -> string();
                case 't' -> literal("true", Boolean.TRUE);
                case 'f' -> literal("false", Boolean.FALSE);
                case 'n' -> literal("null", JSONObject.NULL);
                default -> number();
            };
        }

        /** An object (RFC 8259 4) or an array (5): the opening character, then members or values, comma-separated. */
        private Object members(int depth, char close, boolean object) {
            JSONObject members = build && object ? new JSONObject() : null;
            JSONArray values = build && !object ? new JSONArray() : null;
            at++;
            whitespace();
            if (peek(close)) {
                at++;
                return object ? members : values;
            }
            while (true) {
                whitespace();
                String name = null;
                int nameAt = at;
                if (object) {
                    if (!peek('"')) {
                        throw expected("a member name, a string");
                    }
                    name = string();
                    whitespace();
                    expect(':');
                    whitespace();
                }
                Object value = value(depth + 1);
                if (members != null) {
                    if (members.has(name)) {
                        throw new IllegalArgumentException("the member name \"" + name + "\" at index " + nameAt + " is "
                                + "already a member of its object (RFC 8259 4: \"The names within an object SHOULD be "
                                + "unique\"; RFC 7515 4 and RFC 7519 4: a parser MUST \"either reject\" duplicate names or "
                                + "return \"only the lexically last duplicate member name\", and this verifier rejects)");
                    }
                    members.put(name, value);
                } else if (values != null) {
                    values.put(value);
                }
                whitespace();
                if (peek(',')) {
                    at++;
                    continue;
                }
                expect(close);
                return object ? members : values;
            }
        }

        /** RFC 8259 7: '"', then unescaped characters (U+0020 and above, less '"' and '\\') or escapes, then '"'. */
        private String string() {
            StringBuilder out = build ? new StringBuilder() : null;
            at++;
            while (true) {
                if (at >= text.length()) {
                    throw expected("the closing quotation mark");
                }
                char c = text.charAt(at++);
                if (c == '"') {
                    return out == null ? null : out.toString();
                }
                if (c < 0x20) {
                    at--;
                    throw expected("no control character in a string (it must be escaped)");
                }
                if (c != '\\') {
                    if (out != null) {
                        out.append(c);
                    }
                    continue;
                }
                char escape = at < text.length() ? text.charAt(at) : 0;
                if (escape == 'u') {
                    for (int i = 1; i <= 4; i++) {
                        if (at + i >= text.length() || "0123456789abcdefABCDEF".indexOf(text.charAt(at + i)) < 0) {
                            throw expected("four hex digits after \\u");
                        }
                    }
                    if (out != null) {
                        out.append((char) Integer.parseInt(text, at + 1, at + 5, 16));
                    }
                    at += 5;
                } else if (escape != 0 && "\"\\/bfnrt".indexOf(escape) >= 0) {
                    if (out != null) {
                        out.append("\"\\/\b\f\n\r\t".charAt("\"\\/bfnrt".indexOf(escape)));
                    }
                    at++;
                } else {
                    throw expected("an escape: one of \" \\ / b f n r t u");
                }
            }
        }

        /** RFC 8259 6: {@code [ minus ] int [ frac ] [ exp ]}, {@code int = zero / ( digit1-9 *DIGIT )}. */
        private Number number() {
            int start = at;
            if (peek('-')) {
                at++;
            }
            if (peek('0')) {
                at++;
            } else if (digit()) {
                while (digit()) {
                    at++;
                }
            } else {
                throw expected("a value (an object, array, string, number, true, false or null)");
            }
            boolean integer = true;
            if (peek('.')) {
                at++;
                digits("a digit after the decimal point");
                integer = false;
            }
            if (peek('e') || peek('E')) {
                at++;
                if (peek('+') || peek('-')) {
                    at++;
                }
                digits("a digit in the exponent");
                integer = false;
            }
            return build ? number(text.substring(start, at), integer) : null;
        }

        /** A number the grammar has read, held as org.json would hold it, or exactly when BigDecimal cannot. */
        private static Number number(String literal, boolean integer) {
            if (integer) {
                java.math.BigInteger value = new java.math.BigInteger(literal);
                return value.bitLength() <= 31 ? (Number) value.intValue() : value.bitLength() <= 63
                        ? (Number) value.longValue() : value;
            }
            try {
                return new BigDecimal(literal);
            } catch (NumberFormatException e) {
                return JsonNumber.parse(literal); // an exponent beyond BigDecimal's 32-bit scale
            }
        }

        private void digits(String what) {
            if (!digit()) {
                throw expected(what);
            }
            while (digit()) {
                at++;
            }
        }

        private boolean digit() {
            return at < text.length() && text.charAt(at) >= '0' && text.charAt(at) <= '9';
        }

        private Object literal(String word, Object value) {
            if (!text.startsWith(word, at)) {
                throw expected("a value (an object, array, string, number, true, false or null)");
            }
            at += word.length();
            return build ? value : null;
        }

        /** RFC 8259 2: {@code ws = *( %x20 / %x09 / %x0A / %x0D )}. */
        private void whitespace() {
            while (at < text.length() && " \t\n\r".indexOf(text.charAt(at)) >= 0) {
                at++;
            }
        }

        private boolean peek(char c) {
            return at < text.length() && text.charAt(at) == c;
        }

        private void expect(char c) {
            if (!peek(c)) {
                throw expected("'" + c + "'");
            }
            at++;
        }

        private IllegalArgumentException expected(String what) {
            return new IllegalArgumentException("expected " + what + " at index " + at + (at < text.length() ? ", found '"
                    + text.charAt(at) + "'" : ", found the end of the text"));
        }
    }

    /**
     * A JSON number, exactly: {@code unscaled × 10^exponent}, the unscaled value without trailing zeros (zero is
     * {@code 0 × 10^0}), both of any size (review round 10). RFC 8259 6 has one number type and lets an implementation
     * "set limits on the range and precision of numbers accepted"; this verifier sets none, so a number is never read as
     * another one: BigDecimal's 32-bit scale cannot hold {@code 1e999999999999}, which org.json then kept as the string it
     * was written as (an {@code idx} of it was {@code idxNotInteger}, though it is an integer), and
     * {@code 1e-999999999999}, which org.json turned into the double 0.0 (an {@code idx} of it passed as the integer 0).
     * Integer-ness, sign and order are decided exactly, and the value is never written out digit by digit unless it is
     * short ({@link #toString}), so {@code 1e2000000000} no longer runs the JVM out of memory in a message.
     */
    static final class JsonNumber extends Number implements Comparable<JsonNumber> {

        private static final JsonNumber ZERO = new JsonNumber(java.math.BigInteger.ZERO, java.math.BigInteger.ZERO);
        private final java.math.BigInteger unscaled;
        private final java.math.BigInteger exponent;

        private JsonNumber(java.math.BigInteger unscaled, java.math.BigInteger exponent) {
            this.unscaled = unscaled;
            this.exponent = exponent;
        }

        /**
         * A number written {@code [ "-" ] digits [ "." digits ] [ ("e" / "E") [ "+" / "-" ] digits ]}: RFC 8259 6, or a
         * Java number's {@code toString} ({@code 1E+400}, {@code -0.0}).
         *
         * @throws NumberFormatException when it is none ({@code NaN}, {@code Infinity})
         */
        static JsonNumber parse(String literal) {
            boolean negative = literal.startsWith("-");
            int e = Math.max(literal.indexOf('e'), literal.indexOf('E'));
            String mantissa = literal.substring(negative ? 1 : 0, e < 0 ? literal.length() : e);
            java.math.BigInteger exponent = e < 0 ? java.math.BigInteger.ZERO
                    : new java.math.BigInteger(literal.substring(e + 1));
            int dot = mantissa.indexOf('.');
            String digits = dot < 0 ? mantissa : mantissa.substring(0, dot) + mantissa.substring(dot + 1);
            if (dot >= 0) {
                exponent = exponent.subtract(java.math.BigInteger.valueOf(mantissa.length() - dot - 1L));
            }
            if (digits.isEmpty() || !digits.chars().allMatch(c -> c >= '0' && c <= '9')) {
                throw new NumberFormatException("not a JSON number: " + literal);
            }
            int end = digits.length();
            while (end > 1 && digits.charAt(end - 1) == '0') {
                end--;
            }
            java.math.BigInteger unscaled = new java.math.BigInteger(digits.substring(0, end));
            if (unscaled.signum() == 0) {
                return ZERO;
            }
            return new JsonNumber(negative ? unscaled.negate() : unscaled,
                    exponent.add(java.math.BigInteger.valueOf(digits.length() - (long) end)));
        }

        /** {@code value} exactly. */
        static JsonNumber of(BigDecimal value) {
            return parse(value.toString());
        }

        /**
         * True when the fractional part is zero (JSON Schema 2020-12 validation 6.1.1's "integer"): the unscaled value has
         * no trailing zeros, so only a non-negative exponent leaves none (zero is {@code 0 × 10^0}).
         */
        boolean isInteger() {
            return exponent.signum() >= 0;
        }

        int signum() {
            return unscaled.signum();
        }

        /** The value as a BigDecimal when its scale is a 32-bit int, or null. */
        BigDecimal bigDecimal() {
            java.math.BigInteger scale = exponent.negate();
            return scale.bitLength() < 32 ? new BigDecimal(unscaled, scale.intValue()) : null;
        }

        /** Exactly: by sign, then by the power of ten of the leading digit, then digit by digit. */
        @Override
        public int compareTo(JsonNumber other) {
            int sign = unscaled.signum();
            if (sign != other.unscaled.signum()) {
                return Integer.compare(sign, other.unscaled.signum());
            }
            java.math.BigInteger leading = exponent.add(java.math.BigInteger.valueOf(digits(unscaled)));
            int magnitude = leading.compareTo(other.exponent.add(java.math.BigInteger.valueOf(digits(other.unscaled))));
            if (magnitude == 0) {
                // the same leading power of ten: the exponents differ by no more than the digit counts do
                int shift = exponent.subtract(other.exponent).intValueExact();
                java.math.BigInteger a = unscaled.abs();
                java.math.BigInteger b = other.unscaled.abs();
                magnitude = shift >= 0 ? a.multiply(java.math.BigInteger.TEN.pow(shift)).compareTo(b)
                        : a.compareTo(b.multiply(java.math.BigInteger.TEN.pow(-shift)));
            }
            return sign * magnitude;
        }

        private static int digits(java.math.BigInteger value) {
            return value.abs().toString().length();
        }

        @Override
        public boolean equals(Object other) {
            return other instanceof JsonNumber number && unscaled.equals(number.unscaled) && exponent.equals(number.exponent);
        }

        @Override
        public int hashCode() {
            return unscaled.hashCode() * 31 + exponent.hashCode();
        }

        /**
         * A JSON number literal for the value: plain when its exponent is within 64 of the units ({@code 1796621440.5}),
         * otherwise {@code <unscaled>e<exponent>} ({@code 1e999999999999}), which never expands an exponent's worth of
         * zeros.
         */
        @Override
        public String toString() {
            return exponent.abs().compareTo(java.math.BigInteger.valueOf(64)) <= 0
                    ? new BigDecimal(unscaled, -exponent.intValue()).toPlainString() : unscaled + "e" + exponent;
        }

        @Override
        public int intValue() {
            return (int) doubleValue();
        }

        @Override
        public long longValue() {
            return (long) doubleValue();
        }

        @Override
        public float floatValue() {
            return (float) doubleValue();
        }

        @Override
        public double doubleValue() {
            return Double.parseDouble(unscaled + "e" + exponent);
        }
    }

    /**
     * A URI as RFC 3986 Appendix A's {@code URI} rule reads it, or why it is none (review round 9). Written from the ABNF,
     * not from {@code java.net.URI} (RFC 2396: it refuses an IPvFuture literal and reads a malformed authority such as
     * {@code a:b:c} as a registry name):
     * <pre>
     * URI         = scheme ":" hier-part [ "?" query ] [ "#" fragment ]
     * hier-part   = "//" authority path-abempty / path-absolute / path-rootless / path-empty
     * scheme      = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )
     * authority   = [ userinfo "@" ] host [ ":" port ]
     * userinfo    = *( unreserved / pct-encoded / sub-delims / ":" )
     * host        = IP-literal / IPv4address / reg-name
     * port        = *DIGIT
     * IP-literal  = "[" ( IPv6address / IPvFuture  ) "]"
     * IPvFuture   = "v" 1*HEXDIG "." 1*( unreserved / sub-delims / ":" )
     * reg-name    = *( unreserved / pct-encoded / sub-delims )
     * path-abempty, path-absolute, path-rootless, path-empty: segments of *pchar separated by "/"
     * pchar       = unreserved / pct-encoded / sub-delims / ":" / "@"
     * query       = *( pchar / "/" / "?" )
     * fragment    = *( pchar / "/" / "?" )
     * pct-encoded = "%" HEXDIG HEXDIG
     * unreserved  = ALPHA / DIGIT / "-" / "." / "_" / "~"
     * sub-delims  = "!" / "$" / "&amp;" / "'" / "(" / ")" / "*" / "+" / "," / ";" / "="
     * </pre>
     * No component may hold the character that ends it, so the first ':' ends the scheme, "//" opens the authority and
     * the first '/', '?' or '#' after it ends it, the first '?' opens the query and the first '#' the fragment (the
     * reading of Appendix B); each component is then held to its own rule. Every IPv4address is a reg-name, so the host
     * is an IP-literal or a reg-name. ABNF strings match without case (RFC 5234 2.3), so "v" and the HEXDIG letters do.
     *
     * @param host     the host as written, brackets included; null when there is no authority
     * @param userinfo the userinfo before the host's '@', empty when nothing precedes it; null when there is no '@' (review
     *                 round 10, RFC 9110 4.2.4); set only on a URI without a problem
     */
    record Rfc3986(String scheme, String host, String problem, String userinfo) {

        Rfc3986(String scheme, String host, String problem) {
            this(scheme, host, problem, null);
        }

        private static final Pattern SCHEME = Pattern.compile("[A-Za-z][A-Za-z0-9+\\-.]*");
        private static final Pattern IP_FUTURE = Pattern.compile("[vV][0-9A-Fa-f]+\\.[A-Za-z0-9\\-._~!$&'()*+,;=:]+");
        private static final Pattern H16 = Pattern.compile("[0-9A-Fa-f]{1,4}");
        private static final String DEC_OCTET = "(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])";
        private static final Pattern IPV4 = Pattern.compile(DEC_OCTET + "(?:\\." + DEC_OCTET + "){3}");
        private static final String SUB_DELIMS = "!$&'()*+,;=";

        static Rfc3986 parse(String uri) {
            int colon = uri.indexOf(':');
            if (colon < 0) {
                return new Rfc3986(null, null, "has no scheme, so it is a relative reference, not a URI (RFC 3986 4.1, "
                        + "4.2: URI = scheme \":\" hier-part [ \"?\" query ] [ \"#\" fragment ])");
            }
            String scheme = uri.substring(0, colon);
            if (!SCHEME.matcher(scheme).matches()) {
                return new Rfc3986(null, null, "has the scheme \"" + scheme + "\", which is not scheme = ALPHA *( ALPHA "
                        + "/ DIGIT / \"+\" / \"-\" / \".\" ) (RFC 3986 3.1)");
            }
            String rest = uri.substring(colon + 1);
            int hash = rest.indexOf('#');
            String fragment = hash < 0 ? null : rest.substring(hash + 1);
            String beforeFragment = hash < 0 ? rest : rest.substring(0, hash);
            int question = beforeFragment.indexOf('?');
            String query = question < 0 ? null : beforeFragment.substring(question + 1);
            String path = question < 0 ? beforeFragment : beforeFragment.substring(0, question);
            String host = null;
            String userinfo = null;
            if (path.startsWith("//")) {
                int end = path.indexOf('/', 2);
                String authority = end < 0 ? path.substring(2) : path.substring(2, end);
                path = end < 0 ? "" : path.substring(end);
                String hostPort = authority;
                int at = authority.indexOf('@');
                if (at >= 0) {
                    String problem = component(authority.substring(0, at), ":", "userinfo", "userinfo = *( unreserved "
                            + "/ pct-encoded / sub-delims / \":\" ) (RFC 3986 3.2.1)");
                    if (problem != null) {
                        return new Rfc3986(scheme, null, problem);
                    }
                    hostPort = authority.substring(at + 1);
                    userinfo = authority.substring(0, at);
                }
                String port;
                if (hostPort.startsWith("[")) {
                    int close = hostPort.indexOf(']');
                    if (close < 0) {
                        return new Rfc3986(scheme, null, "opens an IP-literal with \"[\" and never closes it (RFC 3986 "
                                + "3.2.2: IP-literal = \"[\" ( IPv6address / IPvFuture ) \"]\")");
                    }
                    host = hostPort.substring(0, close + 1);
                    String literal = hostPort.substring(1, close);
                    if (!IP_FUTURE.matcher(literal).matches() && !ipv6(literal)) {
                        return new Rfc3986(scheme, host, "has the IP-literal " + host + ", which is neither an IPv6address "
                                + "nor an IPvFuture (RFC 3986 3.2.2: IPvFuture = \"v\" 1*HEXDIG \".\" 1*( unreserved / "
                                + "sub-delims / \":\" ); an IPv6address is eight h16 = 1*4HEXDIG pieces, the last two "
                                + "possibly an IPv4address of four dec-octets, with one \"::\" at most standing for one or "
                                + "more zero pieces)");
                    }
                    String after = hostPort.substring(close + 1);
                    if (!after.isEmpty() && after.charAt(0) != ':') {
                        return new Rfc3986(scheme, host, "has \"" + after + "\" after the IP-literal " + host + ", where "
                                + "only \":\" port may follow (RFC 3986 3.2: authority = [ userinfo \"@\" ] host "
                                + "[ \":\" port ])");
                    }
                    port = after.isEmpty() ? null : after.substring(1);
                } else {
                    int portAt = hostPort.indexOf(':');
                    host = portAt < 0 ? hostPort : hostPort.substring(0, portAt);
                    port = portAt < 0 ? null : hostPort.substring(portAt + 1);
                    String problem = component(host, "", "host", "reg-name = *( unreserved / pct-encoded / sub-delims ) "
                            + "(RFC 3986 3.2.2; an IPv4address is a reg-name too, and a reg-name holds no \":\" or \"@\")");
                    if (problem != null) {
                        return new Rfc3986(scheme, host, problem);
                    }
                }
                if (port != null && !port.chars().allMatch(c -> c >= '0' && c <= '9')) {
                    return new Rfc3986(scheme, host, "has the port \"" + port + "\", and port = *DIGIT (RFC 3986 3.2.3)");
                }
            }
            String problem = component(path, ":@/", "path", "a path is segments of pchar separated by \"/\", and pchar "
                    + "= unreserved / pct-encoded / sub-delims / \":\" / \"@\" (RFC 3986 3.3)");
            if (problem == null && query != null) {
                problem = component(query, ":@/?", "query", "query = *( pchar / \"/\" / \"?\" ) (RFC 3986 3.4)");
            }
            if (problem == null && fragment != null) {
                problem = component(fragment, ":@/?", "fragment", "fragment = *( pchar / \"/\" / \"?\" ) (RFC 3986 3.5)");
            }
            return new Rfc3986(scheme, host, problem, problem == null ? userinfo : null);
        }

        /**
         * Why {@code value} breaks its rule, or null: every character unreserved, a sub-delim or one of {@code extra},
         * and every '%' the start of a pct-encoded triplet (RFC 3986 2.1: pct-encoded = "%" HEXDIG HEXDIG).
         */
        private static String component(String value, String extra, String name, String rule) {
            for (int i = 0; i < value.length(); i++) {
                char c = value.charAt(i);
                if (c == '%') {
                    if (i + 2 >= value.length() || Character.digit(value.charAt(i + 1), 16) < 0
                            || Character.digit(value.charAt(i + 2), 16) < 0 || value.charAt(i + 1) > 0x7f
                            || value.charAt(i + 2) > 0x7f) {
                        return "has the " + name + " \"" + value + "\", whose '%' at index " + i + " is not followed by "
                                + "two hex digits (RFC 3986 2.1: pct-encoded = \"%\" HEXDIG HEXDIG)";
                    }
                    i += 2;
                } else if (!(c < 0x80 && (Character.isLetterOrDigit(c) || "-._~".indexOf(c) >= 0)
                        || SUB_DELIMS.indexOf(c) >= 0 || extra.indexOf(c) >= 0)) {
                    return "has the " + name + " \"" + value + "\", which holds '" + c + "' (U+" + String.format("%04X",
                            (int) c) + ") at index " + i + ": " + rule + (c < 0x21 || c > 0x7e ? "; a URI is a sequence "
                            + "of ASCII characters (RFC 3986 2)" : "");
                }
            }
            return null;
        }

        /**
         * RFC 3986 3.2.2's IPv6address: eight 16-bit pieces, h16 = 1*4HEXDIG, the last two possibly one IPv4address
         * (ls32), separated by ":", with at most one "::" that stands for one or more zero pieces; so without "::" there
         * are exactly eight and with it at most seven.
         */
        static boolean ipv6(String address) {
            int gap = address.indexOf("::");
            if (gap < 0) {
                return pieces(address, true) == 8;
            }
            // a second "::" leaves an empty piece on the right, which no h16 matches
            int left = pieces(address.substring(0, gap), false);
            int right = pieces(address.substring(gap + 2), true);
            return left >= 0 && right >= 0 && left + right <= 7;
        }

        /** The 16-bit pieces {@code h16 *( ":" h16 )} stands for, an IPv4address last counting two, or -1. */
        private static int pieces(String part, boolean ipv4Last) {
            if (part.isEmpty()) {
                return 0;
            }
            String[] groups = part.split(":", -1);
            int count = 0;
            for (int i = 0; i < groups.length; i++) {
                if (ipv4Last && i == groups.length - 1 && IPV4.matcher(groups[i]).matches()) {
                    count += 2;
                } else if (H16.matcher(groups[i]).matches()) {
                    count++;
                } else {
                    return -1;
                }
            }
            return count;
        }
    }

    // ---- Multipaz's own validation, mapped to the checks ---------------------------------------------------------

    /** One Multipaz finding, mapped to a problem code of the check that owns its rule. */
    record Finding(String code, String message) {}

    /**
     * Maps a Multipaz finding message (the prefix of the 0.102.0 text) to the check whose rule it is; a rule with no
     * check is a finding the gate deliberately does not count, with the reason why.
     */
    record FindingRule(Pattern message, String check, String code, String ignoredBecause) {}

    private static FindingRule rule(String message, String check, String code) {
        return new FindingRule(Pattern.compile(message), check, code, null);
    }

    private static FindingRule ignore(String message, String because) {
        return new FindingRule(Pattern.compile(message), null, null, because);
    }

    /**
     * Every finding Multipaz 0.102.0's {@code SdJwt.validate}, {@code validateVc} and {@code Disclosure.validate} can
     * report, first match wins. The parent POM pins Multipaz exactly, and an unmapped message fails
     * {@code sdjwt.multipaz:unmapped}, so a Multipaz upgrade that rewords a finding is noticed, not lost.
     */
    static final List<FindingRule> MULTIPAZ_FINDINGS = List.of(
            rule("SD-JWT (VC )?header is missing 'typ'", CHECK_TYP, "missing"),
            rule("SD-JWT header has unrecognized 'typ'|SD-JWT VC header 'typ' must be one of", CHECK_TYP, "wrong"),
            rule("SD-JWT header is missing 'alg'", CHECK_ALG, "missing"),
            rule("Unsupported signing algorithm", CHECK_ALG, "notAllowed"),
            rule("SD-JWT header does not contain 'x5c'", CHECK_X5C, "missing"),
            rule("SD-JWT 'x5c' certificate chain is empty", CHECK_X5C, "empty"),
            rule("Issuer certificate in 'x5c' has Basic Constraints CA=true", CHECK_LEAF_PROFILE, "isCa"),
            rule("Issuer certificate in 'x5c' has KEY_CERT_SIGN", CHECK_LEAF_PROFILE, "keyCertSign"),
            rule("Issuer certificate in 'x5c' does not have DIGITAL_SIGNATURE", CHECK_LEAF_PROFILE, "noDigitalSignature"),
            rule("Issuer certificate is (not yet valid|expired)", CHECK_ANCHOR, "notValidAt:0"),
            rule("SD-JWT issuer signature verification failed|Error verifying SD-JWT issuer signature", CHECK_SIGNATURE,
                    "invalid"),
            rule("SD-JWT missing 'iss'", CHECK_SAN, "noIss"),
            rule("Unsupported digest algorithm in '_sd_alg'", CHECK_DISCLOSURES, "unknownSdAlg"),
            rule("Element in '_sd' array is not a string|Array digest element '\\.\\.\\.' is not a string",
                    CHECK_DISCLOSURES, "nonString"),
            rule("Circular disclosure reference", CHECK_DISCLOSURES, "duplicateDigest"),
            rule("Duplicate disclosure with digest", CHECK_DISCLOSURES, "duplicateDisclosure"),
            rule("Orphaned disclosure", CHECK_DISCLOSURES, "orphan"),
            rule("Array element disclosure .* is referenced in an object '_sd'", CHECK_DISCLOSURES, "arrayDisclosureInSd"),
            rule("Object property disclosure .* is referenced in an array", CHECK_DISCLOSURES, "objectDisclosureInArray"),
            rule("Disclosed claim .* collides with existing claim", CHECK_DISCLOSURES, "claimExists"),
            rule("Disclosure claim name cannot be '|Claim '(_sd|\\.\\.\\.)' cannot be selectively disclosed",
                    CHECK_DISCLOSURES, "illegalName"),
            rule("Claim '.*' cannot be selectively disclosed", CHECK_DISCLOSURES, "notDisclosable"),
            rule("Disclosure salt", CHECK_DISCLOSURES, "weakSalt"),
            // review round 8: a Multipaz 0.102.0 deviation, recorded like its name-only findings (review round 4)
            ignore("Disclosure claim name cannot be empty", "RFC 9901 4.2.1: the claim name \"MUST be a string and MUST "
                    + "NOT be _sd, ..., or a claim name existing in the object as a permanently disclosed claim\", and 7.1 "
                    + "rejects only those names; the empty string is a string, so the disclosure is valid (a Multipaz "
                    + "0.102.0 deviation)"),
            rule("Failed to parse disclosure|Disclosure string cannot be empty", CHECK_DISCLOSURES, "notDisclosure"),
            ignore("Digest '.*' referenced in claims tree is missing from SD-JWT disclosures",
                    "a digest without a disclosure is a decoy or a withheld claim (RFC 9901 4.2.5, 7.1)"),
            rule("SD-JWT VC missing 'vct'", CHECK_VCT, "missing"),
            rule("SD-JWT 'cnf' claim is not a JSON object", CHECK_CNF, "notObject"),
            // the code for a cnf without jwk is the verifier's own reading of it (Doc.cnfWithoutJwkCode): kidOnly, or no
            // holder key at all
            rule("SD-JWT 'cnf' claim does not contain 'jwk'", CHECK_CNF, "kidOnly"),
            rule("Failed to parse public key from 'cnf.jwk'", CHECK_CNF, "jwkMalformed"),
            rule("SD-JWT is expired", CHECK_VALIDITY, "expired"),
            rule("SD-JWT is not yet valid", CHECK_VALIDITY, "nbfFuture"),
            rule("SD-JWT 'exp' .* must be later than 'nbf'", CHECK_VALIDITY, "expBeforeNbf"),
            rule("SD-JWT 'exp' .* must be later than 'iat'", CHECK_VALIDITY, "expBeforeIat"),
            rule("SD-JWT issuance/validity", CHECK_VALIDITY, "outsideCertValidity"),
            ignore("SD-JWT 'nbf' .* is earlier than 'iat'", "no SD-JWT or JWT rule orders nbf after iat"),
            ignore("SD-JWT 'exp' .* is after issuer certificate validity",
                    "no SD-JWT VC or HAIP rule ends a credential with its signer certificate"),
            rule("SD-JWT VC 'status' claim is not a JSON object", CHECK_STATUS, "notObject"),
            rule("Failed to parse 'status' claim", CHECK_STATUS, "unreadable"));

    /**
     * True for the one Multipaz failure the gate expects: {@code X509Cert.getBasicConstraints} takes the first element of
     * the extension's SEQUENCE, and a leaf that encodes cA FALSE as an empty SEQUENCE (the DER default, valid per RFC
     * 5280 4.2.1.9; BouncyCastle writes it so) has none.
     */
    private static boolean emptyBasicConstraints(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause()) {
            if (t instanceof NoSuchElementException && Arrays.stream(t.getStackTrace()).anyMatch(frame ->
                    frame.getClassName().equals(X509Cert.class.getName())
                            && frame.getMethodName().equals("getBasicConstraints"))) {
                return true;
            }
        }
        return false;
    }

    // ---- the parsed credential -----------------------------------------------------------------------------------

    /** A parsed SD-JWT: the wire split and decoded once, Multipaz's reads of it made once; every rule is a check on it. */
    static final class Doc {

        private final String received;
        private final String text;
        private final String issuerJws;
        private final JSONObject header;
        private final JSONObject payload;
        private final List<String> disclosures;
        private final List<String> structureProblems;
        private final Options options;
        private final List<X509Certificate> certificates = new ArrayList<>();
        private String x5cProblem;
        /** The x5c leaf's key as Multipaz reads it ({@code X509Cert.getPublicKey}), or why it cannot. */
        private org.multipaz.crypto.PublicKey leafKey;
        private String leafKeyProblem;
        /** The digest algorithm, or null when {@code _sd_alg} is not usable ({@link #sdAlgProblem} says why). */
        private Algorithm sdAlg;
        private String sdAlgName;
        private String sdAlgProblem;
        /** Multipaz's model of the bytes as received, or why it refused them. */
        private SdJwt multipaz;
        private String multipazFailure;
        /**
         * Multipaz {@code SdJwt.verify(leafKey)}: the payload with every disclosure processed in, or why it refused. A
         * refused issuer signature is {@link #multipazSignatureFailure} (sdjwt.signature's), and the processing is then
         * re-run without a key so the same defect does not also fail sdjwt.disclosures.
         */
        private JsonObject processed;
        private String processingFailure;
        /** True when {@code SdJwt.verify} verified the issuer JWS under the leaf key and processed the disclosures. */
        private boolean issuerSignatureVerified;
        private String multipazSignatureFailure;
        /** Multipaz {@code validateVc}, mapped: by check, plus what it ignored, skipped or failed on. */
        private final Map<String, List<Finding>> findings = new HashMap<>();
        private final List<String> ignored = new ArrayList<>();
        private String validateSkipped;
        private String validateFailed;
        private int multipazFindings;

        private Doc(String received, String text, String issuerJws, List<String> disclosures, List<String> structureProblems,
                    Options options) {
            this.received = received;
            this.options = options;
            this.text = text;
            this.issuerJws = issuerJws;
            this.disclosures = List.copyOf(disclosures);
            this.structureProblems = List.copyOf(structureProblems);
            String[] jws = issuerJws.split("\\.", -1);
            byte[] headerBytes;
            byte[] payloadBytes;
            try {
                headerBytes = Base64.getUrlDecoder().decode(jws[0]);
                payloadBytes = Base64.getUrlDecoder().decode(jws[1]);
            } catch (RuntimeException e) {
                throw new IllegalArgumentException("the issuer JWS header or payload is not base64url: " + describe(e), e);
            }
            // review round 10: both are read strictly before anything else reads them (RFC 7515 5.2 step 3, RFC 7519 7.2
            // step 10); either one that is no JSON object stops the verification at sdjwt.signature:notJson
            List<String> notJson = new ArrayList<>();
            this.header = jsonObject(headerBytes, "the issuer JWS header", JOSE_HEADER_RULE, notJson);
            this.payload = jsonObject(payloadBytes, "the issuer JWS payload", CLAIMS_RULE, notJson);
            if (!notJson.isEmpty()) {
                List<VerificationReport.Problem> problems = new ArrayList<>();
                String parts = jwsPartsProblem(jws);
                if (parts != null) {
                    problems.add(new VerificationReport.Problem("notBase64url", "in the issuer JWS, " + parts));
                }
                problems.add(new VerificationReport.Problem("notJson", String.join("; ", notJson)));
                throw new IssuerJwsNotJson(problems);
            }
        }

        /** Splits the received text: the only failure here is a text that is not an SD-JWT at all. */
        static Doc parse(String received, Instant at, Options options) {
            String raw = received == null ? "" : received;
            String text = raw.strip();
            String[] parts = text.split("~", -1);
            if (parts[0].isEmpty() || parts[0].split("\\.", -1).length != 3) {
                throw new IllegalArgumentException("not <jws>~<disclosure>...~: the first segment is not a JWS");
            }
            boolean trailing = text.endsWith("~");
            List<String> disclosures = new ArrayList<>();
            List<String> problems = new ArrayList<>();
            for (int i = 1; i < (trailing ? parts.length - 1 : parts.length); i++) {
                if (parts[i].isEmpty()) {
                    problems.add("emptyDisclosure");
                } else {
                    disclosures.add(parts[i]);
                }
            }
            if (!trailing) {
                problems.add("noTrailingTilde");
            }
            Doc doc = new Doc(raw, text, parts[0], disclosures, problems, options);
            doc.read(at);
            return doc;
        }

        /** Everything the checks share that a defect can spoil: {@code _sd_alg}, the x5c, Multipaz's own reads. */
        private void read(Instant at) {
            Object declared = payload.opt("_sd_alg");
            if (declared == null) {
                sdAlg = Algorithm.SHA256;
                sdAlgName = "sha-256 (RFC 9901 4.1.1: the default when _sd_alg is absent)";
            } else if (!(declared instanceof String name)) {
                sdAlgProblem = "sdAlgNotString";
            } else if (!SD_ALGS.containsKey(name)) {
                sdAlgProblem = "unknownSdAlg";
            } else {
                sdAlg = SD_ALGS.get(name);
                sdAlgName = name;
            }
            JSONArray x5c = header.optJSONArray("x5c");
            for (int i = 0; x5c != null && i < x5c.length(); i++) {
                try {
                    certificates.add((X509Certificate) CertificateFactory.getInstance("X.509")
                            .generateCertificate(new ByteArrayInputStream(Base64.getDecoder().decode(x5c.getString(i)))));
                } catch (GeneralSecurityException | RuntimeException e) {
                    x5cProblem = "x5c entry " + i + " is not a DER certificate: " + describe(e);
                    certificates.clear();
                    break;
                }
            }
            if (!certificates.isEmpty()) {
                try {
                    leafKey = new X509Cert(ByteStringKt.ByteString(certificates.get(0).getEncoded())).getPublicKey();
                } catch (Throwable e) {
                    rethrowIfFatal(e);
                    leafKeyProblem = describe(e);
                }
            }
            try {
                multipaz = await(c -> SdJwt.Companion.fromCompactSerialization(received, c));
            } catch (Throwable e) {
                rethrowIfFatal(e);
                multipazFailure = describe(e);
                return;
            }
            if (sdAlg != null) {
                process();
            }
            ValidationResult result;
            try {
                result = await(c -> multipaz.validateVc(null, kotlinInstant(at), c));
            } catch (Throwable e) {
                rethrowIfFatal(e);
                if (emptyBasicConstraints(e)) {
                    validateSkipped = "Multipaz SdJwt.validateVc throws " + describe(e) + " in X509Cert.getBasicConstraints: "
                            + "the leaf encodes cA FALSE as an empty basicConstraints SEQUENCE, the DER default and valid "
                            + "(RFC 5280 4.2.1.9), which Multipaz 0.102.0 cannot read; the JDK checks stand alone";
                } else {
                    validateFailed = describe(e);
                }
                return;
            }
            for (ValidationFinding finding : result.getFindings()) {
                map(finding);
            }
        }

        /**
         * Multipaz {@code SdJwt.verify} with the x5c leaf key: the issuer JWS is verified, then the disclosures are
         * processed, in one call. When it refuses the signature, the processing alone runs again without a key.
         */
        private void process() {
            try {
                processed = await(c -> multipaz.verify(leafKey, c));
                issuerSignatureVerified = leafKey != null;
                return;
            } catch (Throwable e) {
                rethrowIfFatal(e);
                if (leafKey == null || !signatureFailure(e)) {
                    processingFailure = describe(e);
                    return;
                }
                multipazSignatureFailure = describe(e) + (e.getCause() == null ? "" : " (" + describe(e.getCause()) + ")");
            }
            try {
                processed = await(c -> multipaz.verify(null, c));
            } catch (Throwable e) {
                rethrowIfFatal(e);
                processingFailure = describe(e);
            }
        }

        private static boolean signatureFailure(Throwable e) {
            for (Throwable t = e; t != null; t = t.getCause()) {
                if (t instanceof org.multipaz.crypto.SignatureVerificationException) {
                    return true;
                }
            }
            return false;
        }

        private void map(ValidationFinding finding) {
            multipazFindings++;
            String message = finding.getSeverity() + ": " + finding.getMessage();
            for (FindingRule rule : MULTIPAZ_FINDINGS) {
                if (!rule.message().matcher(finding.getMessage()).lookingAt()) {
                    continue;
                }
                if (rule.check() == null) {
                    ignored.add(message + " (not counted: " + rule.ignoredBecause() + ")");
                } else if (rule.check().equals(CHECK_SAN) && rule.code().equals("noIss") && !options.requireIss()) {
                    ignored.add(message + " (not counted: iss is OPTIONAL, SD-JWT VC -28 2.2.2.3, and this verifier's "
                            + "policy does not require it, Options.requireIss)");
                } else if (sdAlg == null && rule.check().equals(CHECK_DISCLOSURES) && !rule.code().equals("unknownSdAlg")) {
                    // Multipaz hashes an unknown _sd_alg as sha-256; nothing computed under that fallback is evidence
                    ignored.add(message + " (not counted: computed under Multipaz's sha-256 fallback for an unusable _sd_alg)");
                } else if (rule.code().equals("notDisclosable") && nestedNameOnly(finding.getMessage())) {
                    ignored.add(message + " (not counted: Multipaz refuses the name at every depth, but SD-JWT VC -28 "
                            + "2.2.2.3 and RFC 9901 9.7 restrict the registered top-level claims and, for -28's, their "
                            + "subclaims; the verifier's own walk finds no disclosure of that name at the top level or "
                            + "under such a claim, so it is a claim of a disclosable object)");
                } else {
                    String code = rule.check().equals(CHECK_CNF) && rule.code().equals("kidOnly") ? cnfWithoutJwkCode()
                            : rule.code();
                    findings.computeIfAbsent(rule.check(), check -> new ArrayList<>()).add(new Finding(code, message));
                }
                return;
            }
            findings.computeIfAbsent(CHECK_MULTIPAZ, check -> new ArrayList<>()).add(new Finding("unmapped", message));
        }

        /**
         * True when Multipaz's "Claim 'X' cannot be selectively disclosed" names a claim the verifier's own walk did not
         * refuse: every disclosure of X sits inside an object that may be disclosed ({@code employment.status},
         * {@code address.cnf}). When the walk could not run, Multipaz's finding counts.
         */
        private boolean nestedNameOnly(String multipazMessage) {
            Matcher matcher = NOT_DISCLOSABLE_FINDING.matcher(multipazMessage);
            if (!matcher.lookingAt()) {
                return false;
            }
            Walk walk = walk();
            return walk.failure() == null && !walk.notDisclosable().contains(matcher.group(1));
        }

        private String secondOpinion() {
            if (multipaz == null) {
                return "Multipaz could not read the credential, so it gives no second opinion";
            }
            return validateSkipped != null ? "the Multipaz second opinion is skipped: " + validateSkipped
                    : validateFailed != null ? "Multipaz validateVc failed (sdjwt.multipaz says how)"
                    : "Multipaz validateVc agrees";
        }

        // ---- sdjwt.compact ---------------------------------------------------------------------------------------

        /**
         * The compact serialization: no surrounding whitespace, the trailing {@code ~}, no empty segment, every disclosure
         * unpadded base64url (review round 9), Multipaz reads it.
         */
        String structure(Problems problems) {
            if (!received.equals(text)) {
                problems.add("whitespace", "the credential carries whitespace around it; the compact serialization is the "
                        + "bytes between the first character of the JWS and the last '~', and Multipaz is given them as received");
            }
            if (structureProblems.contains("noTrailingTilde")) {
                problems.add("noTrailingTilde", "the credential does not end with '~' (RFC 9901 4: <JWS>~<disclosure>~...~)");
            }
            if (structureProblems.contains("emptyDisclosure")) {
                problems.add("emptyDisclosure", "the credential has an empty segment ('~~'): an empty disclosure is not a "
                        + "base64url disclosure");
            }
            List<String> notBase64url = new ArrayList<>();
            for (int i = 0; i < disclosures.size(); i++) {
                if (!BASE64URL.matcher(disclosures.get(i)).matches()) {
                    notBase64url.add("disclosure " + i + " " + shorten(disclosures.get(i)) + " ("
                            + outsideBase64url(disclosures.get(i)) + ")");
                }
            }
            if (!notBase64url.isEmpty()) {
                problems.add("notBase64url", String.join(", ", notBase64url) + (notBase64url.size() == 1 ? " is" : " are")
                        + " not base64url: RFC 9901 4: \"DISCLOSURE = BASE64URL\", \"BASE64URL = 1*(ALPHA / DIGIT / \"-\" "
                        + "/ \"_\")\", and 4.2.3: \"The digest MUST be computed over the US-ASCII bytes of the base64url-encoded value that is the Disclosure\", so a "
                        + "padded or otherwise altered encoding is another Disclosure (RFC 7515 2: base64url \"with all "
                        + "trailing '=' characters omitted\")");
            }
            if (multipazFailure != null) {
                problems.add("notCompact", "Multipaz SdJwt.fromCompactSerialization refuses the bytes as received: "
                        + multipazFailure);
                return null;
            }
            return "Multipaz reads the issuer JWS and " + disclosures.size() + " disclosure(s), trailing '~'";
        }

        // ---- sdjwt.header.typ, sdjwt.header.alg, sdjwt.x5c -------------------------------------------------------

        /** The header {@code typ} the surface declares. */
        String typ(Problems problems, Options options) {
            String typ = text(header, "typ");
            if (typ == null) {
                problems.add("missing", "the JWS header carries no typ; SD-JWT VC -28 2.2.1 requires it (\"The typ value "
                        + "MUST use dc+sd-jwt\"), and the OpenID4VCI draft-13 surface declares vc+sd-jwt");
                return null;
            }
            String bare = typ.startsWith("application/") ? typ.substring("application/".length()) : typ;
            if (!bare.equals(options.expectedTyp())) {
                problems.add("wrong", "typ is " + typ + "; this surface declares " + options.expectedTyp()
                        + " (vc+sd-jwt, the OpenID4VCI draft-13 surface's typ, on an /oid4vci credential is the 0.14.0 "
                        + "alias leaking through)");
                return null;
            }
            return "typ " + typ;
        }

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

        /** {@code x5c} present and readable, leaf first (the signature and chain checks hold the order). */
        String x5c(Problems problems) {
            if (!header.has("x5c")) {
                problems.add("missing", "the JWS header carries no x5c: a wallet cannot build the issuer's key from the "
                        + "credential (HAIP SD-JWT VC: x5c present, no anchor)");
                return null;
            }
            JSONArray x5c = header.optJSONArray("x5c");
            if (x5c == null) {
                problems.add("notArray", "x5c is not an array of base64-encoded certificates: " + header.get("x5c"));
            } else if (x5c.isEmpty()) {
                problems.add("empty", "x5c is an empty array");
            } else if (x5cProblem != null) {
                problems.add("unreadable", x5cProblem);
            } else {
                return "x5c carries " + certificates.size() + " certificate(s), leaf "
                        + certificates.get(0).getSubjectX500Principal();
            }
            return null;
        }

        // ---- x5c.noSelfSigned, x5c.leafProfile -------------------------------------------------------------------

        /**
         * No self-signed certificate in {@code x5c} (HAIP: the trust anchor stays out of the credential). Self-signed is
         * RFC 5280 3.2's: a self-issued certificate (subject and issuer the same name, 6.1) whose signature verifies under
         * the key it binds. A self-issued certificate another key signed, such as a CA's key-rollover certificate, is
         * no anchor and passes (review round 6).
         */
        String noSelfSigned(Problems problems) {
            for (int i = 0; i < certificates.size(); i++) {
                X509Certificate certificate = certificates.get(i);
                if (selfSigned(certificate)) {
                    problems.add("selfSigned:" + i, "x5c certificate " + i + " (" + certificate.getSubjectX500Principal()
                            + ") is self-signed: it names itself as its issuer and its signature verifies under its own "
                            + "key (RFC 5280 3.2), which makes it an anchor, and HAIP keeps the anchor out of x5c");
                }
            }
            return certificates.isEmpty() ? "no x5c certificate to inspect" : "no self-signed certificate in x5c";
        }

        private static boolean selfSigned(X509Certificate certificate) {
            if (!selfIssued(certificate)) {
                return false;
            }
            try {
                certificate.verify(certificate.getPublicKey());
                return true;
            } catch (GeneralSecurityException | RuntimeException e) {
                return false;
            }
        }

        /**
         * The signing leaf is an end entity (RFC 5280 4.2.1.9 and 4.2.1.3): basicConstraints cA FALSE or absent, no
         * keyCertSign, and digitalSignature whenever keyUsage is present. The JDK reading decides; Multipaz's
         * {@code validate} gives its own opinion on the same three rules.
         */
        String leafProfile(Problems problems) {
            if (certificates.isEmpty()) {
                return "no x5c leaf to profile";
            }
            X509Certificate leaf = certificates.get(0);
            if (leaf.getBasicConstraints() >= 0) {
                problems.add("isCa", "the leaf " + leaf.getSubjectX500Principal() + " asserts basicConstraints cA TRUE: a "
                        + "credential signer is an end entity, never a CA (RFC 5280 4.2.1.9)");
            }
            boolean[] usage = leaf.getKeyUsage();
            if (usage != null && usage.length > 5 && usage[5]) {
                problems.add("keyCertSign", "the leaf's keyUsage asserts keyCertSign: a key that signs credentials must not "
                        + "sign certificates (RFC 5280 4.2.1.3)");
            }
            if (usage != null && !usage[0]) {
                problems.add("noDigitalSignature", "the leaf's keyUsage omits digitalSignature, the one use a credential "
                        + "signature needs (RFC 5280 4.2.1.3)");
            }
            return "the JDK reads an end-entity leaf (" + (usage == null ? "no keyUsage" : "keyUsage digitalSignature")
                    + ", not a CA); " + secondOpinion();
        }

        // ---- sdjwt.signature, x5c.anchor, x5c.san ----------------------------------------------------------------

        /**
         * The issuer JWS verifies under the {@code x5c} leaf key, as Multipaz reads the leaf and the JWS: its
         * {@code JsonWebSignature.verify} on the JWS alone, and its {@code SdJwt.verify} given the leaf key, which checks
         * the signature before it processes the disclosures. Either refusal is {@code invalid}.
         */
        String signature(Problems problems) {
            String crit = critProblem(header);
            if (crit != null) {
                problems.add("crit", "the issuer JWS header's " + crit);
            }
            String parts = jwsPartsProblem(issuerJws.split("\\.", -1));
            if (parts != null) {
                problems.add("notBase64url", "in the issuer JWS, " + parts);
            }
            if (certificates.isEmpty()) {
                problems.add("noCertificate", "no x5c leaf certificate to verify the issuer JWS with");
                return null;
            }
            if (leafKey == null) {
                problems.add("noCertificate", "Multipaz cannot read the x5c leaf's key: " + leafKeyProblem);
                return null;
            }
            try {
                verifyJws(issuerJws, leafKey);
            } catch (Throwable e) {
                rethrowIfFatal(e);
                problems.add("invalid", "Multipaz JsonWebSignature.verify rejects the issuer JWS under the x5c leaf: "
                        + describe(e));
            }
            if (multipazSignatureFailure != null) {
                problems.add("invalid", "Multipaz SdJwt.verify, given the x5c leaf key, refuses the issuer signature: "
                        + multipazSignatureFailure);
            }
            if (!problems.isEmpty()) {
                return null;
            }
            String sdJwtVerify = issuerSignatureVerified ? "and SdJwt.verify with the leaf key, which then processed the "
                    + "disclosures" : multipaz == null ? "SdJwt.verify not run: Multipaz cannot read the credential"
                    : sdAlg == null ? "SdJwt.verify not run: _sd_alg is unusable (sdjwt.disclosures)"
                    : "SdJwt.verify refused the disclosures (sdjwt.disclosures:rejected), so the verdict is "
                    + "JsonWebSignature.verify's alone";
            return "Multipaz verifies " + text(header, "alg") + " under the x5c leaf " + certificates.get(0)
                    .getSubjectX500Principal() + " (JsonWebSignature.verify; " + sdJwtVerify + ")";
        }

        /**
         * The {@code x5c} chain, then its anchor. RFC 7515 4.1.6 has each certificate after the first be "the one used to
         * certify the previous one", and RFC 5280 6.1 holds each such pair to rules that need no anchor, so they run
         * whether one is supplied or not ({@link #chain}). Only the trust decision is the anchor's: without one it is
         * {@code noAnchorSupplied}, which stands for that decision alone and hides nothing the chain itself shows, the
         * JDK's RFC 5280 6.1 path processing included ({@link #unanchoredPath}, review round 6); with one, no {@code x5c}
         * certificate is the anchor (HAIP), the last of the rest is issued by it, it is valid, and the JDK's PKIX
         * validator agrees.
         */
        String anchor(Problems problems, Optional<X509Certificate> supplied, Instant at) throws GeneralSecurityException {
            chain(problems, at);
            if (supplied.isEmpty()) {
                unanchoredPath(problems, at);
                problems.add("noAnchorSupplied", "no trust anchor supplied: the chain-to-anchor decision cannot be made "
                        + "(HAIP keeps the anchor out of x5c, so the verifier must be given it); everything else was checked "
                        + "without it: the x5c certificates' own chaining and validity, and the JDK's RFC 5280 6.1 path "
                        + "processing of every x5c certificate, the topmost included");
                return null;
            }
            X509Certificate anchor = supplied.get();
            List<X509Certificate> path = new ArrayList<>();
            for (int i = 0; i < certificates.size(); i++) {
                if (certificates.get(i).equals(anchor)) {
                    problems.add("anchorInX5c", "x5c certificate " + i + " is the trust anchor " + anchor.getSubjectX500Principal()
                            + ": HAIP keeps the anchor out of x5c, self-signed or not");
                } else {
                    path.add(certificates.get(i));
                }
            }
            if (path.isEmpty()) {
                problems.add("onlyAnchor", certificates.isEmpty() ? "x5c carries no certificate to chain to "
                        + anchor.getSubjectX500Principal() : "x5c carries only the anchor");
                return null;
            }
            if (!issuedBy(path.get(path.size() - 1), anchor)) {
                problems.add("notAnchored", path.get(path.size() - 1).getSubjectX500Principal() + " is not issued by the "
                        + "anchor " + anchor.getSubjectX500Principal());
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

        /**
         * RFC 5280 6.1 over the {@code x5c} certificates as received, anchor or not. Each certificate is valid at the
         * verification time ({@code notValidAt:i}, 6.1.3 (a)(2)). Certificate i names certificate i+1's subject as its
         * issuer ({@code issuerNameMismatch}, (a)(4)) and its signature verifies under certificate i+1's key
         * ({@code issuerSignatureInvalid}, (a)(1)): either failing means certificate i+1 did not issue certificate i, and
         * neither is declarable. Certificate i+1 certifies, so it is a CA ({@code issuerNotCa}: basicConstraints cA TRUE,
         * 6.1.4 (k); keyCertSign when keyUsage is present, (n)) whose pathLenConstraint admits the non-self-issued
         * intermediates between it and the leaf ({@code pathLenExceeded}, (l) and (m)).
         */
        private void chain(Problems problems, Instant at) {
            for (int i = 0; i < certificates.size(); i++) {
                X509Certificate certificate = certificates.get(i);
                if (!validAt(certificate, at)) {
                    problems.add("notValidAt:" + i, "x5c certificate " + i + " (" + certificate.getSubjectX500Principal()
                            + ") is not valid at " + at + " (RFC 5280 6.1.3 (a)(2))");
                }
                if (i + 1 == certificates.size()) {
                    break;
                }
                X509Certificate issuer = certificates.get(i + 1);
                String next = "certificate " + (i + 1) + " (" + issuer.getSubjectX500Principal() + ")";
                if (!certificate.getIssuerX500Principal().equals(issuer.getSubjectX500Principal())) {
                    problems.add("issuerNameMismatch", "x5c certificate " + i + " names its issuer "
                            + certificate.getIssuerX500Principal() + ", not the subject of " + next + ": RFC 7515 4.1.6 "
                            + "has each x5c certificate certify the one before it and RFC 5280 6.1.3 (a)(4) chains them by "
                            + "name, so the chain is broken there, whatever anchor it is given");
                }
                try {
                    certificate.verify(issuer.getPublicKey());
                } catch (GeneralSecurityException | RuntimeException e) {
                    problems.add("issuerSignatureInvalid", "x5c certificate " + i + "'s signature does not verify under the "
                            + "key of " + next + " (RFC 5280 6.1.3 (a)(1)), so " + next + " did not issue it: "
                            + describe(e));
                }
                if (issuer.getBasicConstraints() < 0) {
                    problems.add("issuerNotCa", next + " certifies x5c certificate " + i + " but asserts no "
                            + "basicConstraints cA TRUE (RFC 5280 6.1.4 (k))");
                }
                boolean[] usage = issuer.getKeyUsage();
                if (usage != null && (usage.length <= 5 || !usage[5])) {
                    problems.add("issuerNotCa", next + " certifies x5c certificate " + i + " but its keyUsage omits "
                            + "keyCertSign (RFC 5280 6.1.4 (n))");
                }
                int pathLength = issuer.getBasicConstraints();
                long below = certificates.subList(1, i + 1).stream().filter(c -> !selfIssued(c)).count();
                if (pathLength >= 0 && below > pathLength) {
                    problems.add("pathLenExceeded", next + " has pathLenConstraint " + pathLength + " but " + below
                            + " non-self-issued intermediate certificate(s) follow it toward the leaf (RFC 5280 6.1.4 "
                            + "(l), (m))");
                }
            }
        }

        /**
         * RFC 5280 6.1 path processing over the {@code x5c} as received when no anchor is supplied (review round 6). The
         * JDK's PKIX validator processes every certificate of a path but never its trust anchor's extensions, so making
         * the topmost {@code x5c} certificate the anchor would leave its unknown critical extensions (6.1.4 (o)) and its
         * name constraints over the certificates below it (6.1.3 (b), (c); 6.1.4 (g)) unchecked. Instead the JDK is
         * given the topmost certificate's own TBSCertificate, byte for byte, signed by a provisional key whose public
         * half, under that certificate's own issuer name, is the provisional anchor ({@link #provisionalCopy}). Every
         * {@code x5c} certificate is then processed as an anchored run processes it, and a failure is reported under the
         * anchored run's code ({@code pkix:<reason>}). Only the topmost certificate's signature under its real issuer,
         * which is the trust decision, is left to {@code noAnchorSupplied}. The copy is never seen outside this method.
         */
        private void unanchoredPath(Problems problems, Instant at) throws GeneralSecurityException {
            if (certificates.isEmpty()) {
                return;
            }
            X509Certificate top = certificates.get(certificates.size() - 1);
            KeyPair provisional = provisionalKey(top);
            List<X509Certificate> path = new ArrayList<>(certificates.subList(0, certificates.size() - 1));
            path.add(provisionalCopy(top, provisional.getPrivate()));
            PKIXParameters parameters = new PKIXParameters(Set.of(new TrustAnchor(top.getIssuerX500Principal(),
                    provisional.getPublic(), null)));
            parameters.setRevocationEnabled(false);
            parameters.setDate(Date.from(at));
            try {
                CertPathValidator.getInstance("PKIX").validate(CertificateFactory.getInstance("X.509")
                        .generateCertPath(new ArrayList<java.security.cert.Certificate>(path)), parameters);
            } catch (CertPathValidatorException e) {
                problems.add("pkix:" + e.getReason(), "JDK PKIX over the x5c as received, without an anchor (its topmost "
                        + "certificate processed as a path certificate under a provisional anchor, so only the trust "
                        + "decision is left out): " + describe(e));
            }
        }

        /**
         * One provisional key per signature family (per modulus length for RSA), made once: it signs nothing but
         * {@link #provisionalCopy}'s copies.
         */
        private static final Map<String, KeyPair> PROVISIONAL_KEYS = new java.util.concurrent.ConcurrentHashMap<>();

        /**
         * The largest provisional RSA key made (review round 9). Its length comes from a signatureValue nothing has
         * authenticated yet, and the JDK takes about two minutes to make a 16384-bit key, its own limit; 8192 bits covers
         * every RSA issuer key in use (HAIP and the CA/Browser Forum baseline stop at 4096).
         */
        static final int MAX_PROVISIONAL_RSA_BITS = 8192;

        /**
         * A key that can produce the signature {@code certificate}'s signatureAlgorithm names, wherever the certificate's
         * real issuer key could. ECDSA's AlgorithmIdentifier names no curve, and a key on any curve signs under any of
         * its hashes, so one P-256 key serves; Ed25519 and Ed448 have one key size each. RSA's names no modulus, but the
         * modulus bounds what can be signed (RSASSA-PSS needs emLen &ge; hLen + sLen + 2, RFC 8017 9.1.1 step 3, so a
         * long salt needs a long modulus), and an RSA signature is "an octet string of length k, where k is the length
         * in octets of the RSA modulus n" (8.1.1, 8.2.1): the provisional RSA key has the issuer's modulus length, the
         * signatureValue's (review round 8; it was 2048 bits, which an RSA-4096 issuer's PSS signature with a 256-byte
         * salt exceeds). A family outside ECDSA, RSA (PKCS #1 v1.5 or PSS) and EdDSA, an RSA signatureValue longer than
         * {@link #MAX_PROVISIONAL_RSA_BITS} (review round 9), or one no key the JDK makes has, throws, which fails the
         * check with {@code error}, never a pass.
         */
        /**
         * The modulus length, in bits, of the provisional RSA key for {@code certificate}: its signatureValue's length
         * (RFC 8017 8.1.1), at most {@link #MAX_PROVISIONAL_RSA_BITS}, read without making a key so the cap's boundary is
         * tested exactly (review round 10).
         *
         * @throws IllegalStateException when the signatureValue is longer than the cap
         */
        static int provisionalRsaBits(X509Certificate certificate) {
            int modulusBits = certificate.getSignature().length * 8;
            if (modulusBits > MAX_PROVISIONAL_RSA_BITS) {
                throw new IllegalStateException("no provisional key for the x5c certificate " + certificate
                        .getSubjectX500Principal() + ": its " + modulusBits + "-bit RSA signatureValue is above the "
                        + MAX_PROVISIONAL_RSA_BITS + "-bit cap (RFC 8017 8.1.1: the signature is as long as the modulus, and "
                        + "nothing has authenticated this one yet), so the unanchored path cannot be processed");
            }
            return modulusBits;
        }

        private static KeyPair provisionalKey(X509Certificate certificate) {
            String signatureAlgorithm = certificate.getSigAlgName();
            String upper = signatureAlgorithm.toUpperCase(java.util.Locale.ROOT);
            String family = upper.endsWith("WITHECDSA") ? "EC" : upper.contains("RSA") ? "RSA"
                    : upper.equals("ED25519") || upper.equals("ED448") ? signatureAlgorithm : null;
            if (family == null) {
                throw new IllegalStateException("no provisional key for an x5c certificate signed with "
                        + signatureAlgorithm + ": the unanchored path cannot be processed");
            }
            int modulusBits = family.equals("RSA") ? provisionalRsaBits(certificate) : 0;
            String name = family.equals("RSA") ? "RSA-" + modulusBits : family;
            return PROVISIONAL_KEYS.computeIfAbsent(name, key -> {
                try {
                    java.security.KeyPairGenerator generator = java.security.KeyPairGenerator.getInstance(family);
                    if (family.equals("EC")) {
                        generator.initialize(new java.security.spec.ECGenParameterSpec("secp256r1"));
                    } else if (family.equals("RSA")) {
                        generator.initialize(modulusBits);
                    }
                    return generator.generateKeyPair();
                } catch (GeneralSecurityException | RuntimeException e) {
                    throw new IllegalStateException("cannot make a provisional " + key + " key: " + describe(e), e);
                }
            });
        }

        /**
         * {@code certificate}'s TBSCertificate and signatureAlgorithm exactly as received (RFC 5280 4.1), with a
         * signatureValue made by {@code key}: the same subject, key, validity and extensions, so the certificates below
         * it chain to it as they chain to the original, and the JDK processes it as a path certificate.
         */
        private static X509Certificate provisionalCopy(X509Certificate certificate, java.security.PrivateKey key)
                throws GeneralSecurityException {
            byte[] encoded = certificate.getEncoded();
            byte[] tbs = certificate.getTBSCertificate();
            int algorithmAt = derHeaderLength(encoded, 0) + tbs.length;
            byte[] algorithm = Arrays.copyOfRange(encoded, algorithmAt, algorithmAt + derHeaderLength(encoded, algorithmAt)
                    + derContentLength(encoded, algorithmAt));
            java.security.Signature signer = java.security.Signature.getInstance(certificate.getSigAlgName());
            if (certificate.getSigAlgName().equalsIgnoreCase("RSASSA-PSS")) {
                java.security.AlgorithmParameters parameters = java.security.AlgorithmParameters.getInstance("RSASSA-PSS");
                try {
                    parameters.init(certificate.getSigAlgParams());
                } catch (java.io.IOException e) {
                    throw new java.security.InvalidAlgorithmParameterException("unreadable RSASSA-PSS parameters", e);
                }
                signer.setParameter(parameters.getParameterSpec(java.security.spec.PSSParameterSpec.class));
            }
            signer.initSign(key);
            signer.update(tbs);
            byte[] signature = signer.sign();
            byte[] bitString = new byte[signature.length + 1]; // no unused bits
            System.arraycopy(signature, 0, bitString, 1, signature.length);
            java.io.ByteArrayOutputStream body = new java.io.ByteArrayOutputStream();
            body.writeBytes(tbs);
            body.writeBytes(algorithm);
            body.writeBytes(der(0x03, bitString));
            return (X509Certificate) CertificateFactory.getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(der(0x30, body.toByteArray())));
        }

        /** A DER TLV: {@code tag}, the definite length (X.690 8.1.3), {@code content}. */
        private static byte[] der(int tag, byte[] content) {
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            out.write(tag);
            if (content.length < 0x80) {
                out.write(content.length);
            } else {
                byte[] length = java.math.BigInteger.valueOf(content.length).toByteArray();
                int skip = length[0] == 0 ? 1 : 0;
                out.write(0x80 | (length.length - skip));
                out.write(length, skip, length.length - skip);
            }
            out.writeBytes(content);
            return out.toByteArray();
        }

        private static int derHeaderLength(byte[] der, int at) {
            int first = der[at + 1] & 0xff;
            return first < 0x80 ? 2 : 2 + (first & 0x7f);
        }

        private static int derContentLength(byte[] der, int at) {
            int first = der[at + 1] & 0xff;
            if (first < 0x80) {
                return first;
            }
            int length = 0;
            for (int i = 0; i < (first & 0x7f); i++) {
                length = (length << 8) | (der[at + 2 + i] & 0xff);
            }
            return length;
        }

        /** RFC 5280 6.1: self-issued when the subject and issuer names match (X500Principal equality, 7.1's comparison). */
        private static boolean selfIssued(X509Certificate certificate) {
            return certificate.getSubjectX500Principal().equals(certificate.getIssuerX500Principal());
        }

        /**
         * {@code iss} against the leaf's subjectAltName. SD-JWT VC -28 makes {@code iss} OPTIONAL (2.2.2.3) and, for
         * an {@code x5c} key, names the issuer as the end-entity certificate's subject (2.5): an {@code iss}, when present,
         * is not authenticated by the certificate, and a recipient "MAY reject" one its policy does not bind to the
         * certificate. This gate's policy is the owner's decision D-N15, the rule -08 3.5 stated: a present {@code iss} is
         * bound by a URI SAN exactly equal to it, <i>or</i>, for an https {@code iss}, by a dNSName SAN equal to its host;
         * either form suffices, and the subject CN never does. A leaf with no URI or dNSName SAN covers no {@code iss}
         * ({@code noSan}); one whose SANs match neither way is {@code issMismatch}, and so is a present {@code iss} that is
         * not a string (a JSON null included: RFC 7519 4.1.1 makes it a StringOrURI). An absent {@code iss} passes unless
         * {@link Options#requireIss()}. A URI SAN is compared with {@code iss} as RFC 5280 7.4 says: scheme and host
         * without case, the rest exactly ({@link #sameUri}); a dNSName with the host's labels without case, the host's one
         * trailing dot (RFC 3986 3.2.2: the same fully qualified name) dropped, while a dNSName ending in a dot is outside
         * RFC 5280 4.2.1.6's preferred name syntax and binds nothing. An http or https {@code iss} with userinfo is
         * {@code issUserinfo} (RFC 9110 4.2.4: a recipient treats it as an error), whatever the SANs say.
         */
        String san(Problems problems, Options options) {
            X509Certificate leaf = certificates.isEmpty() ? null : certificates.get(0);
            if (!payload.has("iss")) {
                if (options.requireIss()) {
                    problems.add("noIss", "the payload carries no iss, and this verifier's policy requires one "
                            + "(Options.requireIss)");
                    return null;
                }
                return "no iss: it is OPTIONAL (SD-JWT VC -28 2.2.2.3) and, with x5c, the issuer is the end-entity "
                        + "certificate's subject" + (leaf == null ? "" : " " + leaf.getSubjectX500Principal()) + " (2.5)";
            }
            Object declared = payload.opt("iss");
            if (!(declared instanceof String iss)) {
                problems.add("issMismatch", "iss is " + (JSONObject.NULL.equals(declared) ? "null" : "not a string ("
                        + declared + ")") + ": a present iss is a StringOrURI (RFC 7519 4.1.1), so no SAN can cover it; "
                        + "only an absent iss is the OPTIONAL case");
                return null;
            }
            URI issUri = uri(iss);
            if (issUri != null && issUri.getRawUserInfo() != null && issUri.getScheme() != null
                    && List.of("http", "https").contains(issUri.getScheme().toLowerCase(java.util.Locale.ROOT))) {
                problems.add("issUserinfo", "iss " + iss + " carries userinfo before its host: RFC 9110 4.2.4 forbids a "
                        + "sender to generate it in an http or https URI and has a recipient treat it as an error (it "
                        + "obscures the authority), so no SAN binds this iss, whatever the leaf names");
                return null;
            }
            Set<String> uriSans = new LinkedHashSet<>();
            Set<String> dnsSans = new LinkedHashSet<>();
            try {
                // a subjectAltName the JDK cannot parse throws here (JDK 21), never reads as an absent one
                var names = leaf == null ? null : leaf.getSubjectAlternativeNames();
                for (List<?> name : names == null ? List.<List<?>>of() : names) {
                    if (Integer.valueOf(6).equals(name.get(0))) {
                        uriSans.add(String.valueOf(name.get(1)));
                    } else if (Integer.valueOf(2).equals(name.get(0))) {
                        dnsSans.add(String.valueOf(name.get(1)));
                    }
                }
            } catch (java.security.cert.CertificateParsingException e) {
                problems.add("unreadable", "the leaf's subjectAltName cannot be read, so nothing it names can be "
                        + "compared with iss: " + describe(e));
                return null;
            }
            if (uriSans.isEmpty() && dnsSans.isEmpty()) {
                problems.add("noSan", (leaf == null ? "there is no x5c leaf" : "the leaf "
                        + leaf.getSubjectX500Principal() + " carries no URI or dNSName SAN")
                        + ", so nothing binds iss (" + iss + ") to it. SD-JWT VC -28 2.5 leaves that binding to the "
                        + "recipient's policy (a recipient MAY reject an iss not bound to the end-entity certificate, and "
                        + "issuers should not include iss without one); this gate's policy, D-N15, binds iss through a URI "
                        + "SAN equal to it or a dNSName equal to its host, never through the subject CN");
                return null;
            }
            if (uriSans.stream().anyMatch(san -> sameUri(san, iss))) {
                return "iss " + iss + " is a URI SAN of the leaf (D-N15; RFC 5280 7.4: scheme and host compared without "
                        + "case, the rest exactly)";
            }
            String host = issUri != null && "https".equalsIgnoreCase(issUri.getScheme()) ? issUri.getHost() : null;
            // RFC 3986 3.2.2: a fully qualified name's rightmost label "may be followed by a single '.'", the same name
            String reference = host != null && host.endsWith(".") ? host.substring(0, host.length() - 1) : host;
            if (reference != null && dnsSans.stream().anyMatch(reference::equalsIgnoreCase)) {
                return "the host of the https iss (" + host + ") is a dNSName SAN of the leaf (D-N15; RFC 9525 6.3: DNS "
                        + "labels compared without case)";
            }
            problems.add("issMismatch", "iss " + iss + " is neither a URI SAN of the leaf " + uriSans + " nor an https "
                    + "URL whose host is among its dNSName SANs " + dnsSans + " (D-N15: a URI SAN equal to iss or a dNSName "
                    + "equal to its host; a dNSName binds only an https iss, and one ending in '.' is not in the preferred "
                    + "name syntax RFC 5280 4.2.1.6 requires, so it binds none)");
            return null;
        }

        /** {@code text} as a URI, or null when it is none. */
        private static URI uri(String text) {
            try {
                return new URI(text);
            } catch (Exception e) {
                return null;
            }
        }

        /**
         * RFC 5280 7.4 (and RFC 3986 6.2.2.1): two URIs are equal when they are, after the scheme and the host are
         * lowercased; everything else, the path included, is compared exactly. A trailing dot on the host is significant
         * here: the URI forms differ, and no rule makes them equivalent.
         */
        static boolean sameUri(String san, String iss) {
            if (san.equals(iss)) {
                return true;
            }
            URI a = uri(san);
            URI b = uri(iss);
            if (a == null || b == null || a.getScheme() == null || !a.getScheme().equalsIgnoreCase(b.getScheme())) {
                return false;
            }
            if (a.isOpaque() || b.isOpaque()) {
                return a.isOpaque() && b.isOpaque() && java.util.Objects.equals(a.getRawSchemeSpecificPart(),
                        b.getRawSchemeSpecificPart()) && java.util.Objects.equals(a.getRawFragment(), b.getRawFragment());
            }
            boolean sameAuthority = a.getHost() == null || b.getHost() == null
                    ? java.util.Objects.equals(a.getRawAuthority(), b.getRawAuthority())
                    : a.getHost().equalsIgnoreCase(b.getHost()) && a.getPort() == b.getPort()
                    && java.util.Objects.equals(a.getRawUserInfo(), b.getRawUserInfo());
            return sameAuthority && java.util.Objects.equals(a.getRawPath(), b.getRawPath())
                    && java.util.Objects.equals(a.getRawQuery(), b.getRawQuery())
                    && java.util.Objects.equals(a.getRawFragment(), b.getRawFragment());
        }

        // ---- sdjwt.disclosures -----------------------------------------------------------------------------------

        /**
         * RFC 9901 7.1 over every digest the payload and the disclosures carry: an object {@code _sd} (an array of
         * strings) and an array element {@code {"...": digest}}, followed into disclosed values too. Each digest appears
         * once; an object disclosure is referenced only from {@code _sd} and an array disclosure only from {@code ...};
         * a disclosed name is neither {@code _sd} nor {@code ...} nor already present; every disclosure is referenced.
         * Multipaz's {@code SdJwt.verify} must then process the same payload. An {@code _sd_alg} member of any object below
         * the top level is {@code nestedSdAlg} ({@link #nestedSdAlg}), found whatever the top-level {@code _sd_alg} says.
         */
        String disclosures(Problems problems) throws Exception {
            List<String> nested = nestedSdAlg();
            if (!nested.isEmpty()) {
                problems.add("nestedSdAlg", "_sd_alg is a member of " + String.join(", ", nested) + ": RFC 9901 4.1.1 "
                        + "says it \"MUST appear at the top level of the SD-JWT payload\" and \"MUST NOT be used in any "
                        + "object nested within the payload\", so no part of the payload names a digest algorithm of its own");
            }
            if (sdAlgProblem != null) {
                problems.add(sdAlgProblem, "_sd_alg " + payload.opt("_sd_alg") + " is not one of " + SD_ALGS.keySet()
                        + " (RFC 9901 4.1.1); no digest is computed under another algorithm");
                return null;
            }
            Walk walk = walk();
            walk.problems().list().forEach(problem -> problems.add(problem.code(), problem.message()));
            if (walk.failure() instanceof Exception exception) {
                throw exception;
            } else if (walk.failure() instanceof Error error) {
                throw error;
            } else if (walk.failure() != null) {
                throw new IllegalStateException(walk.failure());
            }
            if (multipaz != null && processed == null) {
                problems.add("rejected", "Multipaz SdJwt.verify refuses to process the disclosures: " + processingFailure);
                return null;
            }
            return walk.disclosures() + " disclosure(s) under " + sdAlgName + ", each referenced once"
                    + (processed == null ? "" : "; Multipaz SdJwt.verify discloses " + processed.keySet());
        }

        /**
         * The verifier's own RFC 9901 7.1 walk: what {@code sdjwt.disclosures} reports, the number of distinct disclosures,
         * the names of the disclosures it refused as {@code notDisclosable} (against which Multipaz's name-based finding
         * is weighed, {@link #nestedNameOnly}), or what it threw.
         */
        private record Walk(Problems problems, int disclosures, Set<String> notDisclosable, Throwable failure) {}

        private Walk walked;

        /** The walk, made once, on first use: by Multipaz's findings while the credential is read, or by the check. */
        private Walk walk() {
            if (walked != null) {
                return walked;
            }
            Problems problems = new Problems(CHECK_DISCLOSURES);
            Set<String> refused = new HashSet<>();
            Map<String, Disclosure> byDigest = new LinkedHashMap<>();
            Map<String, Disclosure> bySalt = new HashMap<>();
            try {
                if (sdAlg == null) {
                    throw new IllegalStateException("no usable _sd_alg to compute digests under");
                }
                for (String disclosure : disclosures) {
                    Disclosure parsed;
                    String digest;
                    try {
                        parsed = Disclosure.Companion.fromDisclosureString(disclosure);
                        digest = await(c -> parsed.calculateDigest(sdAlg, c));
                    } catch (Throwable e) {
                        rethrowIfFatal(e);
                        problems.add("notDisclosure", "the segment " + shorten(disclosure) + " is not a [salt, name, value] "
                                + "or [salt, value] disclosure Multipaz can read: " + describe(e));
                        continue;
                    }
                    for (Finding shape : disclosureShape(disclosure)) {
                        problems.add(shape.code(), shape.message());
                    }
                    if (byDigest.putIfAbsent(digest, parsed) != null) {
                        problems.add("duplicateDisclosure", "the disclosure " + shorten(disclosure) + " is sent twice");
                        continue;
                    }
                    Disclosure earlier = bySalt.putIfAbsent(parsed.getSalt(), parsed);
                    if (earlier != null) {
                        problems.add("saltReused", "the disclosures " + label(earlier) + " and " + label(parsed) + " share "
                                + "the salt " + shorten(parsed.getSalt()) + ": RFC 9901 4.2.1: \"The salt value MUST be unique "
                                + "for each claim that is to be selectively disclosed\" (4.2.2: an array element takes \"The "
                                + "salt value as described in Section 4.2.1\"), and 9.3: \"The Issuer MUST ensure that a new "
                                + "salt value is chosen for each claim, including when the same claim name occurs at "
                                + "different places in the structure of the SD-JWT\"");
                    }
                }
                Set<String> seen = new HashSet<>();
                new DigestWalk(byDigest, seen, problems, refused, DIGEST_LENGTHS.get(sdAlg)).object(payload, true, null);
                byDigest.forEach((digest, disclosure) -> {
                    if (!seen.contains(digest)) {
                        problems.add("orphan", "the disclosure " + label(disclosure) + " (digest " + shorten(digest)
                                + ") is referenced by no _sd or '...' entry, in the payload or in another disclosure");
                    }
                });
            } catch (Throwable e) {
                rethrowIfFatal(e);
                walked = new Walk(problems, byDigest.size(), Set.copyOf(refused), e);
                return walked;
            }
            walked = new Walk(problems, byDigest.size(), Set.copyOf(refused), null);
            return walked;
        }

        private static String label(Disclosure disclosure) {
            return disclosure.isArrayElement() ? "of an array element" : "of " + disclosure.getClaimName();
        }

        /**
         * What the disclosure's own bytes break, read by this verifier rather than through Multipaz (review round 9):
         * Multipaz 0.102.0 decodes them leniently (kotlinx.serialization reads an unquoted token as a value, and the
         * salt and claim name of any JSON type as text), so they are decoded here as UTF-8 (RFC 9901 4.2.1:
         * "base64url-encode the UTF-8 byte sequence of the JSON array") and read as an RFC 8259 JSON text, then the salt
         * and the claim name are held to their JSON type. A disclosure that breaks one of these is reported and still
         * walked, so its name is held to the name rules as well. It is called only on a disclosure Multipaz read, so the
         * bytes are base64url and, read leniently, an array.
         */
        static List<Finding> disclosureShape(String disclosure) {
            String rejected = "RFC 9901 7.1 step 3.c.ii.1: \"If the contents of the respective Disclosure is not a JSON "
                    + "array of three elements (salt, claim name, claim value), the SD-JWT MUST be rejected\", and 3.c.iii.1 "
                    + "for an array element: \"is not a JSON array of two elements (salt, value)\"";
            String text;
            try {
                text = StandardCharsets.UTF_8.newDecoder().onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                        .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                        .decode(java.nio.ByteBuffer.wrap(Base64.getUrlDecoder().decode(disclosure))).toString();
            } catch (java.nio.charset.CharacterCodingException e) {
                return List.of(new Finding("notDisclosure", "the disclosure " + shorten(disclosure) + " decodes to bytes "
                        + "that are no UTF-8 byte sequence (" + describe(e) + "): RFC 9901 4.2.1: \"base64url-encode the "
                        + "UTF-8 byte sequence of the JSON array\", and RFC 8259 8.1: \"JSON text exchanged between systems "
                        + "that are not part of a closed ecosystem MUST be encoded using UTF-8\"; " + rejected));
            }
            String json = Rfc8259.problem(text);
            if (json != null) {
                return List.of(new Finding("notDisclosure", "the disclosure " + shorten(disclosure) + " is no RFC 8259 "
                        + "JSON text (" + json + "), though Multipaz's lenient reader takes it: RFC 9901 4.2.1: \"Create a "
                        + "JSON array of three elements\"; " + rejected));
            }
            kotlinx.serialization.json.JsonArray array = (kotlinx.serialization.json.JsonArray) Json.Default
                    .parseToJsonElement(text);
            List<Finding> found = new ArrayList<>();
            if (!array.isEmpty() && !jsonString(array.get(0))) {
                found.add(new Finding("saltNotString", "the disclosure " + shorten(disclosure) + " carries the salt "
                        + array.get(0) + ", not a JSON string: RFC 9901 4.2.1: \"A salt value. MUST be a string\" (4.2.2: "
                        + "an array element takes \"The salt value as described in Section 4.2.1\"); Multipaz reads it as "
                        + "the text " + array.get(0)));
            }
            if (array.size() == 3 && !jsonString(array.get(1))) {
                found.add(new Finding("nameNotString", "the disclosure " + shorten(disclosure) + " carries the claim name "
                        + array.get(1) + ", not a JSON string: RFC 9901 4.2.1: the claim name \"MUST be a string\"; "
                        + "Multipaz reads it as the text " + array.get(1)));
            }
            return found;
        }

        private static boolean jsonString(kotlinx.serialization.json.JsonElement element) {
            return element instanceof kotlinx.serialization.json.JsonPrimitive primitive && primitive.isString();
        }

        /**
         * Whether {@code digest} is what RFC 9901 4.2.3 makes of a hash: the unpadded base64url (RFC 7515 2) of exactly
         * {@code length} bytes, in its one canonical spelling (RFC 4648 3.5: the pad bits are zero).
         */
        static boolean isDigest(String digest, int length) {
            try {
                byte[] bytes = Base64.getUrlDecoder().decode(digest);
                // re-encoding gives back only an unpadded, canonical base64url value: no '=', no other character
                return bytes.length == length && base64Url(bytes).equals(digest);
            } catch (IllegalArgumentException e) {
                return false; // no base64url at all
            }
        }

        /**
         * Where an object below the top level carries an {@code _sd_alg} member (RFC 9901 4.1.1): a claim's value in the
         * clear at any depth, array elements included, and every disclosure's value, referenced or not; the top-level
         * payload is the one object that may. A disclosure <i>named</i> {@code _sd_alg} is the walk's
         * {@code notDisclosable}, which is where Multipaz's finding on it is counted.
         */
        private List<String> nestedSdAlg() {
            List<String> where = new ArrayList<>();
            for (String name : payload.keySet()) {
                nestedSdAlg(payload.get(name), name, where);
            }
            for (String disclosure : disclosures) {
                try {
                    Disclosure parsed = Disclosure.Companion.fromDisclosureString(disclosure);
                    nestedSdAlg(new JSONTokener(parsed.getClaimValue().toString()).nextValue(), "the disclosed value "
                            + label(parsed), where);
                } catch (Throwable e) {
                    rethrowIfFatal(e); // a segment that is no disclosure is the walk's notDisclosure
                }
            }
            return where;
        }

        private static void nestedSdAlg(Object value, String path, List<String> where) {
            if (value instanceof JSONObject object) {
                if (object.has(SD_ALG)) {
                    where.add(path);
                }
                for (String name : object.keySet()) {
                    nestedSdAlg(object.get(name), path + "." + name, where);
                }
            } else if (value instanceof JSONArray array) {
                for (int i = 0; i < array.length(); i++) {
                    nestedSdAlg(array.get(i), path + "[" + i + "]", where);
                }
            }
        }

        /**
         * The RFC 9901 7.1 walk over clear values and disclosed values alike. {@code within} is the top-level claim of
         * {@link #NOT_DISCLOSABLE} the walk is inside, or null: SD-JWT VC -28 2.2.2.3 keeps those claims "including any of
         * their subclaims" out of Disclosures, so a disclosure anywhere under one ({@code status.status_list},
         * {@code cnf.jwk}, an {@code aka_vcts} element) is {@code notDisclosable} too, and so is any {@code _sd} or
         * {@code ...} digest there, a decoy included: a claim kept in the clear carries no digest at all. A top-level
         * {@code aud} (RFC 9901 9.7) and an {@code _sd_alg} at any depth (4.1.1) are refused as disclosures as well.
         * {@code refused} collects the names of the disclosures refused as {@code notDisclosable}.
         */
        private record DigestWalk(Map<String, Disclosure> byDigest, Set<String> seen, Problems problems,
                                  Set<String> refused, int digestLength) {

            void value(Object value, String within) {
                if (value instanceof JSONObject object) {
                    object(object, false, within);
                } else if (value instanceof JSONArray array) {
                    array(array, within);
                }
            }

            void object(JSONObject object, boolean top, String within) {
                Set<String> names = new HashSet<>(object.keySet());
                names.remove("_sd");
                Object sd = object.opt("_sd");
                if (sd != null && within != null) {
                    problems.add("notDisclosable", "an _sd member sits inside " + within + ", which SD-JWT VC -28 2.2.2.3 "
                            + "keeps in the clear together with any of its subclaims, so it carries no digest, decoy or not");
                }
                if (object.has("...")) {
                    // review round 8: an array element {"...": digest} never reaches here (array() takes it)
                    problems.add("misplacedEllipsis", "an object carries the reserved key '...'" + (top ? " at the top "
                            + "level of the payload" : object.length() > 1 ? " beside other keys" : " where no "
                            + "array-element digest can be (a claim's value or a disclosed value)") + ": RFC 9901 4.1 item 7 "
                            + "says the payload \"MUST NOT contain the claims _sd or ... except for the purpose of conveying "
                            + "digests as described in Sections 4.2.4.1 and 4.2.4.2\", and 4.2.4.2 puts '...' only in an "
                            + "array element {\"...\": \"<digest>\"}: \"There MUST NOT be any other keys in the object\"");
                }
                if (sd != null && !(sd instanceof JSONArray)) {
                    problems.add("sdNotArray", "an _sd member is not an array of digests: " + sd);
                } else if (sd != null) {
                    for (Object entry : (JSONArray) sd) {
                        if (entry instanceof String digest) {
                            reference(digest, names, top, false, within);
                        } else {
                            problems.add("nonString", "an _sd entry is not a base64url digest string: " + entry);
                        }
                    }
                }
                for (String key : object.keySet()) {
                    if (!key.equals("_sd")) {
                        value(object.get(key), top && NOT_DISCLOSABLE.contains(key) ? key : within);
                    }
                }
            }

            void array(JSONArray array, String within) {
                for (Object element : array) {
                    if (element instanceof JSONObject object && object.length() == 1 && object.has("...")) {
                        if (within != null) {
                            problems.add("notDisclosable", "a '...' array element sits inside " + within + ", which SD-JWT "
                                    + "VC -28 2.2.2.3 keeps in the clear together with any of its subclaims, so it carries "
                                    + "no digest, decoy or not");
                        }
                        if (object.get("...") instanceof String digest) {
                            reference(digest, null, false, true, within);
                        } else {
                            problems.add("nonString", "an array element's '...' is not a digest string: " + object);
                        }
                    } else {
                        value(element, within);
                    }
                }
            }

            /**
             * One reference to {@code digest}. Review round 7: the never-disclosable rules (a top-level
             * {@link #NOT_DISCLOSABLE} name or {@code aud}, an {@code _sd_alg} at any depth, a disclosure inside a clear
             * claim) hold at every reference, at the position it sits in, whichever reference the walk met first; before,
             * a repeated reference returned at {@code duplicateDigest}, so {@code iss} referenced from a nested
             * {@code _sd} first and from the top-level {@code _sd} second was never refused. A repeated reference is the
             * one defect {@code duplicateDigest} (RFC 9901 7.1) otherwise: it adds no shape code of its own
             * ({@code claimExists}, the array and object placement codes, {@code illegalName}) and its value, walked at
             * the first reference, is not walked again.
             */
            private void reference(String digest, Set<String> names, boolean top, boolean arrayElement, String within) {
                if (!isDigest(digest, digestLength)) {
                    problems.add("notDigest", "the " + (arrayElement ? "'...' array element" : "_sd entry") + " \""
                            + shorten(digest) + "\" is no digest: not the unpadded base64url of " + digestLength + " bytes, "
                            + "the output of the _sd_alg hash; RFC 9901 4.2.3: \"The bytes of the digest MUST then be "
                            + "base64url encoded\"; 4.2.4.1: \"The _sd key MUST refer to an array of strings, each string "
                            + "being a digest of a Disclosure or a decoy digest\"; 4.2.5: for a decoy, \"The bytes of the "
                            + "digest MUST then be base64url encoded as above. The same digest function as for the "
                            + "Disclosures MUST be used\"");
                }
                boolean repeated = !seen.add(digest);
                if (repeated) {
                    problems.add("duplicateDigest", "the digest " + shorten(digest) + " appears more than once (RFC 9901 "
                            + "7.1: each digest at most once, directly or through other disclosures)");
                }
                Disclosure disclosure = byDigest.get(digest);
                if (disclosure == null) {
                    return; // a decoy, or a claim the holder did not disclose
                }
                String clearClaim = within;
                if (!repeated && arrayElement != disclosure.isArrayElement()) {
                    problems.add(arrayElement ? "objectDisclosureInArray" : "arrayDisclosureInSd", "the disclosure "
                            + label(disclosure) + " is referenced from " + (arrayElement ? "a '...' array element" : "an _sd array")
                            + ": object disclosures belong in _sd, array-element disclosures in '...' (RFC 9901 7.1)");
                }
                if (!disclosure.isArrayElement()) {
                    // Review round 6: a disclosure's name is held to every name rule whatever else is wrong with it.
                    // Before, a collision with a clear copy (claimExists) or a reference from '...' skipped the rules, so a
                    // never-disclosable name went unrefused and Multipaz's own finding on it was dropped as a nested name.
                    String name = disclosure.getClaimName();
                    // referenced from an _sd array, the disclosure is a claim of the object that array sits in
                    boolean claim = !arrayElement;
                    if (name.equals("_sd") || name.equals("...")) {
                        if (!repeated) {
                            problems.add("illegalName", "a disclosure names the claim " + name + " (RFC 9901 4.2.1)");
                        }
                    } else {
                        boolean collides = !repeated && claim && !names.add(name);
                        if (collides) {
                            problems.add("claimExists", "the disclosed claim " + name + " already exists in its object "
                                    + "(RFC 9901 7.1)");
                        }
                        String beside = collides ? ", beside its clear copy" : repeated ? ", from a repeated reference "
                                + "to its digest" + (top ? " in the top-level _sd" : "") : "";
                        if (claim && top && NOT_DISCLOSABLE.contains(name)) {
                            problems.add("notDisclosable", "the credential discloses " + name + " selectively" + beside
                                    + "; SD-JWT VC keeps " + NOT_DISCLOSABLE + " in the clear");
                            refused.add(name);
                            clearClaim = name;
                        } else if (claim && top && name.equals(SECURITY_CRITICAL_AUD)) {
                            problems.add("notDisclosable", "the credential discloses aud selectively" + beside + "; RFC "
                                    + "9901 9.7 names it security critical (only individual entries of an aud array MAY be "
                                    + "disclosable)");
                            refused.add(name);
                        } else if (name.equals(SD_ALG)) {
                            problems.add("notDisclosable", "the credential discloses _sd_alg selectively" + beside
                                    + (claim ? "" : ", from an array element") + "; RFC 9901 4.1.1 keeps it at the top level "
                                    + "of the payload as issued and out of every nested object");
                            refused.add(name);
                        }
                    }
                }
                if (within != null) {
                    problems.add("notDisclosable", "the disclosure " + label(disclosure) + " is inside " + within
                            + ", which SD-JWT VC -28 2.2.2.3 keeps in the clear together with any of its subclaims");
                    if (!disclosure.isArrayElement()) {
                        refused.add(disclosure.getClaimName());
                    }
                }
                if (!repeated) {
                    value(new JSONTokener(disclosure.getClaimValue().toString()).nextValue(), clearClaim);
                }
            }
        }

        // ---- sdjwt.vct, cnf, sdjwt.validity, sdjwt.status --------------------------------------------------------

        /**
         * {@code vct} present (SD-JWT VC: the credential type is mandatory), and {@code aka_vcts}, when present, held to
         * -28 2.2.2.2 ({@link #akaVcts}); either can fail on its own.
         */
        String vct(Problems problems) {
            String vct = text(payload, "vct");
            if (payload.opt("vct") == null || payload.isNull("vct")) {
                problems.add("missing", "the payload carries no vct: a wallet cannot tell which credential type this is");
            } else if (vct == null || vct.isBlank()) {
                problems.add("notText", "vct is not a non-empty string: " + payload.get("vct"));
            }
            akaVcts(problems, vct);
            return problems.isEmpty() ? "vct " + vct + (payload.has(AKA_VCTS) ? ", aka_vcts " + payload.get(AKA_VCTS) : "")
                    : null;
        }

        /**
         * SD-JWT VC -28 2.2.2.2 (review round 8): {@code aka_vcts} "MUST be a non-empty array of case-sensitive strings,
         * each identifying an additional type of the SD-JWT VC", each a Collision-Resistant Name "as required for vct
         * values", and "The array MUST NOT contain the value of the vct claim of the SD-JWT VC". Each element is held to
         * the vct reading above, a non-empty string; whether a name is collision-resistant (RFC 7515 2) is not
         * decidable from the bytes, for {@code vct} or for these. -13, which HAIP 1.0 pins, has no {@code aka_vcts}.
         */
        private void akaVcts(Problems problems, String vct) {
            if (!payload.has(AKA_VCTS)) {
                return;
            }
            Object value = payload.opt(AKA_VCTS);
            if (!(value instanceof JSONArray types)) {
                problems.add("akaVctsNotArray", "aka_vcts is " + (JSONObject.NULL.equals(value) ? "null" : value)
                        + ", not an array: SD-JWT VC -28 2.2.2.2 says its value \"MUST be a non-empty array of "
                        + "case-sensitive strings\"");
                return;
            }
            if (types.isEmpty()) {
                problems.add("akaVctsEmpty", "aka_vcts is an empty array: SD-JWT VC -28 2.2.2.2 says its value \"MUST be a "
                        + "non-empty array\"; a credential with no other type omits the claim");
                return;
            }
            List<Integer> notText = new ArrayList<>();
            boolean digest = false;
            for (int i = 0; i < types.length(); i++) {
                Object type = types.opt(i);
                if (!(type instanceof String name) || name.isBlank()) {
                    notText.add(i);
                    digest |= type instanceof JSONObject element && element.has("...");
                } else if (name.equals(vct)) {
                    problems.add("akaVctsHasVct", "aka_vcts[" + i + "] is the credential's own vct " + vct + ": SD-JWT VC "
                            + "-28 2.2.2.2 says \"The array MUST NOT contain the value of the vct claim of the SD-JWT VC\"");
                }
            }
            if (!notText.isEmpty()) {
                problems.add("akaVctsNotText", "aka_vcts element(s) " + notText + " of " + types + " are not non-empty "
                        + "strings: SD-JWT VC -28 2.2.2.2 makes each one a case-sensitive string identifying a type, "
                        + "\"as required for vct values\"" + (digest ? "; a '...' element is an array-element digest, and "
                        + "aka_vcts is never disclosed (sdjwt.disclosures:notDisclosable), so the issuer-signed array is "
                        + "the credential's" : ""));
            }
        }

        /**
         * {@code cnf.jwk} present (RFC 7800, HAIP: {@code cnf} naming only a {@code kid} or a DID leaves a standard
         * SD-JWT VC stack unable to verify the presentation's key binding), and the key it names is the holder's. Which
         * key {@code cnf} binds is {@link #holderKey()}'s: a {@code jwk} member decides alone, readable or not. Whatever
         * binds, with a {@code jwk} or without one, {@code cnf} represents one key ({@link #singleKey}).
         */
        String cnf(Problems problems, JWK holder) {
            if (payload.opt("cnf") == null || payload.isNull("cnf")) {
                problems.add("missing", "the payload carries no cnf: the credential is not bound to a holder key (RFC 7800)");
                return null;
            }
            if (!(payload.get("cnf") instanceof JSONObject cnf)) {
                problems.add("notObject", "cnf is not a JSON object: " + payload.get("cnf"));
                return null;
            }
            HolderKey bound = holderKey();
            String kid = text(cnf, "kid");
            singleKey(problems, cnf, bound, holder);
            if (bound.jwkMember()) {
                if (bound.key() == null) {
                    problems.add("jwkMalformed", "cnf.jwk is present but is no JWK (" + bound.jwkProblem() + "), so the "
                            + "credential binds no holder key" + (cnf.has("kid") ? "; the kid beside it ("
                            + shorten(String.valueOf(cnf.opt("kid"))) + ") is not consulted, because a key the credential "
                            + "does not bind through cnf.jwk would decide whose presentation passes" : "")
                            + ". The KB-JWT's signature cannot be checked (sdjwt.kb:signatureUnchecked), and no .gaps line may "
                            + "declare this");
                    return null;
                }
                holderKeyChecks(problems, bound.key(), holder, "cnf.jwk");
                return "cnf.jwk present, the one proof-of-possession key cnf represents";
            }
            if (bound.key() == null) {
                String otherResource = kid != null && kid.startsWith(DID_JWK_PREFIX) ? didJwkUrlProblem(kid) : null;
                problems.add("holderKeyUnresolvable", "cnf " + (kid == null ? "names neither a jwk nor a kid"
                        : kid.startsWith(DID_KEY_PREFIX) ? "names the did:key kid " + shorten(kid) + " and no jwk: "
                        + "binding the holder through a did:key without a cnf.jwk is not supported (decision log "
                        + "2026-12-07, review round 6, item 5: a did:key is decoded only to hold it to a cnf.jwk beside it)"
                        : otherResource != null ? "names the did:jwk DID URL " + shorten(kid) + ", which carries "
                        + otherResource + ": the did:jwk method gives its document one verification method (\"the DID URL "
                        + "fragment identifier is always a fixed #0 value\", and \"#0 is the only valid value\"), so only "
                        + "the bare DID or did:jwk:<value>#0 names the key (review round 8)"
                        : "names the kid " + shorten(kid) + ", which is not a did:jwk this verifier can decode")
                        + ": no holder key can be resolved from the credential, so no presentation of it can have its "
                        + "signature checked (sdjwt.kb:signatureUnchecked)");
                JWK published = kid != null && kid.startsWith(DID_JWK_PREFIX) ? didJwk(kid) : null;
                if (published != null && published.isPrivate()) {
                    // whatever the DID URL names, its identifier publishes a private key (I3)
                    holderKeyChecks(problems, published, null, "the did:jwk in cnf.kid " + shorten(kid));
                }
            } else {
                holderKeyChecks(problems, bound.key(), holder, "the did:jwk in cnf.kid " + shorten(kid));
            }
            if (kid != null) {
                problems.add("kidOnly", "cnf binds the holder only through the kid " + shorten(kid) + " and carries no jwk: "
                        + "SD-JWT VC (-28 2.2.2.3 recommends a JWK) and HAIP bind through cnf.jwk, and a stack without a DID "
                        + "resolver cannot verify this credential's key binding (fixed by N-03)");
            }
            return null;
        }

        /**
         * RFC 7800 3.1: {@code cnf} "MUST represent only a single proof-of-possession key". More than one of
         * {@link #KEY_METHODS} is {@code multipleMethods}. Beside a {@code jwk} member, a {@code did:jwk} {@code kid} is
         * decoded and held to the holder-key checks (a private key in it is {@code privateKey}, I3, even beside an
         * unreadable {@code jwk}) and, unless it is the readable {@code jwk}'s public key, is {@code keysDisagree}; so is a
         * {@code did:key} kid ({@link #didKey}; review round 6), and one this verifier cannot decode is the declarable
         * {@code didKeyUnresolvable}. Keys are compared by RFC 7638 thumbprint ({@link #sameKey}). Any other {@code kid}
         * only identifies the {@code jwk} (RFC 7517 4.5). Without a {@code jwk} member the bound key is
         * the {@code did:jwk} kid's, and any of {@link #KEY_METHODS} beside it names key material of its own that cannot
         * be shown to be that key offline ({@code jku} with a {@code kid} selects a key of its set, RFC 7800 3.5), so it
         * is {@code keysDisagree} too. A {@code jkt} (RFC 9449 6.1) that is not the RFC 7638 thumbprint of the bound key,
         * whichever member it came from, is {@code keysDisagree} (review round 5: before, a {@code jkt} was compared only
         * with a {@code jwk}, so {@code {kid: did:jwk(A), jkt: thumbprint(B)}} reported only the declarable
         * {@code kidOnly}). The KB-JWT is checked under the bound key alone, so a second key could only mislead a
         * verifier that read it.
         */
        private static void singleKey(Problems problems, JSONObject cnf, HolderKey bound, JWK holder) {
            List<String> methods = KEY_METHODS.stream().filter(cnf::has).toList();
            if (methods.size() > 1) {
                problems.add("multipleMethods", "cnf carries " + methods + ": RFC 7800 3.1 says cnf \"MUST represent only "
                        + "a single proof-of-possession key\" (at most one of jwk, jwe and jku; x5t#S256 and osc each name "
                        + "key material of their own, RFC 8705 3.1, RFC 9203 3.2.1), so which key binds the holder would "
                        + "be this verifier's guess");
            }
            thumbprint(problems, cnf, bound);
            if (!bound.jwkMember()) {
                if (bound.key() != null && !methods.isEmpty()) {
                    problems.add("keysDisagree", "the did:jwk in cnf.kid " + shorten(text(cnf, "kid")) + " is the bound "
                            + "key, and cnf also carries " + methods + ", key material this verifier cannot show to be "
                            + "that key offline (beside jku, RFC 7800 3.5 reads the kid as selecting a key of that set): "
                            + "cnf would represent two proof-of-possession keys, which RFC 7800 3.1 forbids");
                }
                return;
            }
            JWK jwk = bound.key();
            String kid = text(cnf, "kid");
            if (kid != null && kid.startsWith(DID_JWK_PREFIX)) {
                JWK named = didJwk(kid);
                String where = "the did:jwk in cnf.kid " + shorten(kid) + " beside cnf.jwk";
                if (named != null && jwk != null) {
                    holderKeyChecks(problems, named, holder, where);
                } else if (named != null && named.isPrivate()) {
                    // beside an unreadable jwk the kid binds nothing (cnf:jwkMalformed), but its private key is published
                    holderKeyChecks(problems, named, null, where);
                }
                String otherResource = didJwkUrlProblem(kid);
                if (jwk != null && otherResource != null) {
                    // review round 8: the DID URL itself must name the key, as round 7 held did:key
                    problems.add("keysDisagree", where + " carries " + otherResource + ": the did:jwk method gives its "
                            + "document one verification method, did:jwk:<value>#0 (\"#0 is the only valid value\"), so "
                            + "this DID URL names another verification method or another resource, never cnf.jwk's key: "
                            + "cnf would represent two proof-of-possession keys, which RFC 7800 3.1 forbids");
                }
                if (jwk != null && (named == null || !sameKey(named, jwk))) {
                    problems.add("keysDisagree", where + (named == null ? " names no key this verifier can decode"
                            : " names another key") + ": cnf would represent two proof-of-possession keys, which RFC 7800 "
                            + "3.1 forbids");
                }
            } else if (kid != null && kid.startsWith(DID_KEY_PREFIX) && jwk != null) {
                // review round 6: Certify issues did:key holder kids (DIDkeysProofManager), so one is decoded like a
                // did:jwk; a did:key carries a public key only, so it can never be privateKey
                DidKey named = didKey(kid);
                String where = "the did:key in cnf.kid " + shorten(kid) + " beside cnf.jwk";
                String otherResource = didKeyUrlProblem(kid);
                if (otherResource != null) {
                    // review round 7: the DID URL itself must name the key, whether its identifier decodes or not
                    problems.add("keysDisagree", where + " carries " + otherResource + ": a did:key names its key as the "
                            + "bare DID or as the verification method did:key:<mb>#<mb>, the same multibase value twice, "
                            + "so this DID URL names another verification method or another resource, never cnf.jwk's "
                            + "key: cnf would represent two proof-of-possession keys, which RFC 7800 3.1 forbids");
                }
                if (named.key() == null) {
                    problems.add("didKeyUnresolvable", where + " names no key this verifier decodes (" + named.problem()
                            + "; it decodes a base58btc multibase key with the multicodec of P-256, 0x1200, or Ed25519, "
                            + "0xed), so it cannot be shown to be cnf.jwk's key: cnf may represent a second "
                            + "proof-of-possession key (RFC 7800 3.1)");
                } else {
                    holderKeyChecks(problems, named.key(), holder, where);
                    if (!sameKey(named.key(), jwk)) {
                        problems.add("keysDisagree", where + " names another key: cnf would represent two "
                                + "proof-of-possession keys, which RFC 7800 3.1 forbids");
                    }
                }
            }
        }

        /**
         * RFC 7638: two JWKs name the same public key when their SHA-256 thumbprints, over the required members only,
         * are equal; a {@code kid}, {@code alg}, {@code use} or {@code key_ops} beside the key changes nothing (RFC 7800
         * 3.1 binds a key, not a JWK's metadata; review round 6, where {@code JWK.equals} compared the metadata too).
         */
        static boolean sameKey(JWK a, JWK b) {
            try {
                return a != null && b != null && a.computeThumbprint().equals(b.computeThumbprint());
            } catch (Exception e) {
                return false;
            }
        }

        /**
         * A {@code jkt} (RFC 9449 6.1) names a key by its RFC 7638 SHA-256 thumbprint: beside a bound key, {@code cnf.jwk}
         * or the {@code did:jwk} kid's, it must be that key's. With no bound key there is nothing to compare, and the
         * presentation is unchecked anyway ({@code sdjwt.kb:signatureUnchecked}).
         */
        private static void thumbprint(Problems problems, JSONObject cnf, HolderKey bound) {
            Object jkt = cnf.opt("jkt");
            JWK key = bound.key();
            if (jkt == null || key == null) {
                return;
            }
            String thumbprint;
            try {
                thumbprint = key.computeThumbprint().toString();
            } catch (Exception e) {
                thumbprint = null;
            }
            if (!jkt.equals(thumbprint)) {
                String named = bound.jwkMember() ? "cnf.jwk" : "the did:jwk in cnf.kid " + shorten(text(cnf, "kid"));
                problems.add("keysDisagree", "cnf.jkt " + shorten(String.valueOf(jkt)) + " is not the RFC 7638 SHA-256 "
                        + "thumbprint of " + named + " (" + shorten(thumbprint) + "), the key cnf binds: cnf would "
                        + "represent two proof-of-possession keys, which RFC 7800 3.1 forbids (jkt: RFC 9449 6.1)");
            }
        }

        /** A bound key is public and the holder's: the key the issuance proof carried, when known. */
        private static void holderKeyChecks(Problems problems, JWK named, JWK holder, String where) {
            if (named.isPrivate()) {
                problems.add("privateKey", where + " carries a private key (d): a verifier could sign as the holder, and no "
                        + ".gaps line may declare this (invariant I3)");
            }
            if (holder != null && !sameKey(named, holder)) {
                problems.add("notTheHolderKey", where + " is not the holder key the issuance proof carried");
            }
        }

        /**
         * The holder key {@code cnf} binds. {@code jwkMember}: {@code cnf} has a {@code jwk} member, whatever its value;
         * {@code key}: that member read as a JWK (null when it is none, {@code jwkProblem} saying why), or, only when
         * there is no {@code jwk} member at all, the key a {@code did:jwk} {@code cnf.kid} encodes.
         */
        private record HolderKey(JSONObject cnf, boolean jwkMember, JWK key, String jwkProblem) {}

        /**
         * The one place the bound key is read, for {@code cnf} and {@code sdjwt.kb} alike. A present {@code jwk} decides
         * alone: when it is unreadable no key is bound and the kid is never consulted, so a {@code cnf} carrying a broken
         * {@code jwk} beside another holder's {@code did:jwk} cannot hand the key binding to that holder (review round 3).
         */
        private HolderKey holderKey() {
            if (!(payload.opt("cnf") instanceof JSONObject cnf)) {
                return new HolderKey(null, false, null, null);
            }
            if (cnf.has("jwk")) {
                Object jwk = cnf.opt("jwk");
                if (!(jwk instanceof JSONObject object)) {
                    return new HolderKey(cnf, true, null, "its value is " + shorten(String.valueOf(jwk))
                            + ", not a JSON object");
                }
                try {
                    return new HolderKey(cnf, true, JWK.parse(object.toString()), null);
                } catch (Exception e) {
                    return new HolderKey(cnf, true, null, describe(e));
                }
            }
            return new HolderKey(cnf, false, kidJwk(cnf), null);
        }

        /**
         * The code the verifier's own reading gives Multipaz's "cnf does not contain 'jwk'": {@code kidOnly} for a kid,
         * {@code holderKeyUnresolvable} for neither jwk nor kid. Multipaz 0.102.0 emits it only when
         * {@code cnf.containsKey("jwk")} is false on the issuer-signed payload, the same test {@link #holderKey()} makes
         * with {@code has("jwk")} on the same bytes (the strict reader refuses a duplicate key, {@code
         * sdjwt.signature:notJson}, before Multipaz is asked), so a
         * {@code cnf} with a {@code jwk} member never reaches here (review round 4 removed that dead branch).
         */
        private String cnfWithoutJwkCode() {
            HolderKey bound = holderKey();
            return bound.cnf() != null && text(bound.cnf(), "kid") != null ? "kidOnly" : "holderKeyUnresolvable";
        }

        /**
         * The key a {@code did:jwk} {@code cnf.kid} binds, or null when {@code cnf} carries no such kid: a DID URL that
         * names anything but the key ({@link #didJwkUrlProblem}) binds none (review round 8).
         */
        private static JWK kidJwk(JSONObject cnf) {
            String kid = cnf == null ? null : text(cnf, "kid");
            return kid != null && kid.startsWith(DID_JWK_PREFIX) && didJwkUrlProblem(kid) == null ? didJwk(kid) : null;
        }

        /**
         * The JWK a {@code did:jwk}'s method-specific identifier encodes, or null when it encodes none; whether the rest
         * of the DID URL names that key is {@link #didJwkUrlProblem}'s question.
         */
        private static JWK didJwk(String kid) {
            try {
                String encoded = kid.substring(DID_JWK_PREFIX.length()).split("[#?/]", 2)[0];
                return JWK.parse(new String(Base64.getUrlDecoder().decode(encoded), StandardCharsets.UTF_8));
            } catch (Exception e) {
                return null;
            }
        }

        /**
         * What a {@code did:jwk} DID URL names besides its key, or null when it names the key (review round 8). The
         * did:jwk method gives its document one verification method: "Since did:jwk only contains a single key, the DID
         * URL fragment identifier is always a fixed #0 value", and "#0 is the only valid value". Only the bare DID and
         * {@code did:jwk:<value>#0} name the key; another fragment, a path or a query (DID Core 3.2) does not.
         */
        static String didJwkUrlProblem(String kid) {
            String rest = kid.substring(DID_JWK_PREFIX.length());
            int end = didUrlSuffix(rest);
            String after = rest.substring(end);
            return after.isEmpty() || after.equals("#0") ? null : otherResource(after, "not #0, the one verification "
                    + "method a did:jwk document has");
        }

        /** Where a DID's method-specific identifier ends in {@code rest}: at its first '/', '?' or '#' (DID Core 3.2). */
        private static int didUrlSuffix(String rest) {
            int end = 0;
            while (end < rest.length() && "/?#".indexOf(rest.charAt(end)) < 0) {
                end++;
            }
            return end;
        }

        /** What the part of a DID URL after the identifier names: a fragment, a query or a path. */
        private static String otherResource(String after, String fragmentNote) {
            return switch (after.charAt(0)) {
                case '#' -> "the fragment " + shorten(after) + ", " + fragmentNote;
                case '?' -> "a query (" + shorten(after) + ")";
                default -> "a path (" + shorten(after) + ")";
            };
        }

        /** The key a {@code did:key} names, or why this verifier cannot read one ({@code key} null). */
        record DidKey(JWK key, String problem) {}

        /**
         * The public key a {@code did:key} names (W3C CCG did:key method): after {@code did:key:}, the multibase
         * base58btc prefix {@code z}, then the unsigned-varint multicodec and the key bytes. Two multicodecs are read:
         * Ed25519 ({@code 0xed}, 32 bytes, RFC 8032) and P-256 ({@code 0x1200}, the 33-byte compressed point the
         * did:key method writes or, review round 7, the 65-byte uncompressed one; SEC 1 2.3.4). Anything else, another
         * multibase, another multicodec (secp256k1, P-384, RSA, ...) or bytes that are no such key, is named in
         * {@code problem}. The key is the method-specific identifier's; whether the rest of the DID URL names that key
         * is {@link #didKeyUrlProblem}'s question.
         */
        static DidKey didKey(String kid) {
            String identifier = kid.substring(DID_KEY_PREFIX.length()).split("[#?/]", 2)[0];
            if (!identifier.startsWith("z")) {
                return new DidKey(null, "the method-specific identifier " + shorten(identifier) + " is not base58btc "
                        + "multibase (prefix z)");
            }
            byte[] bytes = base58(identifier.substring(1));
            if (bytes == null) {
                return new DidKey(null, "the multibase value is not base58btc");
            }
            long codec = 0;
            int at = 0;
            for (int shift = 0; ; shift += 7) {
                if (at >= bytes.length || shift > 56) {
                    return new DidKey(null, "the value carries no complete multicodec varint");
                }
                int next = bytes[at++] & 0xff;
                codec |= (long) (next & 0x7f) << shift;
                if ((next & 0x80) == 0) {
                    if (next == 0 && at > 1) {
                        // review round 8 (Opus nit b): 0xed 0x81 0x00 reads as 0xed
                        return new DidKey(null, "the multicodec varint is not minimally encoded (its last byte is "
                                + "0x00): the multiformats unsigned-varint specification says leading zeros \"must be "
                                + "rejected when decoding\", and varints \"must be minimally encoded\"");
                    }
                    break;
                }
            }
            byte[] key = Arrays.copyOfRange(bytes, at, bytes.length);
            try {
                if (codec == 0xed && key.length == 32) {
                    return new DidKey(new com.nimbusds.jose.jwk.OctetKeyPair.Builder(com.nimbusds.jose.jwk.Curve.Ed25519,
                            com.nimbusds.jose.util.Base64URL.encode(key)).build(), null);
                }
                if (codec == 0x1200 && (key.length == 33 && (key[0] == 0x02 || key[0] == 0x03)
                        || key.length == 65 && key[0] == 0x04)) {
                    return p256(key);
                }
            } catch (RuntimeException e) {
                return new DidKey(null, "the key bytes are no key: " + describe(e));
            }
            return new DidKey(null, (codec == 0xed || codec == 0x1200 ? "a " + key.length + "-byte key for multicodec 0x"
                    : "the multicodec 0x") + Long.toHexString(codec) + (codec == 0xed || codec == 0x1200
                    ? ", not the encoding the did:key method gives it (Ed25519: 32 bytes; P-256: a SEC 1 point, 33 bytes "
                    + "compressed or 65 uncompressed)" : " is not P-256 (0x1200) or Ed25519 (0xed)"));
        }

        /**
         * What a {@code did:key} DID URL names besides its key, or null when it names the key (review round 7). A did:key
         * document has one verification method for the key, {@code did:key:<mb>#<mb>}, the same multibase value twice
         * (W3C CCG did:key method; an Ed25519 document's other method, {@code #z6LS...}, is its X25519 key-agreement
         * key), so only the bare DID or that DID URL names the key. Another fragment, an empty one included, names
         * another verification method or none, and a path or a query (DID Core 3.2) names a resource. An empty
         * identifier has no fragment of its own: {@code did:key:#} names no key (review round 8, Opus nit a).
         */
        static String didKeyUrlProblem(String kid) {
            String rest = kid.substring(DID_KEY_PREFIX.length());
            int end = didUrlSuffix(rest);
            if (end == rest.length()) {
                return null;
            }
            String identifier = rest.substring(0, end);
            String after = rest.substring(end);
            if (!identifier.isEmpty() && after.equals("#" + identifier)) {
                return null;
            }
            return otherResource(after, "not its own method-specific identifier");
        }

        private static final String BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

        /** base58btc (the Bitcoin alphabet; each leading '1' a zero byte), or null when {@code text} is not base58. */
        static byte[] base58(String text) {
            java.math.BigInteger value = java.math.BigInteger.ZERO;
            int zeros = 0;
            for (int i = 0; i < text.length(); i++) {
                int digit = BASE58.indexOf(text.charAt(i));
                if (digit < 0) {
                    return null;
                }
                if (digit == 0 && value.signum() == 0) {
                    zeros++;
                }
                value = value.multiply(java.math.BigInteger.valueOf(58)).add(java.math.BigInteger.valueOf(digit));
            }
            byte[] magnitude = value.signum() == 0 ? new byte[0] : value.toByteArray();
            int skip = magnitude.length > 0 && magnitude[0] == 0 ? 1 : 0; // the sign byte toByteArray may add
            byte[] out = new byte[zeros + magnitude.length - skip];
            System.arraycopy(magnitude, skip, out, zeros, magnitude.length - skip);
            return out;
        }

        /**
         * The P-256 key a SEC 1 point names (SEC 1 2.3.4), or why it names none. Each coordinate is a field element, an
         * integer below the prime p (2.3.6), never read modulo p. Compressed (33 bytes, 0x02 or 0x03 and x): y is the
         * square root of x^3 + ax + b modulo p (p is 3 mod 4, so the root is the (p+1)/4 power) whose parity the prefix
         * gives (0x02 even, 0x03 odd). Uncompressed (65 bytes, 0x04, x and y; review round 7): y^2 must equal
         * x^3 + ax + b modulo p. The curve's parameters are the JDK's ({@code Curve.P_256.toECParameterSpec()}).
         */
        static DidKey p256(byte[] point) {
            java.security.spec.ECParameterSpec spec = com.nimbusds.jose.jwk.Curve.P_256.toECParameterSpec();
            java.math.BigInteger p = ((java.security.spec.ECFieldFp) spec.getCurve().getField()).getP();
            boolean compressed = point.length == 33;
            List<java.math.BigInteger> coordinates = new ArrayList<>();
            coordinates.add(new java.math.BigInteger(1, Arrays.copyOfRange(point, 1, 33)));
            if (!compressed) {
                coordinates.add(new java.math.BigInteger(1, Arrays.copyOfRange(point, 33, 65)));
            }
            for (java.math.BigInteger coordinate : coordinates) {
                if (coordinate.compareTo(p) >= 0) {
                    return new DidKey(null, "a coordinate of the P-256 point is not below the field prime p, so it is "
                            + "no field element (SEC 1 2.3.6)");
                }
            }
            java.math.BigInteger x = coordinates.get(0);
            java.math.BigInteger rhs = x.pow(3).add(spec.getCurve().getA().multiply(x)).add(spec.getCurve().getB()).mod(p);
            java.math.BigInteger y;
            if (compressed) {
                y = rhs.modPow(p.add(java.math.BigInteger.ONE).shiftRight(2), p);
                if (y.testBit(0) != (point[0] == 0x03)) {
                    y = p.subtract(y);
                }
            } else {
                y = coordinates.get(1);
            }
            if (!y.multiply(y).mod(p).equals(rhs)) {
                return new DidKey(null, "the P-256 " + (compressed ? "compressed" : "uncompressed") + " point is not on "
                        + "the curve (SEC 1 2.3.4)");
            }
            return new DidKey(new com.nimbusds.jose.jwk.ECKey.Builder(com.nimbusds.jose.jwk.Curve.P_256,
                    com.nimbusds.jose.util.Base64URL.encode(fixedWidth(x)),
                    com.nimbusds.jose.util.Base64URL.encode(fixedWidth(y))).build(), null);
        }

        /** A P-256 coordinate as RFC 7518 6.2.1.2 writes it: 32 bytes, big-endian, leading zeros kept. */
        private static byte[] fixedWidth(java.math.BigInteger coordinate) {
            byte[] bytes = coordinate.toByteArray();
            byte[] out = new byte[32];
            int length = Math.min(bytes.length, 32);
            System.arraycopy(bytes, bytes.length - length, out, 32 - length, length);
            return out;
        }

        /**
         * iat, nbf and exp when present, at the verification time: issued and valid now, exp after iat and nbf. Review
         * round 8: they are read from the processed payload, as RFC 9901 7.1 step 6 says ("Check that the SD-JWT is valid
         * using claims such as nbf, exp, and aud in the processed payload, if present"), because SD-JWT VC -28 2.2.2.3
         * lets iat be disclosed; a disclosed nbf or exp is sdjwt.disclosures:notDisclosable as well. A NumericDate may be
         * fractional (RFC 7519 2) and is compared exactly, so an integer date is held as before; review round 10: of any
         * exponent ({@link JsonNumber}). An {@code aud}, when present, is held to RFC 7519 4.1.3 ({@link #audience}).
         *
         * @param identity the value this verifier identifies itself with: the audience it asked its presentation for
         *                 (RFC 9901 4.3), or null when it was given no presentation and so has none
         */
        String validity(Problems problems, Instant at, String identity) {
            JSONObject claims = processedClaims();
            String source = processed != null ? "read from the processed payload (RFC 9901 7.1 step 6)"
                    : "read from the Issuer-signed payload: Multipaz could not process the disclosures (sdjwt.disclosures)";
            JsonNumber now = JsonNumber.of(seconds(at));
            JsonNumber skewed = JsonNumber.of(seconds(at).add(BigDecimal.valueOf(CLOCK_SKEW_SECONDS)));
            JsonNumber iat = dateClaim(problems, claims, "iat", source);
            JsonNumber nbf = dateClaim(problems, claims, "nbf", source);
            JsonNumber exp = dateClaim(problems, claims, "exp", source);
            if (iat != null && iat.compareTo(skewed) > 0) {
                problems.add("iatFuture", "iat " + date(iat) + " is more than " + CLOCK_SKEW_SECONDS
                        + "s after the verification time " + at + "; " + source);
            }
            if (nbf != null && nbf.compareTo(skewed) > 0) {
                problems.add("nbfFuture", "nbf " + date(nbf) + " is after the verification time " + at + "; " + source);
            }
            if (exp != null && exp.compareTo(now) <= 0) {
                problems.add("expired", "exp " + date(exp) + " is not after the verification time " + at + "; " + source);
            }
            if (iat != null && exp != null && exp.compareTo(iat) <= 0) {
                problems.add("expBeforeIat", "exp " + date(exp) + " is not after iat " + date(iat) + "; " + source);
            }
            if (nbf != null && exp != null && exp.compareTo(nbf) <= 0) {
                problems.add("expBeforeNbf", "exp " + date(exp) + " is not after nbf " + date(nbf) + "; " + source);
            }
            String aud = claims.has("aud") ? audience(problems, claims.opt("aud"), identity, source) : "no aud";
            return "at " + at + ": iat " + iat + ", nbf " + nbf + ", exp " + exp + ", " + aud + ", " + source;
        }

        /**
         * The JWT {@code aud} (review round 10). RFC 7519 4.1.3: "Each principal intended to process the JWT MUST identify
         * itself with a value in the audience claim. If the principal processing the claim does not identify itself with
         * a value in the "aud" claim when this claim is present, then the JWT MUST be rejected. In the general case, the
         * "aud" value is an array of case-sensitive strings, each containing a StringOrURI value. In the special case
         * when the JWT has one audience, the "aud" value MAY be a single case-sensitive string containing a StringOrURI
         * value"; RFC 7519 2: a StringOrURI is "A JSON string value, with the additional requirement that while arbitrary
         * string values MAY be used, any value containing a ":" character MUST be a URI [RFC3986]", compared "as
         * case-sensitive strings with no transformations or canonicalizations applied". RFC 9901 7.1 step 6 checks it in
         * the processed payload, where 9.7 lets an issuer make the array's entries disclosable; SD-JWT VC -28 2.2.2.3
         * lets an SD-JWT VC "use any claim registered in the "JSON Web Token Claims" registry". A value of another type
         * is {@code audInvalid}, declarable like the other shape rules; a verifier that is not among the values is
         * {@code audMismatch}, never declarable, because RFC 7519 has it reject the credential.
         */
        private static String audience(Problems problems, Object aud, String identity, String source) {
            List<String> values = new ArrayList<>();
            List<String> invalid = new ArrayList<>();
            for (Object member : aud instanceof JSONArray array ? array : List.of(aud)) {
                if (!(member instanceof String value)) {
                    invalid.add(JSONObject.NULL.equals(member) ? "null" : JSONObject.valueToString(member));
                    continue;
                }
                values.add(value);
                String uri = value.indexOf(':') < 0 ? null : Rfc3986.parse(value).problem();
                if (uri != null) {
                    invalid.add("\"" + value + "\", which holds a ':' and " + uri);
                }
            }
            String shown = JSONObject.NULL.equals(aud) ? "null" : JSONObject.valueToString(aud);
            if (!invalid.isEmpty()) {
                problems.add("audInvalid", "aud " + shown + " is no StringOrURI or array of them: " + String.join(", ",
                        invalid) + " (RFC 7519 4.1.3: the \"aud\" value is \"an array of case-sensitive strings, each "
                        + "containing a StringOrURI value\" or \"a single case-sensitive string containing a StringOrURI "
                        + "value\"; RFC 7519 2: \"any value containing a \":\" character MUST be a URI [RFC3986]\"); " + source);
            }
            if (identity == null || !values.contains(identity)) {
                problems.add("audMismatch", "aud " + shown + (identity == null ? " is present, and this verifier was given "
                        + "no presentation, so it identifies itself with no audience" : " does not name this verifier ("
                        + identity + ", the audience of its presentation request)") + ": RFC 7519 4.1.3: \"If the "
                        + "principal processing the claim does not identify itself with a value in the \"aud\" claim when "
                        + "this claim is present, then the JWT MUST be rejected\"; RFC 9901 7.1 step 6 holds it in the "
                        + "processed payload; " + source);
            }
            return "aud " + shown;
        }

        /**
         * The payload Multipaz processed the disclosures into, or the Issuer-signed payload when it could not. Review
         * round 10: Multipaz's output is read by the strict reader too, so a number keeps its exact value; only when
         * Multipaz took a disclosure the strict reader refused (sdjwt.disclosures:notDisclosure, never declarable) does
         * its output need org.json.
         */
        private JSONObject processedClaims() {
            if (processed == null) {
                return payload;
            }
            String json = processed.toString();
            try {
                return (JSONObject) Rfc8259.read(json);
            } catch (IllegalArgumentException e) {
                return new JSONObject(json);
            }
        }

        private static JsonNumber dateClaim(Problems problems, JSONObject claims, String name, String source) {
            JsonNumber value = numericDate(claims, name);
            if (value == null && claims.has(name)) {
                problems.add(name + "NotNumber", name + " is not a numeric date: " + claims.get(name) + " (RFC 7519 2: "
                        + "\"A JSON numeric value\"); " + source);
            }
            return value;
        }

        /**
         * {@code status.status_list {idx, uri}} when a status entry is present (Token Status List -21 6.2). The uri
         * "MUST specify a String value" ({@code uriMissing} when absent, {@code uriInvalid} when not a string) and "MUST
         * be a URI conforming to [RFC3986]" ({@code uriInvalid}, review rounds 8 and 9); that it uses https is this gate's
         * own rule ({@code uriNotHttps}): -21 6.2 asks for no scheme, and 11 secures the list by its signature. The idx
         * "MUST specify a non-negative Integer", read exactly as written (review round 9), of any exponent (review round
         * 10). Review round 10: a present status that is no object, {@code null} included, is {@code notObject}; only an
         * absent one is "no status entry". An http(s) uri with userinfo is {@code uriUserinfo}, this gate's policy.
         */
        String status(Problems problems) {
            if (!payload.has("status")) {
                return "no status entry";
            }
            if (!(payload.get("status") instanceof JSONObject status)) {
                problems.add("notObject", "status is " + (payload.isNull("status") ? "null" : JSONObject.valueToString(
                        payload.get("status"))) + ", not a JSON object: Token Status List -21 6.2: \"status: REQUIRED. The "
                        + "status (status) claim MUST specify a JSON Object that contains at least one reference to a status "
                        + "mechanism\"; only an absent status is the OPTIONAL case (SD-JWT VC -28 2.2.2.3)");
                return null;
            }
            if (!(status.opt("status_list") instanceof JSONObject list)) {
                problems.add("noStatusList", "status carries no status_list object {idx, uri}: " + status.opt("status_list"));
                return null;
            }
            Object rawIndex = list.opt("idx");
            JsonNumber index = jsonNumber(list, "idx");
            String integer = "Token Status List -21 6.2: \"The idx (index) claim MUST specify a non-negative Integer\"";
            if (index == null || !index.isInteger()) {
                problems.add("idxNotInteger", "status_list.idx is not an integer: " + (rawIndex == null ? "absent"
                        : JSONObject.valueToString(rawIndex)) + " (" + integer + "; RFC 8259 6 has one number type, and an "
                        + "integer is a number with a zero fractional part, read here exactly as written, as JSON Schema "
                        + "2020-12 validation 6.1.1 reads it: \"integer\" which matches any number with a zero fractional "
                        + "part)");
            } else if (index.signum() < 0) {
                problems.add("idxNegative", "status_list.idx " + JSONObject.valueToString(rawIndex) + " is negative ("
                        + integer + ")");
            }
            String where = "status_list idx " + (rawIndex == null ? "null" : JSONObject.valueToString(rawIndex));
            if (!list.has("uri")) {
                problems.add("uriMissing", "status_list carries no uri: the wallet cannot fetch the list (Token Status "
                        + "List -21 6.2: \"The uri (URI) claim MUST specify a String value that identifies the Status List "
                        + "Token containing the status information for the Referenced Token\")");
                return where + ", uri absent";
            }
            Object rawUri = list.opt("uri");
            if (!(rawUri instanceof String uri)) {
                problems.add("uriInvalid", "status_list.uri is " + JSONObject.valueToString(rawUri) + ", not a string: Token "
                        + "Status List -21 6.2 says \"The uri (URI) claim MUST specify a String value\"");
                return where + ", uri " + JSONObject.valueToString(rawUri);
            }
            String invalid = uriProblem(uri);
            if (invalid != null) {
                problems.add("uriInvalid", "status_list.uri \"" + uri + "\" " + invalid);
                return where + ", uri " + uri;
            }
            Rfc3986 parsed = Rfc3986.parse(uri);
            String scheme = parsed.scheme().toLowerCase(java.util.Locale.ROOT);
            if (!"https".equals(scheme)) {
                problems.add("uriNotHttps", "status_list.uri " + uri + " is not https: this gate's rule, so a wallet "
                        + "fetches the list from an authenticated host (Token Status List -21 6.2 asks only for an RFC 3986 "
                        + "URI)");
            }
            if (parsed.userinfo() != null && ("https".equals(scheme) || "http".equals(scheme))) {
                // review round 10: valid RFC 3986 (3.2.1), so not uriInvalid; refused as x5c.san:issUserinfo refuses an iss
                problems.add("uriUserinfo", "status_list.uri " + uri + " carries userinfo before its host: RFC 9110 4.2.4: "
                        + "\"A sender MUST NOT generate the userinfo subcomponent (and its \"@\" delimiter) when an \"http\" "
                        + "or \"https\" URI reference is generated within a message as a target URI or field value\", and "
                        + "\"Before making use of an \"http\" or \"https\" URI reference received from an untrusted source, a "
                        + "recipient SHOULD parse for userinfo and treat its presence as an error; it is likely being used "
                        + "to obscure the authority for the sake of phishing attacks\". This gate's policy takes the SHOULD, "
                        + "as x5c.san:issUserinfo does for iss; the uri is still RFC 3986 syntax (3.2.1)");
            }
            return where + ", uri " + uri;
        }

        /**
         * Why a status_list uri is no URI, or null when it is one (review rounds 8 and 9). Token Status List -21 6.2:
         * "The value of uri MUST be a URI conforming to [RFC3986]": RFC 3986 Appendix A's {@code URI} rule, checked by
         * {@link Rfc3986} from the ABNF (ASCII only, a scheme, a well-formed authority with a digits-only port and an
         * IPv6 or IPvFuture literal, components without excluded characters, valid percent-encodings). For http and
         * https, RFC 9110 4.2.1 and 4.2.2: an http(s) URI is "//" authority and a path, and "A sender MUST NOT generate
         * an "https" URI with an empty host identifier. A recipient that processes such a URI reference MUST reject it as
         * invalid".
         */
        static String uriProblem(String uri) {
            String conforming = ": Token Status List -21 6.2 says \"The value of uri MUST be a URI conforming to "
                    + "[RFC3986]\"";
            Rfc3986 parsed = Rfc3986.parse(uri);
            if (parsed.problem() != null) {
                return parsed.problem() + conforming;
            }
            String scheme = parsed.scheme().toLowerCase(java.util.Locale.ROOT);
            if (("https".equals(scheme) || "http".equals(scheme)) && (parsed.host() == null || parsed.host().isEmpty())) {
                return "has no host: RFC 9110 4.2.2 (4.2.1 for http) writes an " + scheme + " URI as \"//\" authority "
                        + "and a path, and says \"A sender MUST NOT generate an \"https\" URI with an empty host "
                        + "identifier. A recipient that processes such a URI reference MUST reject it as invalid\"";
            }
            return null;
        }

        // ---- sdjwt.kb --------------------------------------------------------------------------------------------

        /**
         * The holder's presentation of this credential (RFC 9901 4.3, 7.3): the credential as issued plus a KB-JWT with
         * {@code typ kb+jwt}, an allowed {@code alg}, {@code iat} within {@code maxAge} before the verification time,
         * the expected {@code aud} (a single string, RFC 9901 4.3; an array is refused whatever it lists, review round 8)
         * and {@code nonce}, and {@code sd_hash} over
         * the presentation up to and including the last {@code ~}. The KB-JWT signature is checked (Multipaz
         * {@code JsonWebSignature.verify}) under the key the credential binds ({@link #holderKey()}): {@code cnf.jwk}, or,
         * when {@code cnf} has no {@code jwk} member, the key a {@code did:jwk} {@code cnf.kid} encodes; an unreadable
         * {@code cnf.jwk} binds none. When a readable {@code cnf.jwk} is present, Multipaz's {@code SdJwtKb.verify}
         * then verifies the whole presentation, given the x5c leaf key when the issuer signature verified. A credential
         * that binds no {@code cnf.jwk} never passes ({@code noCnfJwk}), and one from which no holder key can be resolved
         * reports {@code signatureUnchecked}. That, {@code noPresentation} and {@code notPresentation} mean the KB-JWT was
         * never checked, and no {@code .gaps} line may declare any of them ({@link #NEVER_DECLARABLE}).
         */
        String keyBinding(Problems problems, KeyBinding kb, Instant at, Duration maxAge) {
            if (kb == null) {
                problems.add("noPresentation", "no presentation of this credential was supplied, so its key binding is "
                        + "unverified: the producing test writes <sample>.kb.sdjwt, signed with the holder key it holds");
                return null;
            }
            String presentation = kb.presentation();
            int last = presentation.lastIndexOf('~');
            String kbJwt = presentation.substring(last + 1);
            String[] segments = kbJwt.split("\\.", -1);
            byte[] headerBytes;
            byte[] claimsBytes;
            try {
                if (last < 0 || segments.length != 3) {
                    throw new IllegalArgumentException("the last segment is not a compact JWS");
                }
                headerBytes = Base64.getUrlDecoder().decode(segments[0]);
                claimsBytes = Base64.getUrlDecoder().decode(segments[1]);
            } catch (RuntimeException e) {
                problems.add("notPresentation", "the presentation is not <credential>~<kb+jwt>: " + describe(e));
                return null;
            }
            // review round 10: read strictly before anything else reads them (RFC 7515 5.2 step 3, RFC 7519 7.2 step 10)
            List<String> notJson = new ArrayList<>();
            JSONObject kbHeader = jsonObject(headerBytes, "the KB-JWT header", JOSE_HEADER_RULE, notJson);
            JSONObject claims = jsonObject(claimsBytes, "the KB-JWT payload", CLAIMS_RULE, notJson);
            String credentialPart = presentation.substring(0, last + 1);
            if (!credentialPart.equals(text)) {
                problems.add("notThisCredential", "the presentation's issuer part is not this credential with every "
                        + "disclosure: the key binding would be verified for other bytes");
            }
            String parts = jwsPartsProblem(segments);
            if (parts != null) {
                problems.add("notBase64url", "in the KB-JWT, " + parts);
            }
            if (!notJson.isEmpty()) {
                problems.add("notJson", String.join("; ", notJson) + ": the KB-JWT is refused unread (RFC 9901 7.3 step "
                        + "5.c: \"Validate the signature over the Key Binding JWT per Section 5.2 of [RFC7515]\", and 5.h "
                        + "per [RFC7519]; \"If any step fails, the presentation is not valid and processing MUST be "
                        + "aborted\")");
                return null;
            }
            String crit = critProblem(kbHeader);
            if (crit != null) {
                problems.add("crit", "the KB-JWT header's " + crit);
            }
            if (!KB_TYP.equals(text(kbHeader, "typ"))) {
                problems.add("typ", "the KB-JWT typ is " + kbHeader.opt("typ") + ", not " + KB_TYP);
            }
            if (!ALLOWED_ALGS.contains(String.valueOf(kbHeader.opt("alg")))) {
                problems.add("alg", "the KB-JWT alg " + kbHeader.opt("alg") + " is not one of " + ALLOWED_ALGS);
            }
            JsonNumber iat = numericDate(claims, "iat");
            // review round 9: both bounds exact, to the nanosecond (the lower one was floored to the second); review
            // round 10: an iat of any exponent compared exactly (JsonNumber)
            BigDecimal earliest = seconds(at).subtract(seconds(maxAge));
            BigDecimal latest = seconds(at).add(BigDecimal.valueOf(CLOCK_SKEW_SECONDS));
            if (iat == null) {
                problems.add("iatMissing", "the KB-JWT carries no numeric iat");
            } else if (iat.compareTo(JsonNumber.of(latest)) > 0) {
                problems.add("iatFuture", "the KB-JWT iat " + date(iat) + " is after " + at);
            } else if (iat.compareTo(JsonNumber.of(earliest)) < 0) {
                problems.add("iatTooOld", "the KB-JWT iat " + date(iat) + " is more than " + maxAge
                        + " before " + at + ": a replayed presentation");
            }
            Object aud = claims.opt("aud");
            // review round 8: RFC 9901 4.3 "aud: REQUIRED. The value MUST be a single string that identifies the intended
            // receiver of the Key Binding JWT", narrower than RFC 7519 4.1.3, so an array is refused whatever it lists
            boolean audNotString = aud != null && !(aud instanceof String);
            if (audNotString) {
                problems.add("audMismatch", "the KB-JWT aud " + aud + " is not a single string: RFC 9901 4.3 says its "
                        + "value \"MUST be a single string that identifies the intended receiver of the Key Binding JWT\""
                        + (aud instanceof JSONArray members && members.toList().contains(kb.audience())
                        ? ", even though it lists this verifier (" + kb.audience() + ")" : ""));
            } else if (!kb.audience().equals(aud)) {
                problems.add("audMismatch", aud == null ? "the KB-JWT carries no aud: RFC 9901 4.3 makes it REQUIRED, a "
                        + "single string naming this verifier (" + kb.audience() + ")"
                        : "the KB-JWT aud " + aud + " does not name this verifier (" + kb.audience() + ")");
            }
            if (!kb.nonce().equals(claims.opt("nonce"))) {
                problems.add("nonceMismatch", "the KB-JWT nonce " + claims.opt("nonce") + " is not this session's nonce");
            }
            if (sdAlg == null) {
                problems.add("unknownSdAlg", "sd_hash cannot be checked: _sd_alg " + payload.opt("_sd_alg") + " is not usable, "
                        + "and no other algorithm stands in for it");
            } else {
                String expected = base64Url(await(c -> Crypto.INSTANCE.digest(sdAlg,
                        credentialPart.getBytes(StandardCharsets.UTF_8), c)));
                if (!expected.equals(claims.opt("sd_hash"))) {
                    problems.add("sdHashMismatch", "the KB-JWT sd_hash " + claims.opt("sd_hash") + " is not the " + sdAlgName
                            + " digest of the presentation up to the last '~' (" + shorten(expected) + ")");
                }
            }
            HolderKey holderKey = holderKey();
            JWK bound = holderKey.jwkMember() ? holderKey.key() : null;
            JWK key = holderKey.key();
            if (bound == null) {
                problems.add("noCnfJwk", (holderKey.jwkMember() ? "cnf.jwk is no JWK (cnf:jwkMalformed) and no other key "
                        + "stands in for it" : "the credential binds no cnf.jwk") + ", so a standard stack (Multipaz "
                        + "SdJwtKb.verify) cannot verify this presentation" + (key == null ? "" : "; the KB-JWT signature is "
                        + "checked under the key cnf.kid's did:jwk encodes"));
            }
            if (key == null) {
                problems.add("signatureUnchecked", "no holder key can be resolved from cnf (" + payload.opt("cnf") + "), so "
                        + "nobody checked the KB-JWT's signature: a presentation another holder signed would look the "
                        + "same. A presentation is never accepted unchecked, and no .gaps line may declare this");
            } else {
                try {
                    verifyJws(kbJwt, multipazKey(key));
                } catch (Throwable e) {
                    rethrowIfFatal(e);
                    problems.add("signatureInvalid", "Multipaz JsonWebSignature.verify rejects the KB-JWT under the key the "
                            + "credential binds: " + describe(e));
                }
            }
            String multipazNote;
            if (bound == null) {
                multipazNote = "SdJwtKb.verify not run: no cnf.jwk";
            } else if (sdAlg == null || processed == null) {
                multipazNote = "SdJwtKb.verify not run: Multipaz cannot process this credential (sdjwt.disclosures)";
            } else if (audNotString) {
                multipazNote = "SdJwtKb.verify not run: the aud is no single string (sdjwt.kb:audMismatch), and Multipaz "
                        + "0.102.0 reads aud only as one";
            } else if (iat != null && !(claims.opt("iat") instanceof Integer || claims.opt("iat") instanceof Long)) {
                // review round 8: Multipaz 0.102.0 reads the KB-JWT iat with toLong (NumberFormatException on 1.5)
                multipazNote = "SdJwtKb.verify not run: the KB-JWT iat " + iat + " is not written as an "
                        + "integer, which RFC 7519 2 allows (\"non-integer values can be represented\") and Multipaz "
                        + "0.102.0 cannot read (a recorded deviation); the checks above cover what it would";
            } else {
                org.multipaz.crypto.PublicKey issuerKey = issuerSignatureVerified ? leafKey : null;
                Function1<String, Boolean> nonceCheck = kb.nonce()::equals;
                Function1<String, Boolean> audienceCheck = kb.audience()::equals;
                // an integer iat (a fractional one never reaches Multipaz, above), against the exact bounds
                Function1<kotlin.time.Instant, Boolean> iatCheck = instant -> {
                    BigDecimal seconds = BigDecimal.valueOf(instant.getEpochSeconds());
                    return seconds.compareTo(earliest) >= 0 && seconds.compareTo(latest) <= 0;
                };
                try {
                    SdJwtKb parsed = await(c -> SdJwtKb.Companion.fromCompactSerialization(presentation, c));
                    await(c -> parsed.verify(issuerKey, nonceCheck, audienceCheck, iatCheck, List.of(), c));
                    multipazNote = "Multipaz SdJwtKb.verify accepts it: the KB-JWT under cnf.jwk, sd_hash, nonce, aud, "
                            + "iat and the disclosures" + (issuerKey == null ? " (no issuer key: the issuer signature did "
                            + "not verify, which is sdjwt.signature's)" : ", and the issuer JWS under the x5c leaf key");
                } catch (Throwable e) {
                    rethrowIfFatal(e);
                    problems.add("multipaz", "Multipaz SdJwtKb.verify rejects the presentation against cnf.jwk: " + describe(e));
                    return null;
                }
            }
            return "the kb+jwt over " + disclosures.size() + " disclosure(s) verifies (typ, alg, iat, aud, nonce, sd_hash, "
                    + "signature); " + multipazNote;
        }

        // ---- sdjwt.multipaz --------------------------------------------------------------------------------------

        /** Multipaz's {@code validateVc} ran; its findings went to their checks, and an unmapped one fails here. */
        String multipazOpinion(Problems problems) {
            if (multipaz == null) {
                return "not run: Multipaz could not read the credential (sdjwt.compact:notCompact)";
            }
            if (validateFailed != null) {
                throw new IllegalStateException("Multipaz SdJwt.validateVc failed: " + validateFailed);
            }
            if (validateSkipped != null) {
                // a declarable code, never a silent pass: the JDK reading of the leaf decides x5c.leafProfile and every
                // other check ran on Multipaz's parse and processing, but validateVc's second opinion is missing, and the
                // gate's "declared but no longer reported" rule removes the gap once Multipaz reads the leaf
                problems.add("validateSkipped", "the Multipaz second opinion did not run: " + validateSkipped);
                return null;
            }
            return "Multipaz SdJwt.validateVc reported " + multipazFindings + " finding(s), each under its check"
                    + (ignored.isEmpty() ? "" : "; " + String.join("; ", ignored));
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
}
