/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
package io.mosip.certify.testkit.sdjwt;

import java.time.Duration;

/**
 * Which rules {@link IndependentSdJwtVerifier#verify} enforces. There is one mode — every check runs — because a suite
 * that turns a rule off must turn them all off and say so: a skipped check is never a pass
 * ({@link io.mosip.certify.testkit.mdoc.VerificationReport}).
 *
 * @param expectedTyp the {@code typ} the credential's JWS header must carry. {@code vc+sd-jwt} is the typ SD-JWT VC
 *                    drafts used "from its inception in July 2023 until November 2024" (before -06) and the one this
 *                    project's OpenID4VCI draft-13 compatibility surface answers; SD-JWT VC -13 3.2.1, the revision
 *                    HAIP 1.0 pins, and -28 2.2.1 say "The typ value MUST use dc+sd-jwt", which the OpenID4VCI 1.0
 *                    surface answers (-13 3.2.1 RECOMMENDs that verifiers accept both "for a reasonable transitional
 *                    period"). The OpenID4VCI draft number and the SD-JWT VC draft number are unrelated. The sample's
 *                    producer says which surface its bytes come from, and a credential that answers the other typ on
 *                    that surface is a defect.
 * @param kbMaxAge    how long before the verification time a KB-JWT {@code iat} may lie (RFC 9901 7.3: the verifier
 *                    decides the acceptable window); a presentation older than this is a replay
 * @param requireIss  whether this verifier's policy demands an {@code iss} claim. SD-JWT VC -28 2.2.2.3 (and -13 3.2.2.2,
 *                    the revision HAIP 1.0 pins) makes {@code iss} OPTIONAL, and with an {@code x5c} key the issuer is
 *                    the end-entity certificate's subject (-28 2.5), so an absent {@code iss} passes {@code x5c.san}
 *                    unless this is set; set, it is {@code x5c.san:noIss}
 */
public record Options(String expectedTyp, Duration kbMaxAge, boolean requireIss) {

    public static final String TYP_DC_SD_JWT = "dc+sd-jwt";
    public static final String TYP_VC_SD_JWT = "vc+sd-jwt";
    /** The default KB-JWT window: five minutes before the verification time. */
    public static final Duration KB_MAX_AGE = Duration.ofMinutes(5);

    public Options {
        if (expectedTyp == null || expectedTyp.isBlank()) {
            throw new IllegalArgumentException("expectedTyp is required (the header typ check)");
        }
        if (kbMaxAge == null || kbMaxAge.isNegative()) {
            throw new IllegalArgumentException("kbMaxAge is required and not negative (the KB-JWT iat window)");
        }
    }

    /** OpenID4VCI 1.0: the {@code /oid4vci} and the legacy {@code /issuance} surfaces. */
    public static Options strict() {
        return strict(TYP_DC_SD_JWT);
    }

    /** A surface that declares another typ: the draft-13 {@code vc+sd-jwt} compatibility surface. */
    public static Options strict(String expectedTyp) {
        return new Options(expectedTyp, KB_MAX_AGE, false);
    }

    /** These options with another KB-JWT window. */
    public Options withKbMaxAge(Duration maxAge) {
        return new Options(expectedTyp, maxAge, requireIss);
    }

    /** These options with a policy that demands {@code iss} (an absent one is {@code x5c.san:noIss}). */
    public Options withIssRequired() {
        return new Options(expectedTyp, kbMaxAge, true);
    }
}
