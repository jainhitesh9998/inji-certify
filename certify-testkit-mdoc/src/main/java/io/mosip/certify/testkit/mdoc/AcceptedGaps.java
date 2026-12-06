/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
package io.mosip.certify.testkit.mdoc;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The problems one sample is known to have, each with the reason and the work package that fixes it: the
 * {@code <sample>.gaps} sidecar. A gap names one <b>problem code</b> of one check ({@code mso.validityInfo:signedAfterValidFrom}),
 * never a whole check, so accepting one defect cannot hide another one the same check finds. The producing test
 * declares the gaps next to the bytes it wrote, and {@link #assertMatches} holds the verification report to exactly
 * that list: a reported problem whose code is not declared fails, and a declared code the check no longer reports fails
 * too ("gap no longer present, remove it"), so the fix that closes a gap has to delete its line in the same change.
 *
 * <p>One sidecar serves one <b>combined</b> report per sample: the credential's own checks
 * ({@link IndependentMdocVerifier#PROBLEM_CODES}) and, when its MSO carries
 * {@code status.status_list}, the status list's checks ({@link IndependentStatusListVerifier#PROBLEM_CODES},
 * {@code statusList.*} and {@code statusList.mso}). The two registries name disjoint checks, so a line has exactly one
 * owner, and the exact both ways rule holds across both reports at once (M-11b review round 1).
 *
 * <p>Format, one gap per line, {@code #} comments and blank lines ignored, the reason mandatory:
 * <pre>
 * mso.validityInfo.tdateTags:fractionalSeconds:signed # G1: tdate carries milliseconds; fixed by M-02
 * mdl.elementTypes:missing:given_name # G3: no mandatory-element check; M-03
 * </pre>
 * Check names and codes are those of {@link IndependentMdocVerifier#PROBLEM_CODES} or
 * {@link IndependentStatusListVerifier#PROBLEM_CODES}; anything else is refused, and so is a bare check name. There is no optional marker: a gap is declared exactly when the sample has it, so a producer
 * whose output varies from run to run (a keymanager serial is negative in about half the runs, G27) decides from the
 * bytes it wrote.
 *
 * <p>Another test-only verifier can read its own {@code .gaps} files with the same format and the same exact both ways
 * rule by handing over its {@link Registry}: its codes and the problems of them no line may ever declare, which travel
 * as one value ({@link #parse(String, String, Registry)}). {@code certify-testkit-sdjwt} does exactly that for the SD-JWT
 * VC gate (N-02a), whose codes are disjoint from these. The default registry is the mDoc one, so nothing about the mDoc
 * gate changes.
 */
public final class AcceptedGaps {

    /**
     * One accepted problem: a check, one of its problem codes, and why it cannot pass yet. The public constructor holds
     * it to the mDoc gate's registries, as it always has; a gap of another gate's registry is made by the
     * {@link AcceptedGaps} that carries that registry ({@link #none(Registry)}, {@link #parse(String, String, Registry)}).
     */
    public static final class Gap {

        /**
         * The one {@code statusList.*} problem a sample may declare: a malformed MSO reference, which a sample can
         * carry without the list itself being wrong. Every other status-list problem must be fixed in M-11e's samples
         * (the plan's M-11b section: they pass with no {@code statusList.*} gap), so declaring one is refused here
         * rather than quietly accepted.
         */
        static final String DECLARABLE_STATUS_LIST_GAP = IndependentStatusListVerifier.CHECK_MSO + ":malformed";

        private final String check;
        private final String code;
        private final String reason;

        /** A gap of the mDoc gate: a check and problem code of {@link IndependentMdocVerifier} or the status list's. */
        public Gap(String check, String code, String reason) {
            this(check, code, reason, MDOC_REGISTRY, Set.of());
        }

        /**
         * Holds the gap to {@code registry}: a known check, a known problem code of it (a parameterised code with its
         * parameter), the status-list rule that only a malformed reference is declarable, no code the registry marks
         * {@code neverDeclarable}, and a reason.
         */
        private Gap(String check, String code, String reason, Map<String, List<String>> registry,
                    Set<String> neverDeclarable) {
            List<String> codes = check == null ? null : registry.get(check);
            if (codes == null) {
                throw new IllegalArgumentException("unknown check " + check + "; the verifiers run "
                        + List.copyOf(registry.keySet()));
            }
            if (!isProblemCode(codes, code)) {
                throw new IllegalArgumentException("unknown problem code " + check + ":" + code + "; " + check
                        + " reports " + codes);
            }
            if (check.startsWith("statusList.") && !keyOf(check, code).equals(DECLARABLE_STATUS_LIST_GAP)) {
                throw new IllegalArgumentException("the status-list problem " + keyOf(check, code) + " cannot be a "
                        + ".gaps line: only " + DECLARABLE_STATUS_LIST_GAP + " is declarable, because a status list that "
                        + "fails any other check is a defect the sample must not ship (M-11e's samples pass with no "
                        + "statusList.* gap)");
            }
            if (neverDeclarable.contains(keyOf(check, code))) {
                throw new IllegalArgumentException("the problem " + keyOf(check, code) + " can never be a .gaps line: "
                        + "its verifier reports it when the rule was not verified at all, so accepting it would pass "
                        + "bytes nobody checked; the defect behind it has to be fixed instead");
            }
            if (reason == null || reason.isBlank()) {
                throw new IllegalArgumentException("the gap " + check + ":" + code + " needs a reason");
            }
            this.check = check;
            this.code = code;
            this.reason = reason;
        }

        public String check() {
            return check;
        }

        public String code() {
            return code;
        }

        public String reason() {
            return reason;
        }

        public String key() {
            return check + ":" + code;
        }

        public String line() {
            return key() + " # " + reason;
        }

        @Override
        public boolean equals(Object other) {
            return other instanceof Gap gap && check.equals(gap.check) && code.equals(gap.code) && reason.equals(gap.reason);
        }

        @Override
        public int hashCode() {
            return Objects.hash(check, code, reason);
        }

        @Override
        public String toString() {
            return "Gap[check=" + check + ", code=" + code + ", reason=" + reason + "]";
        }
    }

    /**
     * Another gate's check-to-codes table and the {@code check:code} problems of it no {@code .gaps} line may ever
     * declare, as one value: the never-declarable set cannot be left behind when the codes are handed over (N-02a
     * review round 3). A verifier reports such a problem when a rule could not be verified at all (an SD-JWT presentation
     * whose signature no key could check), so a gap would accept unverified bytes.
     *
     * <p>The first registry that names a check owns it for the life of the JVM: a later {@link #of} naming any of the
     * same checks must bring the same table and the same never-declarable set, and then returns the owner; anything else
     * is refused. A verifier makes its registry in its own static initialiser
     * ({@code IndependentSdJwtVerifier.GAP_REGISTRY}). A smaller registry over its checks can still be made before that
     * class initialises (a compile-time constant such as its check names is inlined and initialises nothing); the
     * verifier's own {@link #of} is then refused, the verifier class fails to load ({@code ExceptionInInitializerError}),
     * and no report of it can be made in that JVM: the ordering fails safe, it does not fail open.
     */
    public static final class Registry {

        /** Each registered check, by the registry that owns it. */
        private static final Map<String, Registry> OWNERS = new HashMap<>();

        private final Map<String, List<String>> codes;
        private final Set<String> neverDeclarable;

        private Registry(Map<String, List<String>> codes, Set<String> neverDeclarable) {
            this.codes = codes;
            this.neverDeclarable = neverDeclarable;
        }

        /**
         * The registry of {@code codes}, with the problems of it no line may declare. The checks must be disjoint from
         * the mDoc gate's (a line has exactly one owner), every never-declarable entry must be a problem code of
         * {@code codes} (a misspelt entry cannot quietly protect nothing), and a check another registry already owns
         * must be owned by an equal one.
         */
        public static synchronized Registry of(Map<String, List<String>> codes, Set<String> neverDeclarable) {
            Objects.requireNonNull(codes, "codes");
            Objects.requireNonNull(neverDeclarable, "neverDeclarable (state it, even empty)");
            List<String> overlap = codes.keySet().stream().filter(MDOC_REGISTRY::containsKey).sorted().toList();
            if (!overlap.isEmpty()) {
                throw new IllegalArgumentException("the extra registry names the mDoc gate's checks " + overlap + ": a "
                        + ".gaps line must have exactly one owner, so another gate's checks are disjoint from these");
            }
            for (String key : neverDeclarable) {
                int colon = key.indexOf(':');
                List<String> registered = colon < 0 ? null : codes.get(key.substring(0, colon));
                if (registered == null || !isProblemCode(registered, key.substring(colon + 1))) {
                    throw new IllegalArgumentException("the never-declarable problem " + key + " is not a problem code of "
                            + "the extra registry " + List.copyOf(codes.keySet()));
                }
            }
            Map<String, List<String>> copy = new LinkedHashMap<>();
            codes.forEach((check, list) -> copy.put(check, List.copyOf(list)));
            Registry candidate = new Registry(Collections.unmodifiableMap(copy), Set.copyOf(neverDeclarable));
            Registry owner = null;
            for (String check : copy.keySet()) {
                Registry existing = OWNERS.get(check);
                if (existing != null && !existing.equals(candidate)) {
                    throw new IllegalArgumentException("the check " + check + " is already registered with the codes "
                            + existing.codes.get(check) + " and the never-declarable problems "
                            + new java.util.TreeSet<>(existing.neverDeclarable) + ": a registry cannot redefine another's "
                            + "checks or drop a never-declarable problem; use the verifier's own registry");
                }
                owner = existing == null ? owner : existing;
            }
            if (owner != null) {
                return owner;
            }
            copy.keySet().forEach(check -> OWNERS.put(check, candidate));
            return candidate;
        }

        /** The check-to-codes table. */
        public Map<String, List<String>> codes() {
            return codes;
        }

        /** The {@code check:code} problems no line may declare. */
        public Set<String> neverDeclarable() {
            return neverDeclarable;
        }

        @Override
        public boolean equals(Object other) {
            return other instanceof Registry registry && codes.equals(registry.codes)
                    && neverDeclarable.equals(registry.neverDeclarable);
        }

        @Override
        public int hashCode() {
            return Objects.hash(codes, neverDeclarable);
        }
    }

    private static final Pattern LINE = Pattern.compile("([A-Za-z0-9_.]+):(\\S+)\\s+#\\s*(\\S.*)");
    private static final Pattern CODE = Pattern.compile("([A-Za-z][A-Za-z0-9]*)(?::([A-Za-z0-9_.\\-/]+))?");
    private static final Pattern BARE = Pattern.compile("[A-Za-z0-9_.]+\\??(\\s+#.*)?");

    /** The mDoc gate's checks: the credential's and its status list's, which name disjoint checks. */
    private static final Map<String, List<String>> MDOC_REGISTRY = mdocRegistry();

    private final Map<String, Gap> gaps;
    /** The check-to-codes table this sidecar's lines are validated against, mDoc checks included. */
    private final Map<String, List<String>> registry;
    /** The {@code check:code} problems the registry's verifier reports but no line may ever declare. */
    private final Set<String> neverDeclarable;

    private AcceptedGaps(Map<String, Gap> gaps, Map<String, List<String>> registry, Set<String> neverDeclarable) {
        this.gaps = Collections.unmodifiableMap(gaps);
        this.registry = registry;
        this.neverDeclarable = neverDeclarable;
    }

    /** The mDoc gate's registries: the credential's checks and its status list's. */
    public static AcceptedGaps none() {
        return new AcceptedGaps(new LinkedHashMap<>(), MDOC_REGISTRY, Set.of());
    }

    /**
     * As {@link #none()}, with the {@code extra} registry a gate of another format declared: the SD-JWT VC verifier
     * brings its own this way (N-02a), its check names disjoint from the mDoc ones and its never-declarable problems
     * carried with its codes ({@link Registry}).
     */
    public static AcceptedGaps none(Registry extra) {
        Objects.requireNonNull(extra, "extra");
        Map<String, List<String>> merged = new LinkedHashMap<>(MDOC_REGISTRY);
        merged.putAll(extra.codes());
        return new AcceptedGaps(new LinkedHashMap<>(), Collections.unmodifiableMap(merged), extra.neverDeclarable());
    }

    private static Map<String, List<String>> mdocRegistry() {
        Map<String, List<String>> registry = new LinkedHashMap<>(IndependentMdocVerifier.PROBLEM_CODES);
        registry.putAll(IndependentStatusListVerifier.PROBLEM_CODES);
        return Collections.unmodifiableMap(registry);
    }

    /** This list plus the problem {@code check:code}. */
    public AcceptedGaps gap(String check, String code, String reason) {
        return with(check, code, reason);
    }

    /** This list plus every gap of {@code other}. */
    public AcceptedGaps plus(AcceptedGaps other) {
        AcceptedGaps result = this;
        for (Gap gap : other.gaps.values()) {
            result = result.with(gap.check(), gap.code(), gap.reason());
        }
        return result;
    }

    /** This list without the gaps of {@code check}, for a mutation that repairs what they accept. */
    public AcceptedGaps without(String check) {
        Map<String, Gap> copy = new LinkedHashMap<>(gaps);
        copy.values().removeIf(gap -> gap.check().equals(check));
        return new AcceptedGaps(copy, registry, neverDeclarable);
    }

    /** This list plus a gap held to this list's registry. */
    private AcceptedGaps with(String check, String code, String reason) {
        Gap gap = new Gap(check, code, reason, registry, neverDeclarable);
        Map<String, Gap> copy = new LinkedHashMap<>(gaps);
        if (copy.putIfAbsent(gap.key(), gap) != null) {
            throw new IllegalArgumentException("the gap " + gap.key() + " is declared twice");
        }
        return new AcceptedGaps(copy, registry, neverDeclarable);
    }

    private static String keyOf(String check, String code) {
        return check + ":" + code;
    }

    private static boolean isProblemCode(List<String> codes, String code) {
        Matcher matcher = code == null ? null : CODE.matcher(code);
        if (matcher == null || !matcher.matches()) {
            return false;
        }
        return matcher.group(2) == null ? codes.contains(code) : codes.contains(matcher.group(1) + ":*");
    }

    /** The gaps by {@code check:code}. */
    public Map<String, Gap> gaps() {
        return gaps;
    }

    /** Parses a {@code .gaps} sidecar; {@code source} names it in the error. */
    public static AcceptedGaps parse(String text, String source) {
        return read(text, source, none());
    }

    /**
     * As {@link #parse(String, String)}, with the {@code extra} registry of a verifier of another format, whose lines
     * this sidecar may also carry; a line naming one of its never-declarable problems is refused ({@link #none(Registry)}).
     */
    public static AcceptedGaps parse(String text, String source, Registry extra) {
        return read(text, source, none(extra));
    }

    private static AcceptedGaps read(String text, String source, AcceptedGaps empty) {
        AcceptedGaps parsed = empty;
        String[] lines = text.split("\\R", -1);
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i].strip();
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            String where = source + " line " + (i + 1);
            if (BARE.matcher(line).matches()) {
                throw new IllegalArgumentException(where + " names a whole check (" + line + "): a gap names one problem "
                        + "code, \"<check>:<code> # <reason>\", and the optional marker '?' is gone");
            }
            Matcher matcher = LINE.matcher(line);
            if (!matcher.matches()) {
                throw new IllegalArgumentException(where + " is not \"<check>:<code> # <reason>\": " + line);
            }
            try {
                parsed = parsed.with(matcher.group(1), matcher.group(2), matcher.group(3).strip());
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException(where + ": " + e.getMessage(), e);
            }
        }
        return parsed;
    }

    /** The sidecar text, with a header that says what the file is for. */
    public String format(String sample) {
        StringBuilder out = new StringBuilder()
                .append("# Accepted gaps of the mDoc sample ").append(sample).append(" (docs/design/20-mdl-issuer.md M-01).\n")
                .append("# One problem per line, \"<check>:<code> # <reason>\" (IndependentMdocVerifier and\n")
                .append("# IndependentStatusListVerifier PROBLEM_CODES: the credential and its status list share this file).\n")
                .append("# certify-conformance-mdoc fails on a reported problem not listed here and on a listed one no longer reported.\n");
        gaps.values().forEach(gap -> out.append(gap.line()).append('\n'));
        return out.toString();
    }

    /**
     * Holds {@code report} to exactly these gaps: every problem a failed check reports must be a declared code of that
     * check, every declared code must still be reported, and no check may be skipped (a gap covers a problem that was
     * found, never a check that did not run).
     *
     * @throws AssertionError naming every difference as {@code check:code}, plus the whole report
     */
    public void assertMatches(VerificationReport report, String sample) {
        List<String> problems = new ArrayList<>();
        for (VerificationReport.Check check : report.checks()) {
            List<Gap> declared = gaps.values().stream().filter(gap -> gap.check().equals(check.name())).toList();
            if (check.skipped()) {
                problems.add("not verified: " + check + " was skipped, and a gap cannot cover a check that did not run");
                continue;
            }
            for (VerificationReport.Problem problem : check.problems()) {
                if (!gaps.containsKey(check.name() + ":" + problem.code())) {
                    problems.add("not an accepted gap of " + sample + ": " + check.name() + ":" + problem.code()
                            + " " + problem.message());
                }
            }
            for (Gap gap : declared) {
                if (!check.codes().contains(gap.code())) {
                    problems.add("gap no longer present, remove " + gap.key() + " from " + sample + ".gaps: "
                            + (check.passed() ? check.name() + " passes now" : check.name() + " reports " + check.codes())
                            + " (declared: " + gap.reason() + ")");
                }
            }
        }
        for (Gap gap : gaps.values()) {
            if (report.checks().stream().noneMatch(check -> check.name().equals(gap.check()))) {
                problems.add(sample + ".gaps lists " + gap.key() + ", but the report has no check " + gap.check());
            }
        }
        if (!problems.isEmpty()) {
            throw new AssertionError(sample + " does not match its declared gaps:" + System.lineSeparator() + "  "
                    + String.join(System.lineSeparator() + "  ", problems) + System.lineSeparator() + report);
        }
    }
}
