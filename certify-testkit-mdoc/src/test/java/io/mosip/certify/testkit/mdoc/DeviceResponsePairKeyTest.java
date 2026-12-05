/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
package io.mosip.certify.testkit.mdoc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import java.util.Set;

import org.junit.jupiter.api.Test;

/**
 * The disclosed-set comparison keys one {@code (namespace, element)} pair by a string no other pair can spell (P5-03b
 * GPT review, minor): with {@code namespace + "/" + element}, a response disclosing {@code ("a", "b/c")} matched an
 * expectation of {@code ("a/b", "c")}.
 */
class DeviceResponsePairKeyTest {

    @Test
    void pairsThatOnceCollideOnASlashAreDistinct() {
        assertNotEquals(IndependentDeviceResponseVerifier.pairKey("a/b", "c"),
                IndependentDeviceResponseVerifier.pairKey("a", "b/c"));
        assertNotEquals(Set.of(IndependentDeviceResponseVerifier.pairKey("a/b", "c")),
                Set.of(IndependentDeviceResponseVerifier.pairKey("a", "b/c")));
    }

    @Test
    void quotesAndCommasCannotForgeAnotherPair() {
        // ("a\",\"b", "c") must not read as the pair ("a", "b\",\"c") or any other split
        assertNotEquals(IndependentDeviceResponseVerifier.pairKey("a\",\"b", "c"),
                IndependentDeviceResponseVerifier.pairKey("a", "b\",\"c"));
        assertNotEquals(IndependentDeviceResponseVerifier.pairKey("a\\", "b"),
                IndependentDeviceResponseVerifier.pairKey("a", "\\b"));
    }

    @Test
    void theKeyIsTheJsonArrayTheProbeWrites() {
        // the Node probe keys pairs with JSON.stringify([namespace, identifier]); the two must agree byte for byte
        assertEquals("[\"org.iso.18013.5.1\",\"family_name\"]",
                IndependentDeviceResponseVerifier.pairKey("org.iso.18013.5.1", "family_name"));
        assertEquals("[\"q\\\"\\\\\",\"\\u0001\"]", IndependentDeviceResponseVerifier.pairKey("q\"\\", "\u0001"));
    }
}
