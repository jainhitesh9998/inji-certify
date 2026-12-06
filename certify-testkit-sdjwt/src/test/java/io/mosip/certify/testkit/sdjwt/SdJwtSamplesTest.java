/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
package io.mosip.certify.testkit.sdjwt;

import org.json.JSONObject;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Reading a sample back: the bytes as written, the holder's presentation, the clock, and no holder secret on disk. */
class SdJwtSamplesTest {

    @TempDir
    Path directory;

    @Test
    void aSampleIsReadBackWithItsPresentationAndClock() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        Instant clock = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        String credential = fixture.credential();
        IndependentSdJwtVerifier.KeyBinding presentation = fixture.present(credential, clock);
        Path sdjwt = write("Producer-oid4vci", credential + "\n", fixture.holder.toPublicJWK().toJSONString(), clock);
        Files.writeString(directory.resolve("Producer-oid4vci" + SdJwtSamples.KB_SDJWT), presentation.presentation());
        Files.writeString(directory.resolve("Producer-oid4vci" + SdJwtSamples.KB_JSON), new JSONObject()
                .put("nonce", presentation.nonce()).put("aud", presentation.audience()).toString());

        SdJwtSamples.Sample sample = SdJwtSamples.read(sdjwt);
        assertEquals(credential + "\n", sample.compact(), "the bytes as written: whitespace is the verifier's to report");
        assertEquals(clock, sample.clock());
        assertEquals(presentation, sample.keyBinding().orElseThrow());
        assertTrue(SdJwtSamples.isSample(sdjwt));
        Path kb = directory.resolve("Producer-oid4vci" + SdJwtSamples.KB_SDJWT);
        assertTrue(!SdJwtSamples.isSample(kb), "the presentation ends in .sdjwt but is not a sample of its own");
        assertThrows(IllegalArgumentException.class, () -> SdJwtSamples.read(kb));
        assertEquals(List.of("Producer-oid4vci.sdjwt", "Producer-oid4vci.holder.jwk", "Producer-oid4vci.kb.sdjwt",
                "Producer-oid4vci.kb.json", "Producer-oid4vci.clock", "Producer-oid4vci.typ", "Producer-oid4vci.gaps"),
                SdJwtSamples.files(sdjwt).stream().map(path -> path.getFileName().toString()).toList());
    }

    @Test
    void aSampleWithoutAPresentationIsReadAndTheVerifierSaysSo() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        Instant clock = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        SdJwtSamples.Sample sample = SdJwtSamples.read(write("Producer-plain", fixture.credential(),
                fixture.holder.toPublicJWK().toJSONString(), clock));
        assertTrue(sample.keyBinding().isEmpty());
        assertEquals(List.of("noPresentation"), new IndependentSdJwtVerifier().verify(sample.compact(), sample.holder(),
                java.util.Optional.of(fixture.ca), sample.keyBinding(), sample.clock(), Options.strict())
                .check(IndependentSdJwtVerifier.CHECK_KB).codes());
    }

    /** Invariant I3: a sample whose holder JWK carries the private key is refused, not read. */
    @Test
    void aPrivateHolderJwkIsRefused() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        Path sdjwt = write("Producer-leaky", fixture.credential(), fixture.holder.toJSONString(), Instant.now());
        IllegalStateException refused = assertThrows(IllegalStateException.class, () -> SdJwtSamples.read(sdjwt));
        assertTrue(refused.getMessage().contains("I3"), refused.getMessage());
    }

    @Test
    void theClockAndThePresentationsExpectationsAreRequired() throws Exception {
        SdJwtFixture fixture = new SdJwtFixture();
        Path noClock = write("Producer-noclock", fixture.credential(), fixture.holder.toPublicJWK().toJSONString(),
                Instant.now());
        Files.delete(directory.resolve("Producer-noclock" + SdJwtSamples.CLOCK));
        assertThrows(IllegalStateException.class, () -> SdJwtSamples.read(noClock));
        Path noExpectations = write("Producer-nokbjson", fixture.credential(),
                fixture.holder.toPublicJWK().toJSONString(), Instant.now());
        Files.writeString(directory.resolve("Producer-nokbjson" + SdJwtSamples.KB_SDJWT),
                fixture.present(fixture.credential(), Instant.now()).presentation());
        assertThrows(IllegalStateException.class, () -> SdJwtSamples.read(noExpectations),
                "a presentation without the nonce and aud it answers cannot be checked");
    }

    private Path write(String name, String compact, String holderJwk, Instant clock) throws Exception {
        Path sdjwt = directory.resolve(name + SdJwtSamples.SDJWT);
        Files.writeString(sdjwt, compact);
        Files.writeString(directory.resolve(name + SdJwtSamples.HOLDER_JWK), holderJwk);
        Files.writeString(directory.resolve(name + SdJwtSamples.CLOCK), clock + "\n");
        Files.writeString(directory.resolve(name + SdJwtSamples.TYP), Options.TYP_DC_SD_JWT);
        Files.writeString(directory.resolve(name + SdJwtSamples.GAPS), "# none\n");
        return sdjwt;
    }
}
