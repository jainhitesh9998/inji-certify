package io.mosip.certify.as;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The mDL demo's credential configuration as the seed posts it. F-21 (decision log 2026-11-13) removed exactly one
 * member, {@code status}, because the only list the stack could write then was a {@code statuslist+jwt} signed by
 * keymanager's EC key, which does not chain to the IACA (gap G23). <strong>M-11 restored it</strong> (2026-12-07,
 * {@code 4945a4f7}): the MSO points at the CWT Token Status List signed by the mDL's own Document Signer.
 *
 * <p>The comparison is exact, not member by member: {@code mdl-configuration-with-status.json} is the committed file as
 * it was at {@code 9cac1116}, before F-21, and the live file must be that text again, {@link #STATUS_BLOCK} included. A
 * change to any other byte (a claim, a signing algorithm, the template placeholder) fails here.
 */
class MdlDemoConfigurationTest {

    /** The member F-21 removed, byte for byte: what the runbooks put back, and where (before {@code "display"}). */
    static final String STATUS_BLOCK = "  \"status\": {\n"
            + "    \"mechanism\": \"TokenStatusList\",\n"
            + "    \"purposes\": [\"revocation\"]\n"
            + "  },\n";

    /** {@code config/mdl/mdl-configuration.json} at {@code 9cac1116}, before the status block was removed. */
    private static final Path WITH_STATUS = Path.of("src/test/resources/mdl/mdl-configuration-with-status.json");

    private static String configuration() throws Exception {
        Path path = ComposeProperties.CONFIG.resolve("mdl").resolve("mdl-configuration.json");
        assertTrue(Files.isRegularFile(path), "the mDL configuration must be committed at " + path);
        return Files.readString(path);
    }

    private static String withStatus() throws Exception {
        Path path = WITH_STATUS;
        if (!Files.isRegularFile(path)) {
            path = Path.of("certify-service").resolve(path);
        }
        return Files.readString(path, StandardCharsets.UTF_8);
    }

    /**
     * The committed file is the pre-F-21 configuration with its {@code status} member back in place, byte for byte
     * (M-11 section 7.A step 4, then {@code MDL_SEED_UPDATE=true} so {@code mdl-seed} replaces the stored configuration).
     */
    @Test
    void theConfigurationIsTheDemoMdlWithItsStatusEntryRestored() throws Exception {
        String withStatus = withStatus();
        assertTrue(withStatus.contains(STATUS_BLOCK), "the recording must contain the block the runbooks restore");
        assertEquals(withStatus, configuration(),
                "the demo configuration is the pre-F-21 file with the status block restored, byte for byte");
        assertTrue(configuration().contains(STATUS_BLOCK), "the status member is back, before \"display\"");
    }

    /** The block the README documents is the block the configuration carries: the two cannot drift apart. */
    @Test
    void theRunbooksRestoreBlockIsTheMemberThisConfigurationDropped() throws Exception {
        String readme = Files.readString(ComposeProperties.CONFIG.resolve("mdl").resolve("README.md"));
        int start = readme.indexOf("```json");
        assertTrue(start >= 0, "config/mdl/README.md must carry the restore block in a ```json fence");
        String documented = readme.substring(readme.indexOf('\n', start) + 1, readme.indexOf("```", start + 7));
        assertEquals(STATUS_BLOCK.strip(), documented.strip(),
                "the README's restore block is exactly the member the configuration carries");
    }
}
