// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

package consumer;

import com.microsoft.aad.msal4j.ConfidentialClientApplication;
import org.junit.jupiter.api.Test;

import java.nio.file.*;
import java.security.MessageDigest;

import static org.junit.jupiter.api.Assertions.*;

class PackagedArtifactTest {
    @Test
    void loadsReviewedJarNotCheckoutClasses() throws Exception {
        Path source = Paths.get(ConfidentialClientApplication.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        check(source, "sdk.sha256");
        if (System.getProperty("companion.sha256") != null) {
            Class<?> companion = Class.forName("com.microsoft.msal.symcrypt.CompanionV1", false, getClass().getClassLoader());
            check(Paths.get(companion.getProtectionDomain().getCodeSource().getLocation().toURI()), "companion.sha256");
        } else {
            assertThrows(ClassNotFoundException.class, () -> Class.forName("com.microsoft.msal.symcrypt.CompanionV1"));
        }
    }

    private static void check(Path source, String property) throws Exception {
        assertTrue(Files.isRegularFile(source) && source.toString().endsWith(".jar"));
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(source));
        StringBuilder hex = new StringBuilder();
        for (byte b : digest) hex.append(String.format("%02x", b));
        assertEquals(System.getProperty(property), hex.toString());
    }
}
