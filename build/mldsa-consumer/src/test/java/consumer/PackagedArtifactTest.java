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
        assertTrue(Files.isRegularFile(source) && source.toString().endsWith(".jar"));
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(source));
        StringBuilder hex = new StringBuilder();
        for (byte b : digest) hex.append(String.format("%02x", b));
        assertEquals(System.getProperty("sdk.sha256"), hex.toString());
    }
}
