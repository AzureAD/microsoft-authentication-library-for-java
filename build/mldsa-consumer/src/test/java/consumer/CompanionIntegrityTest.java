// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.
package com.microsoft.aad.msal4j.validation;

import com.microsoft.aad.msal4j.ClientCredentialFactory;
import java.io.IOException;
import java.nio.file.*;
import java.security.*;
import java.security.cert.X509Certificate;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
import static com.microsoft.aad.msal4j.validation.MlDsaFixtures.*;

/** Separate consumer JVM with a damaged copy of the real JAR, never the build checkout. */
class CompanionIntegrityTest {
    @Test
    void damagedResourceIsRejectedBeforeNativeLoad() throws Exception {
        String alg = ALGORITHMS[0];
        assertNull(Security.getProviders("Signature." + alg));
        KeyPair pair = KeyPairGenerator.getInstance(alg, INDEPENDENT).generateKeyPair();
        X509Certificate leaf = certificate(pair, KeyPairGenerator.getInstance("RSA").generateKeyPair(), "SHA256withRSA");
        Class<?> entry = Class.forName("com.microsoft.msal.symcrypt.CompanionV1", false, getClass().getClassLoader());
        assertTrue(Files.isSameFile(Paths.get(System.getProperty("damaged.jar")),
                Paths.get(entry.getProtectionDomain().getCodeSource().getLocation().toURI())));
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> ClientCredentialFactory.createFromCertificate(pair.getPrivate(), leaf));
        Throwable root = error;
        while (root.getCause() != null) root = root.getCause();
        assertTrue(root instanceof IOException);
        String module = System.getProperty("os.name").startsWith("Windows") ? "symcrypt.dll" : "libsymcrypt.so.103.13.0";
        assertEquals("missing".equals(System.getProperty("module.damage")) ?
                "Missing packaged SymCrypt " + module : "Invalid packaged SymCrypt digest", root.getMessage());
    }
}
