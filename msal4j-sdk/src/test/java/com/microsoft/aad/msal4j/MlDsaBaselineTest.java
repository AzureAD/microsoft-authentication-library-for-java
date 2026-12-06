// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

package com.microsoft.aad.msal4j;

import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.Security;
import java.security.cert.X509Certificate;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

class MlDsaBaselineTest {
    @Test
    void incapableRuntimeRejectsMlDsaInsteadOfSelectingRsa() throws Exception {
        String alg = "ML-DSA-44";
        assumeTrue(Security.getProviders("Signature." + alg) == null, "Requires an incapable JCA configuration");
        KeyPair issuer = KeyPairGenerator.getInstance("RSA").generateKeyPair();
        // Generate the disposable key without installing this test provider.
        KeyPair subject = KeyPairGenerator.getInstance(alg, MlDsaCertificateTest.INDEPENDENT).generateKeyPair();
        X509Certificate leaf = MlDsaCertificateTest.certificate(subject, issuer, "SHA256withRSA");
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> ClientCredentialFactory.createFromCertificate(subject.getPrivate(), leaf));
        assertTrue(error.getCause() instanceof NoSuchAlgorithmException);
        assertTrue(error.getMessage().contains(alg));
    }
}
