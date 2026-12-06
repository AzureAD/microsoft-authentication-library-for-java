// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

package com.microsoft.aad.msal4j.validation;

import com.microsoft.aad.msal4j.*;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static com.microsoft.aad.msal4j.validation.MlDsaFixtures.*;

class MlDsaBaselineTest {
    @ParameterizedTest
    @ValueSource(strings = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"})
    void incapableRuntimeRejectsMlDsaInsteadOfSelectingRsa(String alg) throws Exception {
        if (Boolean.getBoolean("msal.requireIncapable")) assertNull(Security.getProviders("Signature." + alg));
        assumeTrue(Security.getProviders("Signature." + alg) == null, "Requires an incapable JCA configuration");
        KeyPair issuer = KeyPairGenerator.getInstance("RSA").generateKeyPair();
        // Generate the disposable key without installing this test provider.
        KeyPair subject = KeyPairGenerator.getInstance(alg, INDEPENDENT).generateKeyPair();
        X509Certificate leaf = certificate(subject, issuer, "SHA256withRSA");
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> ClientCredentialFactory.createFromCertificate(subject.getPrivate(), leaf));
        assertTrue(error.getCause() instanceof NoSuchAlgorithmException);
        assertTrue(error.getMessage().contains(alg));
    }

    @ParameterizedTest
    @ValueSource(strings = {"RSA", "secp256r1", "secp384r1", "secp521r1"})
    void classicalKeysRemainUsable(String name) throws Exception {
        boolean rsa = "RSA".equals(name);
        KeyPairGenerator generator = KeyPairGenerator.getInstance(rsa ? "RSA" : "EC");
        if (rsa) generator.initialize(2048); else generator.initialize(new ECGenParameterSpec(name));
        KeyPair subject = generator.generateKeyPair();
        X509Certificate leaf = certificate(subject, subject, rsa ? "SHA256withRSA" : "SHA256withECDSA");
        String alg = rsa ? "RS256" : name.equals("secp256r1") ? "ES256" : name.equals("secp384r1") ? "ES384" : "ES512";
        IClientCertificate credential = ClientCredentialFactory.createFromCertificate(subject.getPrivate(), leaf);
        assertEquals("test-1", app(credential, false, request -> {
            SignedJWT jwt = outgoing(request);
            assertEquals(alg, jwt.getHeader().getAlgorithm().getName());
            assertTrue(rsa ? jwt.verify(new RSASSAVerifier((RSAPublicKey) leaf.getPublicKey())) :
                    jwt.verify(new ECDSAVerifier((ECPublicKey) leaf.getPublicKey())));
            return success(1);
        }).acquireToken(ClientCredentialParameters.builder(Collections.singleton("scope")).build()).get().accessToken());
    }
}
