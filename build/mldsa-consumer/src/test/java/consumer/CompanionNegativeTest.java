// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.
package com.microsoft.aad.msal4j.validation;

import com.microsoft.aad.msal4j.*;
import java.io.*;
import java.security.*;
import java.security.cert.X509Certificate;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.jcajce.interfaces.MLDSAPrivateKey;
import static com.microsoft.aad.msal4j.validation.MlDsaFixtures.*;
import static org.junit.jupiter.api.Assertions.*;

class CompanionNegativeTest {
    @Test
    void brokenConfiguredServiceDoesNotSilentlySelectCompanion() throws Exception {
        KeyPair pair = KeyPairGenerator.getInstance(ALGORITHMS[0], INDEPENDENT).generateKeyPair();
        X509Certificate leaf = certificate(pair, KeyPairGenerator.getInstance("RSA").generateKeyPair(), "SHA256withRSA");
        Provider broken = new Provider("MSAL-test-broken-provider", 1, "disposable test service") {};
        broken.put("Signature." + ALGORITHMS[0], "no.such.SignatureImplementation");
        assertTrue(Security.addProvider(broken) > 0);
        try {
            IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                    () -> ClientCredentialFactory.createFromCertificate(pair.getPrivate(), leaf));
            assertTrue(error.getCause() instanceof NoSuchAlgorithmException);
        } finally {
            Security.removeProvider(broken.getName());
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"})
    void rfc9881PfxEncodings(String algorithm) throws Exception {
        KeyPair pair = KeyPairGenerator.getInstance(algorithm, INDEPENDENT).generateKeyPair();
        KeyPair issuer = KeyPairGenerator.getInstance("RSA").generateKeyPair();
        X509Certificate leaf = certificate(pair, issuer, "SHA256withRSA");
        MLDSAPrivateKey generated = (MLDSAPrivateKey) pair.getPrivate();
        String pwd = UUID.randomUUID().toString();
        Set<Integer> forms = new HashSet<>();
        for (PrivateKey key : Arrays.asList(generated, generated.getPrivateKey(true), generated.getPrivateKey(false))) {
            byte[] pkcs8 = key.getEncoded();
            byte[] inner = PrivateKeyInfo.getInstance(pkcs8).getPrivateKey().getOctets();
            forms.add(inner[0] & 255);
            Arrays.fill(pkcs8, (byte)0);
            Arrays.fill(inner, (byte)0);
            byte[] encoded = MlDsaPublicApiTest.pfx(key, new X509Certificate[]{leaf}, pwd.toCharArray());
            try {
                IClientCertificate credential = ClientCredentialFactory.createFromCertificate(new ByteArrayInputStream(encoded), pwd);
                app(credential, false, request -> {
                    com.nimbusds.jwt.SignedJWT jwt = outgoing(request);
                    Signature verifier = independentVerifier(algorithm, leaf);
                    verifier.update(jwt.getSigningInput());
                    assertTrue(verifier.verify(jwt.getSignature().decode()));
                    return success(1);
                }).acquireToken(ClientCredentialParameters.builder(Collections.singleton("scope")).build()).get();
            } finally {
                Arrays.fill(encoded, (byte)0);
            }
        }
        assertEquals(new HashSet<>(Arrays.asList(0x80, 0x04, 0x30)), forms);
    }

    @Test
    void protectedPfxAndOpaqueHandlesFailClosed() throws Exception {
        Provider[] before = Security.getProviders();
        KeyPair issuer = KeyPairGenerator.getInstance("RSA").generateKeyPair();
        KeyPair pair = KeyPairGenerator.getInstance(ALGORITHMS[0], INDEPENDENT).generateKeyPair();
        X509Certificate leaf = certificate(pair, issuer, "SHA256withRSA");
        String pwd = UUID.randomUUID().toString();
        byte[] pfx = MlDsaPublicApiTest.pfx(pair.getPrivate(), new X509Certificate[]{leaf}, pwd.toCharArray());
        try {
            assertThrows(IOException.class, () -> ClientCredentialFactory.createFromCertificate(
                    new ByteArrayInputStream(pfx), UUID.randomUUID().toString()));
            assertThrows(IOException.class, () -> ClientCredentialFactory.createFromCertificate(
                    new ByteArrayInputStream(Arrays.copyOf(pfx, 10)), pwd));
            byte[] empty = MlDsaPublicApiTest.pfx(null, null, pwd.toCharArray());
            assertThrows(IllegalArgumentException.class, () -> ClientCredentialFactory.createFromCertificate(
                    new ByteArrayInputStream(empty), pwd));
            PrivateKey handle = new PrivateKey() {
                public String getAlgorithm() { return ALGORITHMS[0]; }
                public String getFormat() { throw new AssertionError("Probed opaque key format"); }
                public byte[] getEncoded() { throw new AssertionError("Exported opaque key"); }
            };
            IllegalArgumentException invalid = assertThrows(IllegalArgumentException.class,
                    () -> ClientCredentialFactory.createFromCertificate(handle, leaf));
            assertTrue(invalid.getCause() instanceof InvalidKeyException);
            IClientCertificate credential = ClientCredentialFactory.createFromCertificate(new ByteArrayInputStream(pfx), pwd);
            java.util.concurrent.atomic.AtomicInteger posts = new java.util.concurrent.atomic.AtomicInteger();
            ConfidentialClientApplication app = app(credential, false, request -> success(posts.incrementAndGet()));
            ClientCredentialParameters forcePost = ClientCredentialParameters.builder(Collections.singleton("scope"))
                    .skipCache(true).build();
            assertEquals("test-1", app.acquireToken(forcePost).get().accessToken());
            assertEquals(1, posts.getAndSet(0));
            credential.privateKey().destroy(); // Lose key access after a successful grant; the cache cannot hide it.
            java.util.concurrent.ExecutionException denied = assertThrows(java.util.concurrent.ExecutionException.class,
                    () -> app.acquireToken(forcePost).get());
            assertTrue(denied.getCause() instanceof MsalClientException);
            assertEquals(0, posts.get());
            assertArrayEquals(before, Security.getProviders());
        } finally {
            Arrays.fill(pfx, (byte)0);
        }
    }
}
