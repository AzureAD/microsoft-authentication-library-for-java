// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

package com.microsoft.aad.msal4j;

import com.nimbusds.jwt.SignedJWT;
import com.microsoft.aad.msal4j.validation.MlDsaFixtures;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.Collections;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/** Explicit -Dtest selector only; never bind registered credentials to PR jobs. */
class MlDsaRegisteredCredential {
    private static String required(String suffix) {
        String value = System.getenv("MSAL_MLDSA_" + suffix);
        if (value == null || value.isEmpty()) throw new IllegalStateException("Missing MSAL_MLDSA_" + suffix);
        return value;
    }

    @Test
    void realTokenEndpoint() throws Exception {
        assertTrue(Boolean.getBoolean("msal.trustedLive"), "Requires explicit trusted live invocation");
        String algorithm = required("ALGORITHM");
        assertTrue(algorithm.matches("ML-DSA-(44|65|87)"), "Unknown expected algorithm");
        String client = UUID.fromString(required("CLIENT_ID")).toString();
        String tenant = UUID.fromString(required("TENANT_ID")).toString();
        String scope = required("SCOPE");
        String authority = "https://login.microsoftonline.com/" + tenant;
        String path = System.getenv("MSAL_MLDSA_PFX_PATH");
        AtomicReference<String> phase = new AtomicReference<>("Certificate loading");
        try {
            KeyStore store;
            String alias;
            char[] password = null;
            if (path == null) {
                store = KeyStore.getInstance("Windows-MY");
                store.load(null, null);
                alias = required("STORE_ALIAS");
            } else {
                store = KeyStore.getInstance("PKCS12");
                String secret = System.getenv("MSAL_MLDSA_PFX_PASSWORD");
                password = secret == null ? new char[0] : secret.toCharArray();
                try (InputStream input = Files.newInputStream(Paths.get(path))) {
                    store.load(input, password);
                }
                alias = ClientCertificate.getPrivateKeyAlias(store);
            }
            X509Certificate leaf = (X509Certificate) store.getCertificate(alias);
            assertNotNull(leaf, "Certificate missing");
            System.out.println("Certificate loading: PASS");
            phase.set("Private-key access");
            PrivateKey key = (PrivateKey) store.getKey(alias, password);
            assertNotNull(key, "Private key missing");
            System.out.println("Private-key access: PASS");
            phase.set("Native signing");
            IClientCertificate credential = ClientCredentialFactory.createFromCertificate(key, leaf);
            AtomicInteger posts = new AtomicInteger();
            DefaultHttpClient delegate = new DefaultHttpClient(null, null, 10000, 20000);
            String thumbprint = Base64.getUrlEncoder().withoutPadding().encodeToString(
                    MessageDigest.getInstance("SHA-256").digest(leaf.getEncoded()));
            ConfidentialClientApplication app = ConfidentialClientApplication.builder(client, credential)
                    .authority(authority).instanceDiscovery(false).validateAuthority(false).httpClient(request -> {
                        assertTrue(request.httpMethod() == HttpMethod.POST && request.url().toString().equals(
                                authority + "/oauth2/v2.0/token"), "Unexpected outbound request");
                        SignedJWT jwt = MlDsaFixtures.outgoing(request);
                        assertTrue(algorithm.equals(jwt.getHeader().getAlgorithm().getName()), "Wrong registered algorithm");
                        System.out.println("Native signing: PASS (" + algorithm + ")");
                        phase.set("Independent signature verification");
                        assertTrue(thumbprint.equals(jwt.getHeader().toJSONObject().get("x5t#S256")), "Incorrect thumbprint");
                        Signature verifier = MlDsaFixtures.independentVerifier(algorithm, leaf);
                        verifier.update(jwt.getSigningInput());
                        assertTrue(verifier.verify(jwt.getSignature().decode()), "Invalid signature");
                        System.out.println("Independent signature verification: PASS");
                        phase.set("ESTS token acquisition");
                        posts.incrementAndGet();
                        return delegate.send(request);
                    }).build();
            ClientCredentialParameters parameters = ClientCredentialParameters.builder(Collections.singleton(scope)).build();
            IAuthenticationResult result = app.acquireToken(parameters).get(60, TimeUnit.SECONDS);
            assertTrue(result.accessToken() != null && !result.accessToken().isEmpty(), "Missing access token");
            assertEquals(1, posts.get());
            System.out.println("ESTS token acquisition: PASS");
            phase.set("Cache reuse");
            app.acquireToken(parameters).get(60, TimeUnit.SECONDS);
            assertEquals(1, posts.get(), "Second call should use the isolated cache");
        } catch (Exception e) {
            // Provider and service exceptions can contain identifiers or response bodies.
            throw new AssertionError(phase.get() + " failed (" + e.getClass().getSimpleName() + ")");
        }
    }
}
