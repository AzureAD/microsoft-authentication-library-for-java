// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

package com.microsoft.aad.msal4j;

import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.net.URLDecoder;
import java.util.Base64;
import java.util.Collections;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

class EcCertificateLiveTest {
    @Test
    void registeredP256CertificateAuthenticatesAndCaches() throws Exception {
        String[] names = {"MSAL_EC_TENANT_ID", "MSAL_EC_CLIENT_ID", "MSAL_EC_PFX_BASE64",
                "MSAL_EC_PFX_PASSWORD", "MSAL_EC_SCOPE"};
        int configured = 0;
        for (String name : names) {
            if (System.getenv(name) != null && !System.getenv(name).isEmpty()) configured++;
        }
        assumeTrue(configured != 0, "Live EC credentials not configured");
        assertEquals(names.length, configured, "Partial live EC configuration");

        IClientCertificate credential = ClientCredentialFactory.createFromCertificate(
                new ByteArrayInputStream(Base64.getDecoder().decode(System.getenv("MSAL_EC_PFX_BASE64"))),
                System.getenv("MSAL_EC_PFX_PASSWORD"));
        AtomicInteger assertions = new AtomicInteger();
        IHttpClient transport = new IHttpClient() {
            private final DefaultHttpClient delegate = new DefaultHttpClient(null, null, 10000, 20000);

            @Override
            public IHttpResponse send(HttpRequest request) throws Exception {
                if (request.body() != null) {
                    for (String part : request.body().split("&")) {
                        if (part.startsWith("client_assertion=")) {
                            SignedJWT jwt = SignedJWT.parse(URLDecoder.decode(part.substring(17), "UTF-8"));
                            assertEquals("ES256", jwt.getHeader().getAlgorithm().getName());
                            assertEquals(64, jwt.getSignature().decode().length);
                            assertTrue(jwt.getHeader().toJSONObject().containsKey("x5t#S256"));
                            assertions.incrementAndGet();
                        }
                    }
                }
                return delegate.send(request);
            }
        };
        ConfidentialClientApplication app = ConfidentialClientApplication.builder(
                        System.getenv("MSAL_EC_CLIENT_ID"), credential)
                .authority("https://login.microsoftonline.com/" + System.getenv("MSAL_EC_TENANT_ID"))
                .httpClient(transport).build();
        ClientCredentialParameters parameters = ClientCredentialParameters.builder(
                Collections.singleton(System.getenv("MSAL_EC_SCOPE"))).build();
        IAuthenticationResult first = app.acquireToken(parameters).get();
        assertNotNull(first.accessToken());
        assertFalse(first.accessToken().isEmpty());
        assertEquals(first.accessToken(), app.acquireToken(parameters).get().accessToken());
        assertEquals(1, assertions.get());
    }
}
