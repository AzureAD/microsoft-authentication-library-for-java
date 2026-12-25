// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

package com.microsoft.aad.msal4j.validation;

import com.microsoft.aad.msal4j.*;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.URI;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.net.URLDecoder;
import java.security.*;
import java.security.cert.X509Certificate;
import java.util.*;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

import static com.microsoft.aad.msal4j.validation.MlDsaFixtures.*;
import static org.junit.jupiter.api.Assertions.*;

class MlDsaPublicApiTest {
    private static final Set<String> SCOPES = Collections.singleton("resource/.default");
    private static final String OBO = "urn:ietf:params:oauth:grant-type:jwt-bearer";
    private static final boolean COMPANION = Boolean.getBoolean("msal.requireCompanion");

    private static KeyPairGenerator generator(String algorithm) throws Exception {
        if (COMPANION) {
            assertNull(Security.getProviders("Signature." + algorithm));
            assertNull(Security.getProviders("Signature.ML-DSA"));
            return KeyPairGenerator.getInstance(algorithm, INDEPENDENT);
        }
        requireCapableRuntime();
        return KeyPairGenerator.getInstance(algorithm);
    }

    static byte[] pfx(PrivateKey key, X509Certificate[] chain, char[] protection) throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(null, protection);
        if (key != null) store.setKeyEntry("client", key, protection, chain);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        store.store(out, protection);
        return out.toByteArray();
    }

    static Stream<Arguments> grants() {
        return Arrays.stream(ALGORITHMS).flatMap(alg -> Stream.of("client_credentials", "authorization_code",
                "refresh_token", OBO).flatMap(grant -> Stream.of(true, false).map(chain -> Arguments.of(alg, grant, chain))));
    }

    @ParameterizedTest
    @MethodSource("grants")
    void resolvedTokenEndpointReceivesFreshVerifiedAssertion(String algorithm, String grant, boolean chain) throws Exception {
        KeyPair pair = generator(algorithm).generateKeyPair();
        KeyPair issuer = KeyPairGenerator.getInstance("RSA").generateKeyPair();
        X509Certificate leaf = certificate(pair, issuer, "SHA256withRSA");
        X509Certificate ca = certificate(issuer, issuer, "SHA256withRSA");
        IClientCertificate credential;
        if (COMPANION) {
            String protection = UUID.randomUUID().toString();
            byte[] pkcs12 = pfx(pair.getPrivate(), new X509Certificate[]{leaf, ca}, protection.toCharArray());
            try {
                credential = ClientCredentialFactory.createFromCertificate(new ByteArrayInputStream(pkcs12), protection);
            } finally {
                Arrays.fill(pkcs12, (byte)0);
            }
        } else {
            credential = ClientCredentialFactory.createFromCertificateChain(pair.getPrivate(), Arrays.asList(leaf, ca));
        }
        Set<String> ids = new HashSet<>();
        ConfidentialClientApplication app = app(credential, chain, request -> {
            assertEquals(HttpMethod.POST, request.httpMethod());
            assertEquals("https://login.microsoftonline.com/other/oauth2/v2.0/token", request.url().toString());
            Map<String, String> fields = new HashMap<>();
            for (String part : request.body().split("&")) {
                String[] field = part.split("=", 2);
                fields.put(field[0], URLDecoder.decode(field[1], "UTF-8"));
            }
            assertEquals(grant, fields.get("grant_type"));
            assertEquals("urn:ietf:params:oauth:client-assertion-type:jwt-bearer", fields.get("client_assertion_type"));
            SignedJWT jwt = outgoing(request);
            assertEquals(algorithm, jwt.getHeader().getAlgorithm().getName());
            assertEquals("JWT", jwt.getHeader().getType().toString());
            Map<String, Object> header = jwt.getHeader().toJSONObject();
            assertFalse(header.containsKey("x5t"));
            assertEquals(Base64.getUrlEncoder().withoutPadding().encodeToString(
                    MessageDigest.getInstance("SHA-256").digest(leaf.getEncoded())), header.get("x5t#S256"));
            if (chain) {
                assertEquals(Arrays.asList(Base64.getEncoder().encodeToString(leaf.getEncoded()),
                        Base64.getEncoder().encodeToString(ca.getEncoded())), header.get("x5c"));
            } else {
                assertFalse(header.containsKey("x5c"));
            }
            JWTClaimsSet claims = jwt.getJWTClaimsSet();
            assertEquals(Collections.singletonList(request.url().toString()), claims.getAudience());
            assertEquals("client", claims.getIssuer());
            assertEquals("client", claims.getSubject());
            assertEquals(TimeUnit.MINUTES.toMillis(10), claims.getExpirationTime().getTime() - claims.getNotBeforeTime().getTime());
            assertTrue(ids.add(UUID.fromString(claims.getJWTID()).toString()), "Each POST needs a new assertion, even before expiry");
            Signature verifier = independentVerifier(algorithm, leaf);
            verifier.update(jwt.getSigningInput());
            byte[] raw = jwt.getSignature().decode();
            assertEquals(algorithm.endsWith("44") ? 2420 : algorithm.endsWith("65") ? 3309 : 4627, raw.length);
            assertTrue(verifier.verify(raw));
            verifier.update((byte) 0);
            verifier.update(jwt.getSigningInput());
            assertFalse(verifier.verify(raw));
            raw[0] ^= 1;
            verifier.update(jwt.getSigningInput());
            assertFalse(verifier.verify(raw));
            return success(ids.size());
        });
        assertEquals("test-1", acquire(app, grant, false));
        if ("client_credentials".equals(grant) || OBO.equals(grant)) {
            assertEquals("test-1", acquire(app, grant, false));
            assertEquals(1, ids.size(), "Token cache hit must not sign or POST");
        }
        assertEquals("test-2", acquire(app, grant, true));
        assertEquals(2, ids.size());
    }

    private static String acquire(ConfidentialClientApplication app, String grant, boolean refresh) throws Exception {
        switch (grant) {
            case "client_credentials":
                return app.acquireToken(ClientCredentialParameters.builder(SCOPES).tenant("other")
                        .skipCache(refresh).build()).get().accessToken();
            case "authorization_code":
                return app.acquireToken(AuthorizationCodeParameters.builder("disposable-code", URI.create("https://localhost/cb"))
                        .scopes(SCOPES).tenant("other").build()).get().accessToken();
            case "refresh_token":
                return app.acquireToken(RefreshTokenParameters.builder(SCOPES, "disposable-refresh")
                        .tenant("other").build()).get().accessToken();
            case OBO:
                return app.acquireToken(OnBehalfOfParameters.builder(SCOPES, new UserAssertion("disposable-user-assertion"))
                        .tenant("other").skipCache(refresh).build()).get().accessToken();
            default: throw new AssertionError("Unexpected grant");
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"})
    void keyMatchAndKeyUsageAreCheckedBeforePost(String algorithm) throws Exception {
        KeyPairGenerator gen = generator(algorithm);
        KeyPair pair = gen.generateKeyPair();
        PrivateKey wrong = gen.generateKeyPair().getPrivate();
        KeyPair issuer = KeyPairGenerator.getInstance("RSA").generateKeyPair();
        AtomicInteger posts = new AtomicInteger();
        IHttpClient transport = request -> success(posts.incrementAndGet());
        int[] allowed = {KeyUsage.digitalSignature, KeyUsage.nonRepudiation, KeyUsage.keyCertSign, KeyUsage.cRLSign};
        for (Integer usage : Arrays.asList(null, allowed[0], allowed[1], allowed[2], allowed[3], allowed[1] | allowed[2])) {
            X509Certificate leaf = certificate(pair, issuer, "SHA256withRSA", usage);
            IClientCertificate credential = ClientCredentialFactory.createFromCertificate(pair.getPrivate(), leaf);
            acquire(app(credential, false, transport), "client_credentials", false);
        }
        assertEquals(6, posts.get());
        posts.set(0);
        X509Certificate leaf = certificate(pair, issuer, "SHA256withRSA");
        assertThrows(IllegalArgumentException.class, () -> acquire(app(ClientCredentialFactory.createFromCertificate(wrong, leaf),
                false, transport), "client_credentials", false));
        Set<Integer> invalid = new HashSet<>(Collections.singleton(0));
        for (int bit : new int[]{KeyUsage.keyEncipherment, KeyUsage.dataEncipherment, KeyUsage.keyAgreement,
                KeyUsage.encipherOnly, KeyUsage.decipherOnly}) {
            invalid.add(bit);
            for (int allowedBit : allowed) invalid.add(bit | allowedBit);
        }
        for (Integer usage : invalid) {
            X509Certificate invalidLeaf = certificate(pair, issuer, "SHA256withRSA", usage);
            IllegalArgumentException error = assertThrows(IllegalArgumentException.class, () -> acquire(app(
                    ClientCredentialFactory.createFromCertificate(pair.getPrivate(), invalidLeaf), false, transport),
                    "client_credentials", false));
            assertTrue(error.getMessage().contains("KeyUsage"));
        }
        assertEquals(0, posts.get(), "No mismatched or invalid-usage credential should submit a token request");
    }
}
