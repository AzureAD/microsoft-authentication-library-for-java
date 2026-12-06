// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

package com.microsoft.aad.msal4j;

import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import javax.security.auth.x500.X500Principal;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.net.URLDecoder;
import java.security.*;
import java.security.cert.X509Certificate;
import java.security.spec.X509EncodedKeySpec;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

class MlDsaCertificateTest {
    static final Provider INDEPENDENT = new BouncyCastleProvider();
    private static final String[] ALGORITHMS = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"};
    private static final int[] LENGTHS = {2420, 3309, 4627};

    static Signature independentVerifier(String algorithm, X509Certificate leaf) throws Exception {
        Signature verifier = Signature.getInstance(algorithm, INDEPENDENT);
        verifier.initVerify(KeyFactory.getInstance(algorithm, INDEPENDENT)
                .generatePublic(new X509EncodedKeySpec(leaf.getPublicKey().getEncoded())));
        return verifier;
    }

    static void requireCapableRuntime() throws Exception {
        try {
            Signature.getInstance("ML-DSA-44");
        } catch (NoSuchAlgorithmException e) {
            if (Boolean.getBoolean("msal.requireMlDsa")) throw e;
            Assumptions.assumeTrue(false, "Requires configured ML-DSA provider");
        }
    }

    static X509Certificate certificate(KeyPair subject, KeyPair issuer, String algorithm) throws Exception {
        X500Principal name = new X500Principal("CN=ephemeral-issuer");
        return new JcaX509CertificateConverter().getCertificate(new JcaX509v3CertificateBuilder(
                name, new BigInteger(80, new SecureRandom()), new Date(0), new Date(4102444800000L),
                subject == issuer ? name : new X500Principal("CN=ephemeral-client"),
                subject.getPublic()).build(new JcaContentSignerBuilder(algorithm).build(issuer.getPrivate())));
    }

    private static IClientCertificate pfx(KeyPair subject, X509Certificate... chain) throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        String password = UUID.randomUUID().toString();
        store.load(null, null);
        store.setKeyEntry("client", subject.getPrivate(), password.toCharArray(), chain);
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        store.store(bytes, password.toCharArray());
        return ClientCredentialFactory.createFromCertificate(new ByteArrayInputStream(bytes.toByteArray()), password);
    }

    @Test
    void allSetsAndCredentialRoutes() throws Exception {
        requireCapableRuntime();
        KeyPair issuer = KeyPairGenerator.getInstance("RSA").generateKeyPair();
        X509Certificate ca = certificate(issuer, issuer, "SHA256withRSA");
        for (int i = 0; i < ALGORITHMS.length; i++) {
            String algorithm = ALGORITHMS[i];
            KeyPair subject = KeyPairGenerator.getInstance(algorithm).generateKeyPair();
            X509Certificate leaf = certificate(subject, issuer, "SHA256withRSA");
            List<IClientCertificate> routes = Arrays.asList(
                    ClientCredentialFactory.createFromCertificate(subject.getPrivate(), leaf),
                    ClientCredentialFactory.createFromCertificateChain(subject.getPrivate(), Arrays.asList(leaf, ca)),
                    pfx(subject, leaf, ca));
            for (IClientCertificate route : routes) {
                for (boolean chain : new boolean[]{true, false}) {
                    SignedJWT jwt = SignedJWT.parse(JwtHelper.buildJwt("client", (ClientCertificate) route,
                            "https://example.test/token", chain, true).assertion());
                    assertEquals(algorithm, jwt.getHeader().getAlgorithm().getName());
                    assertEquals("JWT", jwt.getHeader().getType().toString());
                    assertEquals(Base64.getUrlEncoder().withoutPadding().encodeToString(
                            MessageDigest.getInstance("SHA-256").digest(leaf.getEncoded())),
                            jwt.getHeader().toJSONObject().get("x5t#S256"));
                    assertFalse(jwt.getHeader().toJSONObject().containsKey("x5t"));
                    if (chain) {
                        List<String> expected = new ArrayList<>();
                        expected.add(Base64.getEncoder().encodeToString(leaf.getEncoded()));
                        if (route != routes.get(0)) expected.add(Base64.getEncoder().encodeToString(ca.getEncoded()));
                        assertEquals(expected, jwt.getHeader().toJSONObject().get("x5c"));
                    } else {
                        assertNull(jwt.getHeader().getX509CertChain());
                    }
                    assertEquals("client", jwt.getJWTClaimsSet().getIssuer());
                    assertEquals("client", jwt.getJWTClaimsSet().getSubject());
                    assertEquals(Collections.singletonList("https://example.test/token"), jwt.getJWTClaimsSet().getAudience());
                    assertEquals(Constants.AAD_JWT_TOKEN_LIFETIME_SECONDS * 1000L,
                            jwt.getJWTClaimsSet().getExpirationTime().getTime() - jwt.getJWTClaimsSet().getNotBeforeTime().getTime());
                    byte[] signature = jwt.getSignature().decode();
                    assertEquals(LENGTHS[i], signature.length);
                    assertFalse(jwt.serialize().contains("="));
                    byte[] input = jwt.getSigningInput();
                    Signature verifier = independentVerifier(algorithm, leaf);
                    verifier.update(input);
                    assertTrue(verifier.verify(signature));
                    byte[] changed = input.clone();
                    changed[0] ^= 1;
                    verifier.update(changed);
                    assertFalse(verifier.verify(signature));
                    signature[0] ^= 1;
                    verifier.update(input);
                    assertFalse(verifier.verify(signature));
                }
            }
        }
    }

    @Test
    void rejectsMismatchesMissingKeysAndBadStores() throws Exception {
        requireCapableRuntime();
        KeyPairGenerator generator = KeyPairGenerator.getInstance(ALGORITHMS[1]);
        KeyPair pair = generator.generateKeyPair();
        KeyPair issuer = KeyPairGenerator.getInstance("RSA").generateKeyPair();
        X509Certificate leaf = certificate(pair, issuer, "SHA256withRSA");
        PrivateKey wrong = generator.generateKeyPair().getPrivate();
        assertTrue(assertThrows(IllegalArgumentException.class,
                () -> ClientCredentialFactory.createFromCertificate(wrong, leaf)).getMessage().contains("does not match"));
        assertThrows(IllegalArgumentException.class,
                () -> ClientCredentialFactory.createFromCertificate(issuer.getPrivate(), leaf));
        assertThrows(IllegalArgumentException.class, () -> ClientCredentialFactory.createFromCertificate(
                pair.getPrivate(), certificate(issuer, pair, ALGORITHMS[1])));
        assertThrows(NullPointerException.class, () -> ClientCredentialFactory.createFromCertificate(null, leaf));
        assertThrows(IOException.class, () -> ClientCredentialFactory.createFromCertificate(
                new ByteArrayInputStream(new byte[]{1, 2, 3}), ""));
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(null, null);
        store.setCertificateEntry("no-key", leaf);
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        store.store(bytes, new char[0]);
        assertThrows(IllegalArgumentException.class, () -> ClientCredentialFactory.createFromCertificate(
                new ByteArrayInputStream(bytes.toByteArray()), ""));
        assertThrows(IOException.class, () -> ClientCredentialFactory.createFromCertificate(
                new ByteArrayInputStream(bytes.toByteArray()), UUID.randomUUID().toString()));
    }

    static SignedJWT outgoing(HttpRequest request) throws Exception {
        for (String field : request.body().split("&")) {
            if (field.startsWith("client_assertion=")) return SignedJWT.parse(URLDecoder.decode(field.substring(17), "UTF-8"));
        }
        throw new AssertionError("Missing client_assertion");
    }

    @Test
    void classicalSubjectSignedByMlDsaIssuerUsesClassicalSigner() throws Exception {
        requireCapableRuntime();
        KeyPair issuer = KeyPairGenerator.getInstance(ALGORITHMS[2]).generateKeyPair();
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
        ec.initialize(new ECGenParameterSpec("secp256r1"));
        for (KeyPair subject : Arrays.asList(ec.generateKeyPair(), KeyPairGenerator.getInstance("RSA").generateKeyPair())) {
            X509Certificate leaf = certificate(subject, issuer, ALGORITHMS[2]);
            leaf.verify(issuer.getPublic());
            ClientCertificate credential = (ClientCertificate) ClientCredentialFactory.createFromCertificate(
                    subject.getPrivate(), leaf);
            SignedJWT token = SignedJWT.parse(JwtHelper.buildJwt("client", credential, "aud", false, false).assertion());
            if (subject.getPublic() instanceof ECPublicKey) {
                assertEquals("ES256", token.getHeader().getAlgorithm().getName());
                assertTrue(token.verify(new ECDSAVerifier((ECPublicKey) leaf.getPublicKey())));
            } else {
                assertEquals("RS256", token.getHeader().getAlgorithm().getName());
                assertTrue(token.verify(new RSASSAVerifier((RSAPublicKey) leaf.getPublicKey())));
            }
        }
    }

    @Test
    void unsupportedPrivateKeyEncodingSurfacesNativePkcs12RecoveryFailure() throws Exception {
        requireCapableRuntime();
        KeyPair pair = KeyPairGenerator.getInstance(ALGORITHMS[0]).generateKeyPair();
        X509Certificate leaf = certificate(pair, pair, ALGORITHMS[0]);
        PrivateKeyInfo original = PrivateKeyInfo.getInstance(pair.getPrivate().getEncoded());
        byte[] malformed = new PrivateKeyInfo(original.getPrivateKeyAlgorithm(), DERNull.INSTANCE).getEncoded();
        PrivateKey invalidEncoding = new PrivateKey() {
            public String getAlgorithm() { return pair.getPrivate().getAlgorithm(); }
            public String getFormat() { return "PKCS#8"; }
            public byte[] getEncoded() { return malformed.clone(); }
        };
        assertThrows(UnrecoverableKeyException.class, () -> pfx(new KeyPair(pair.getPublic(), invalidEncoding), leaf));
    }

    @Test
    void acquireTokenUsesCertificateAndRenewsOnCacheBypass() throws Exception {
        requireCapableRuntime();
        for (String alg : ALGORITHMS) {
            KeyPair pair = KeyPairGenerator.getInstance(alg).generateKeyPair();
            X509Certificate leaf = certificate(pair, pair, alg);
            List<String> ids = new ArrayList<>();
            ConfidentialClientApplication app = ConfidentialClientApplication.builder("client",
                    ClientCredentialFactory.createFromCertificate(pair.getPrivate(), leaf))
                    .authority("https://login.microsoftonline.com/tenant").instanceDiscovery(false).validateAuthority(false)
                    .httpClient(request -> {
                        assertEquals(HttpMethod.POST, request.httpMethod());
                        SignedJWT jwt = outgoing(request);
                        assertEquals(alg, jwt.getHeader().getAlgorithm().getName());
                        assertEquals(Collections.singletonList(request.url().toString()), jwt.getJWTClaimsSet().getAudience());
                        Signature verifier = independentVerifier(alg, leaf);
                        verifier.update(jwt.getSigningInput());
                        assertTrue(verifier.verify(jwt.getSignature().decode()));
                        ids.add(jwt.getJWTClaimsSet().getJWTID());
                        return new HttpResponse().statusCode(200).body(
                                "{\"access_token\":\"test-token\",\"token_type\":\"Bearer\",\"expires_in\":3600}");
                    }).build();
            Set<String> scopes = Collections.singleton("resource/.default");
            ClientCredentialParameters parameters = ClientCredentialParameters.builder(scopes).build();
            app.acquireToken(parameters).get();
            app.acquireToken(parameters).get();
            assertEquals(1, ids.size());
            app.acquireToken(ClientCredentialParameters.builder(scopes).skipCache(true).build()).get();
            assertEquals(2, ids.size());
            assertNotEquals(ids.get(0), ids.get(1));
        }
    }
}
