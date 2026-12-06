// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

package com.microsoft.aad.msal4j;

import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.ECNamedCurveTable;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.math.BigInteger;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.InvalidKeyException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.Security;
import java.security.Signature;
import java.security.SignatureException;
import java.security.SignatureSpi;
import java.security.cert.X509Certificate;
import java.security.cert.CertificateFactory;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.security.auth.x500.X500Principal;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

class EcCertificateTest {
    private static KeyPair ec(String curve) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec(curve));
        return generator.generateKeyPair();
    }

    private static X509Certificate certificate(KeyPair subject, KeyPair issuer, boolean[] usage) throws Exception {
        X500Principal name = new X500Principal("CN=ec-test");
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                name, BigInteger.valueOf(System.nanoTime()).abs(), new Date(0),
                new Date(System.currentTimeMillis() + 86400000L), name, subject.getPublic());
        if (usage != null) {
            int flags = usage.length > 0 && usage[0] ? org.bouncycastle.asn1.x509.KeyUsage.digitalSignature : 0;
            if (usage.length > 1 && usage[1]) flags |= org.bouncycastle.asn1.x509.KeyUsage.nonRepudiation;
            if (usage.length > 2 && usage[2]) flags |= org.bouncycastle.asn1.x509.KeyUsage.keyEncipherment;
            if (flags == 0 || usage.length > 3 && usage[3]) {
                flags |= org.bouncycastle.asn1.x509.KeyUsage.keyAgreement;
            }
            builder.addExtension(org.bouncycastle.asn1.x509.Extension.keyUsage, true,
                    new org.bouncycastle.asn1.x509.KeyUsage(flags));
        }
        return new JcaX509CertificateConverter().getCertificate(builder.build(
                new JcaContentSignerBuilder(issuer.getPrivate().getAlgorithm().equals("RSA") ?
                        "SHA256withRSA" : "SHA256withECDSA").build(issuer.getPrivate())));
    }

    private static SignedJWT jwt(ClientCertificate credential, boolean x5c) throws Exception {
        return SignedJWT.parse(JwtHelper.buildJwt("client", credential, "https://example.com/token", x5c, false).assertion());
    }

    @Test
    void allCurvesAndLeafChain() throws Exception {
        String[] curves = {"secp256r1", "secp384r1", "secp521r1"};
        String[] algs = {"ES256", "ES384", "ES512"};
        int[] sizes = {64, 96, 132};
        KeyPair rsaIssuer = rsa();
        X509Certificate rsaIssuerCert = certificate(rsaIssuer, rsaIssuer, null);
        for (int i = 0; i < curves.length; i++) {
            KeyPair pair = ec(curves[i]);
            X509Certificate leaf = certificate(pair, rsaIssuer, new boolean[]{true});
            java.util.List<X509Certificate> chain = new java.util.ArrayList<>(Arrays.asList(leaf, rsaIssuerCert));
            ClientCertificate credential = (ClientCertificate) ClientCredentialFactory.createFromCertificateChain(
                    pair.getPrivate(), chain);
            chain.set(0, rsaIssuerCert);
            SignedJWT signed = jwt(credential, true);
            assertEquals(algs[i], signed.getHeader().getAlgorithm().getName());
            assertEquals(sizes[i], signed.getSignature().decode().length);
            assertTrue(signed.verify(new ECDSAVerifier((ECPublicKey) pair.getPublic())));
            java.util.Map<String, Object> header = signed.getHeader().toJSONObject();
            assertEquals(Base64.getUrlEncoder().withoutPadding().encodeToString(
                    java.security.MessageDigest.getInstance("SHA-256").digest(leaf.getEncoded())), header.get("x5t#S256"));
            assertFalse(header.containsKey("x5t"));
            assertEquals(2, ((java.util.List<?>) header.get("x5c")).size());
            assertEquals("client", signed.getJWTClaimsSet().getIssuer());
            assertEquals("client", signed.getJWTClaimsSet().getSubject());
            assertEquals("https://example.com/token", signed.getJWTClaimsSet().getAudience().get(0));
            assertNotEquals(signed.getJWTClaimsSet().getJWTID(), jwt(credential, false).getJWTClaimsSet().getJWTID());
            assertFalse(jwt(credential, false).getHeader().toJSONObject().containsKey("x5c"));
            assertEquals(algs[i], jwt((ClientCertificate) ClientCredentialFactory.createFromCertificate(
                    pair.getPrivate(), leaf), false).getHeader().getAlgorithm().getName());
        }
    }

    private static KeyPair rsa() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }

    private static X509Certificate publicCertificateFixture(String name) throws Exception {
        try (InputStream input = EcCertificateTest.class.getResourceAsStream("/certificates/" + name)) {
            assertNotNull(input);
            return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(input);
        }
    }

    @Test
    void externallyIssuedPublicCertificatesUseSubjectNotIssuerAlgorithm() throws Exception {
        // Public DER certificates from the disposable MLDSA validation kit; no private fixtures.
        X509Certificate ecLeaf = publicCertificateFixture("rsa-issued-ecdsa-p256-client.cer");
        X509Certificate rsaLeaf = publicCertificateFixture("rsa-issued-rsa-3072-client.cer");
        assertEquals("SHA256withRSA", ecLeaf.getSigAlgName());
        assertEquals("EC", ecLeaf.getPublicKey().getAlgorithm());
        assertEquals("SHA256withRSA", rsaLeaf.getSigAlgName());
        assertEquals("RSA", rsaLeaf.getPublicKey().getAlgorithm());

        IllegalArgumentException mismatch = assertThrows(IllegalArgumentException.class,
                () -> ClientCredentialFactory.createFromCertificate(ec("secp256r1").getPrivate(), ecLeaf));
        assertTrue(mismatch.getMessage().contains("does not match certificate"));

        ClientCertificate rsaCredential = (ClientCertificate) ClientCredentialFactory.createFromCertificate(
                rsa().getPrivate(), rsaLeaf);
        assertNull(rsaCredential.ecProfile());
        assertEquals(Base64.getEncoder().encodeToString(
                java.security.MessageDigest.getInstance("SHA-256").digest(rsaLeaf.getEncoded())),
                rsaCredential.publicCertificateHash256());
    }

    @Test
    void rsaLeafWithEcIssuerRetainsRs256() throws Exception {
        KeyPair issuer = ec("secp256r1");
        KeyPair pair = rsa();
        SignedJWT token = jwt((ClientCertificate) ClientCredentialFactory.createFromCertificateChain(
                pair.getPrivate(), Arrays.asList(certificate(pair, issuer, null), certificate(issuer, issuer, null))), true);
        assertEquals("RS256", token.getHeader().getAlgorithm().getName());
        assertEquals(2, ((java.util.List<?>) token.getHeader().toJSONObject().get("x5c")).size());
    }

    @Test
    void rsaThumbprintsAndSignaturesRemainUnchanged() throws Exception {
        KeyPair pair = rsa();
        X509Certificate leaf = certificate(pair, pair, null);
        ClientCertificate credential = (ClientCertificate) ClientCredentialFactory.createFromCertificate(
                pair.getPrivate(), leaf);
        for (boolean sha1 : new boolean[]{false, true}) {
            SignedJWT token = SignedJWT.parse(JwtHelper.buildJwt(
                    "client", credential, "audience", false, sha1).assertion());
            assertEquals("RS256", token.getHeader().getAlgorithm().getName());
            java.util.Map<String, Object> header = token.getHeader().toJSONObject();
            assertEquals(sha1 ? credential.publicCertificateHash() : credential.publicCertificateHash256(),
                    header.get(sha1 ? "x5t" : "x5t#S256"));
            assertFalse(header.containsKey(sha1 ? "x5t#S256" : "x5t"));
            Signature verifier = Signature.getInstance("SHA256withRSA");
            verifier.initVerify(pair.getPublic());
            String compact = token.serialize();
            verifier.update(compact.substring(0, compact.lastIndexOf('.')).getBytes(StandardCharsets.UTF_8));
            assertTrue(verifier.verify(token.getSignature().decode()));
        }
    }

    @Test
    void rsaChainRetainsExistingListSemantics() throws Exception {
        KeyPair first = rsa();
        KeyPair second = rsa();
        java.util.List<X509Certificate> chain = new java.util.ArrayList<>(
                Collections.singletonList(certificate(first, first, null)));
        ClientCertificate credential = (ClientCertificate) ClientCredentialFactory.createFromCertificateChain(
                first.getPrivate(), chain);
        X509Certificate replacement = certificate(second, second, null);
        chain.set(0, replacement);
        assertEquals(Base64.getEncoder().encodeToString(replacement.getEncoded()),
                credential.getEncodedPublicKeyCertificateChain().get(0));
    }

    @Test
    void invalidKeysCurvesAndUsage() throws Exception {
        KeyPair pair = ec("secp256r1");
        X509Certificate cert = certificate(pair, pair, null);
        assertThrows(IllegalArgumentException.class, () -> ClientCredentialFactory.createFromCertificate(
                pair.getPrivate(), null));
        KeyPair rsa = rsa();
        X509Certificate rsaLeaf = certificate(rsa, rsa, null);
        assertThrows(IllegalArgumentException.class, () -> ClientCredentialFactory.createFromCertificate(
                pair.getPrivate(), rsaLeaf));
        KeyPair dsa = KeyPairGenerator.getInstance("DSA").generateKeyPair();
        X509Certificate dsaLeaf = certificate(dsa, rsa, null);
        assertThrows(IllegalArgumentException.class, () -> ClientCredentialFactory.createFromCertificate(
                rsa.getPrivate(), dsaLeaf));
        assertThrows(IllegalArgumentException.class, () -> ClientCredentialFactory.createFromCertificate(
                ec("secp256r1").getPrivate(), cert));
        assertThrows(IllegalArgumentException.class, () -> ClientCredentialFactory.createFromCertificate(
                rsa().getPrivate(), cert));
        X509Certificate agreementOnly = certificate(pair, pair, new boolean[]{false});
        assertThrows(IllegalArgumentException.class, () -> ClientCredentialFactory.createFromCertificate(
                pair.getPrivate(), agreementOnly));

        // Change only the named curve OID in the original DER while preserving the
        // provider-decoded key: a parameter-size or reconstructed-key check misses this.
        X509Certificate unsupported = spy(cert);
        byte[] original = cert.getEncoded();
        byte[] changed = original.clone();
        byte[] oid = {0x06, 0x08, 0x2a, (byte) 0x86, 0x48, (byte) 0xce, 0x3d, 0x03, 0x01, 0x07};
        int offset = indexOf(changed, oid);
        assertTrue(offset >= 0);
        changed[offset + oid.length - 1] = 0x08;
        doReturn(changed).when(unsupported).getEncoded();
        assertThrows(IllegalArgumentException.class, () -> ClientCredentialFactory.createFromCertificate(
                pair.getPrivate(), unsupported));

        SubjectPublicKeyInfo named = SubjectPublicKeyInfo.getInstance(pair.getPublic().getEncoded());
        X500Name name = new X500Name("CN=explicit");
        for (AlgorithmIdentifier parameters : Arrays.asList(
                new AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, ECNamedCurveTable.getByName("secp256r1")),
                new AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, org.bouncycastle.asn1.DERNull.INSTANCE),
                new AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey))) {
            SubjectPublicKeyInfo spki = new SubjectPublicKeyInfo(parameters, named.getPublicKeyData().getBytes());
            X509v3CertificateBuilder builder = new X509v3CertificateBuilder(name, BigInteger.ONE,
                    new Date(0), new Date(System.currentTimeMillis() + 86400000L), name, spki);
            X509Certificate nonNamed = spy(cert);
            doReturn(builder.build(new JcaContentSignerBuilder("SHA256withECDSA")
                    .build(pair.getPrivate())).getEncoded()).when(nonNamed).getEncoded();
            assertThrows(IllegalArgumentException.class, () -> ClientCredentialFactory.createFromCertificate(
                    pair.getPrivate(), nonNamed));
        }
    }

    @Test
    void contentCommitmentAndUnrelatedKeyUsageRemainUsable() throws Exception {
        KeyPair pair = ec("secp256r1");
        for (boolean[] usage : new boolean[][]{
                null, {false, true}, {false, false, true},
                {false, true, false, true}, {true, false, false, true}
        }) {
            X509Certificate leaf = certificate(pair, pair, usage);
            ClientCertificate credential = (ClientCertificate) ClientCredentialFactory.createFromCertificate(
                    pair.getPrivate(), leaf);
            SignedJWT token = jwt(credential, false);
            assertEquals("ES256", token.getHeader().getAlgorithm().getName());
            assertTrue(token.verify(new ECDSAVerifier((ECPublicKey) pair.getPublic())));
        }
    }

    private static int indexOf(byte[] haystack, byte[] needle) {
        for (int i = 0; i <= haystack.length - needle.length; i++) {
            boolean found = true;
            for (int j = 0; j < needle.length; j++) found &= haystack[i + j] == needle[j];
            if (found) return i;
        }
        return -1;
    }

    @Test
    void pkcs12UsesSameEcPath() throws Exception {
        KeyPair pair = ec("secp256r1");
        X509Certificate cert = certificate(pair, pair, null);
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(null, "password".toCharArray());
        store.setKeyEntry("leaf", pair.getPrivate(), "password".toCharArray(),
                new java.security.cert.Certificate[]{cert});
        java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream();
        store.store(bytes, "password".toCharArray());
        ClientCertificate loaded = (ClientCertificate) ClientCredentialFactory.createFromCertificate(
                new ByteArrayInputStream(bytes.toByteArray()), "password");
        assertEquals("ES256", jwt(loaded, false).getHeader().getAlgorithm().getName());
    }

    static final class OpaqueKey implements PrivateKey {
        private final PrivateKey delegate;

        OpaqueKey(PrivateKey delegate) {
            this.delegate = delegate;
        }

        public String getAlgorithm() { return "EC"; }
        public String getFormat() { return null; }
        public byte[] getEncoded() { return null; }
    }

    public static final class OpaqueSignature extends SignatureSpi {
        private Signature delegate;

        protected void engineInitVerify(java.security.PublicKey key) throws InvalidKeyException {
            try {
                delegate = Signature.getInstance("SHA256withECDSA", "SunEC");
                delegate.initVerify(key);
            } catch (java.security.NoSuchAlgorithmException | java.security.NoSuchProviderException e) {
                throw new InvalidKeyException(e);
            }
        }

        protected void engineInitSign(PrivateKey key) throws InvalidKeyException {
            if (!(key instanceof OpaqueKey)) throw new InvalidKeyException("Opaque keys only");
            try {
                delegate = Signature.getInstance("SHA256withECDSA", "SunEC");
                delegate.initSign(((OpaqueKey) key).delegate);
            } catch (java.security.NoSuchAlgorithmException | java.security.NoSuchProviderException e) {
                throw new InvalidKeyException(e);
            }
        }

        protected void engineUpdate(byte b) throws SignatureException { delegate.update(b); }
        protected void engineUpdate(byte[] b, int off, int len) throws SignatureException { delegate.update(b, off, len); }
        protected byte[] engineSign() throws SignatureException { return delegate.sign(); }
        protected boolean engineVerify(byte[] signature) throws SignatureException { return delegate.verify(signature); }
        protected void engineSetParameter(String name, Object value) { throw new UnsupportedOperationException(); }
        protected Object engineGetParameter(String name) { throw new UnsupportedOperationException(); }
    }

    @Test
    void opaqueKeySignsWithoutExportOrEcPrivateKey() throws Exception {
        KeyPair pair = ec("secp256r1");
        Provider provider = new Provider("MSALOpaqueTest", 1.0, "Test-only opaque-key provider") {};
        provider.put("Signature.SHA256withECDSA", OpaqueSignature.class.getName());
        provider.put("Signature.SHA256withECDSA SupportedKeyClasses", OpaqueKey.class.getName());
        Security.insertProviderAt(provider, 1);
        try {
            ClientCertificate credential = (ClientCertificate) ClientCredentialFactory.createFromCertificate(
                    new OpaqueKey(pair.getPrivate()), certificate(pair, pair, null));
            assertTrue(jwt(credential, false).verify(new ECDSAVerifier((ECPublicKey) pair.getPublic())));
        } finally {
            Security.removeProvider(provider.getName());
        }
    }

    @Test
    void derToJoseRejectsMalformedValuesAndPadsUnsignedIntegers() throws Exception {
        byte[] simple = {0x30, 0x07, 0x02, 0x02, 0x00, (byte) 0x80, 0x02, 0x01, 0x01};
        byte[] jose = JwtHelper.ecdsaDerToJose(simple, 32);
        assertEquals(64, jose.length);
        assertEquals((byte) 0x80, jose[31]);
        assertEquals(1, jose[63]);
        byte[][] invalid = {
                {0x30, 0x06, 0x02, 0x01, (byte) 0x80, 0x02, 0x01, 0x01},
                {0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01},
                {0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x01},
                {0x30, 0x04, 0x02, 0x01, 0x01, 0x02},
                {0x30, 0x07, 0x02, 0x02, 0x00, (byte) 0x80, 0x02, 0x01, 0x01, 0x00},
                {0x30, (byte) 0x81, 0x07, 0x02, 0x02, 0x00, (byte) 0x80, 0x02, 0x01, 0x01}
        };
        for (byte[] item : invalid) {
            assertThrows(java.io.IOException.class, () -> JwtHelper.ecdsaDerToJose(item, 32));
        }
        byte[] oversized = new byte[41];
        oversized[0] = 0x30;
        oversized[1] = 39;
        oversized[2] = 0x02;
        oversized[3] = 34;
        oversized[5] = (byte) 0x80;
        oversized[38] = 0x02;
        oversized[39] = 0x01;
        oversized[40] = 0x01;
        assertThrows(java.io.IOException.class, () -> JwtHelper.ecdsaDerToJose(oversized, 32));
        byte[] large = new byte[139];
        large[0] = 0x30;
        large[1] = (byte) 0x81;
        large[2] = (byte) 0x88;
        large[3] = 0x02;
        large[4] = 0x43;
        large[5] = 0;
        Arrays.fill(large, 6, 72, (byte) 0x80);
        large[72] = 0x02;
        large[73] = 0x41;
        Arrays.fill(large, 74, 139, (byte) 1);
        assertEquals(132, JwtHelper.ecdsaDerToJose(large, 66).length);
    }

    private static ConfidentialClientApplication application(IClientCredential credential, DefaultHttpClient http,
                                                              boolean sendChain) throws Exception {
        return ConfidentialClientApplication.builder("client", credential)
                .authority("https://login.microsoftonline.com/tenant")
                .instanceDiscovery(false).validateAuthority(false).httpClient(http).sendX5c(sendChain).build();
    }

    @ParameterizedTest
    @CsvSource({"secp256r1, ES256, 64, true", "secp384r1, ES384, 96, false", "secp521r1, ES512, 132, true"})
    void confidentialGrantsSendFreshAssertions(String curve, String alg, int width, boolean sendChain) throws Exception {
        KeyPair pair = ec(curve);
        KeyPair issuer = rsa();
        X509Certificate leaf = certificate(pair, issuer, null);
        X509Certificate ca = certificate(issuer, issuer, null);
        IClientCredential credential = ClientCredentialFactory.createFromCertificateChain(
                pair.getPrivate(), Arrays.asList(leaf, ca));
        DefaultHttpClient http = mock(DefaultHttpClient.class);
        List<Map<String, String>> posts = new ArrayList<>();
        Set<String> ids = new HashSet<>();
        when(http.send(any(HttpRequest.class))).thenAnswer(call -> {
            HttpRequest request = call.getArgument(0);
            assertEquals(HttpMethod.POST, request.httpMethod());
            Map<String, String> fields = StringHelper.parseQueryParameters(request.body());
            String tenant = "client_credentials".equals(fields.get("grant_type")) ? "tenant" : "other";
            assertEquals("https://login.microsoftonline.com/" + tenant + "/oauth2/v2.0/token", request.url().toString());
            posts.add(fields);
            assertEquals("client", fields.get("client_id"));
            assertEquals("urn:ietf:params:oauth:client-assertion-type:jwt-bearer", fields.get("client_assertion_type"));
            SignedJWT signed = SignedJWT.parse(fields.get("client_assertion"));
            assertEquals(alg, signed.getHeader().getAlgorithm().getName());
            assertEquals(width, signed.getSignature().decode().length);
            assertTrue(signed.verify(new ECDSAVerifier((ECPublicKey) pair.getPublic())));
            Map<String, Object> header = signed.getHeader().toJSONObject();
            assertEquals("JWT", header.get("typ"));
            assertFalse(header.containsKey("x5t"));
            assertEquals(Base64.getUrlEncoder().withoutPadding().encodeToString(
                    java.security.MessageDigest.getInstance("SHA-256").digest(leaf.getEncoded())), header.get("x5t#S256"));
            if (sendChain) {
                assertEquals(Arrays.asList(Base64.getEncoder().encodeToString(leaf.getEncoded()),
                        Base64.getEncoder().encodeToString(ca.getEncoded())), header.get("x5c"));
            } else {
                assertFalse(header.containsKey("x5c"));
            }
            JWTClaimsSet claims = signed.getJWTClaimsSet();
            assertEquals(Collections.singletonList(request.url().toString()), claims.getAudience());
            assertEquals("client", claims.getSubject());
            assertEquals("client", claims.getIssuer());
            assertTrue(ids.add(java.util.UUID.fromString(claims.getJWTID()).toString()));
            assertFalse(claims.getNotBeforeTime().after(new Date()));
            assertTrue(claims.getExpirationTime().after(new Date()));
            assertFalse(claims.getClaims().containsKey("access_token"));
            HashMap<String, String> result = new HashMap<>();
            result.put("access_token", "token-" + posts.size());
            return TestHelper.expectedResponse(200, TestHelper.getSuccessfulTokenResponse(result));
        });
        ConfidentialClientApplication app = application(credential, http, sendChain);
        Set<String> scopes = Collections.singleton("scope");
        ClientCredentialParameters parameters = ClientCredentialParameters.builder(scopes).build();
        assertEquals("token-1", app.acquireToken(parameters).get().accessToken());
        assertEquals("token-1", app.acquireToken(parameters).get().accessToken());
        assertEquals("token-2", app.acquireToken(ClientCredentialParameters.builder(scopes)
                .skipCache(true).build()).get().accessToken());
        assertEquals("client_credentials", posts.get(1).get("grant_type"));

        OnBehalfOfParameters obo = OnBehalfOfParameters.builder(scopes, new UserAssertion(TestHelper.signedAssertion))
                .tenant("other").build();
        assertEquals("token-3", app.acquireToken(obo).get().accessToken());
        assertEquals("token-3", app.acquireToken(obo).get().accessToken());
        assertEquals("urn:ietf:params:oauth:grant-type:jwt-bearer", posts.get(2).get("grant_type"));
        assertEquals("on_behalf_of", posts.get(2).get("requested_token_use"));
        assertEquals(TestHelper.signedAssertion, posts.get(2).get("assertion"));

        String clientClaims = "{\"access_token\":{\"custom\":null}}";
        assertEquals("token-4", app.acquireToken(AuthorizationCodeParameters.builder("auth-code",
                URI.create("https://localhost/callback")).scopes(scopes).tenant("other")
                .claimsFromClient(clientClaims).build()).get().accessToken());
        assertEquals("authorization_code", posts.get(3).get("grant_type"));
        assertEquals("auth-code", posts.get(3).get("code"));
        assertEquals(clientClaims, posts.get(3).get("claims"));
        assertEquals("token-5", app.acquireToken(RefreshTokenParameters.builder(scopes, "refresh")
                .tenant("other").build()).get().accessToken());
        assertEquals("refresh_token", posts.get(4).get("grant_type"));
        assertEquals("refresh", posts.get(4).get("refresh_token"));
        assertEquals(5, posts.size());
    }

    @Test
    void omittedChainDoesNotRequireEncodingIntermediates() throws Exception {
        KeyPair pair = ec("secp256r1");
        X509Certificate intermediate = mock(X509Certificate.class);
        when(intermediate.getEncoded()).thenThrow(new java.security.cert.CertificateEncodingException("not available"));
        ClientCertificate credential = (ClientCertificate) ClientCredentialFactory.createFromCertificateChain(
                pair.getPrivate(), Arrays.asList(certificate(pair, pair, null), intermediate));
        assertTrue(jwt(credential, false).verify(new ECDSAVerifier((ECPublicKey) pair.getPublic())));
        verify(intermediate, never()).getEncoded();
    }

    @Test
    void requestOverrideForwardsCustomAssertionUnchanged() throws Exception {
        KeyPair pair = ec("secp256r1");
        DefaultHttpClient http = mock(DefaultHttpClient.class);
        when(http.send(any(HttpRequest.class))).thenAnswer(call -> {
            HttpRequest request = call.getArgument(0);
            assertEquals("external+/=assertion", StringHelper.parseQueryParameters(request.body()).get("client_assertion"));
            return TestHelper.expectedResponse(200, TestHelper.getSuccessfulTokenResponse(new HashMap<>()));
        });
        ConfidentialClientApplication app = application(ClientCredentialFactory.createFromCertificate(
                pair.getPrivate(), certificate(pair, pair, null)), http, true);
        app.acquireToken(ClientCredentialParameters.builder(Collections.singleton("scope"))
                .clientCredential(ClientCredentialFactory.createFromClientAssertion("external+/=assertion")).build()).get();
        verify(http).send(any());
    }

    @Test
    void rsaRequestStillUsesRs256AndLegacyThumbprintEncoding() throws Exception {
        KeyPair pair = rsa();
        X509Certificate leaf = certificate(pair, pair, null);
        DefaultHttpClient http = mock(DefaultHttpClient.class);
        when(http.send(any(HttpRequest.class))).thenAnswer(call -> {
            HttpRequest request = call.getArgument(0);
            SignedJWT signed = SignedJWT.parse(StringHelper.parseQueryParameters(request.body()).get("client_assertion"));
            assertEquals("RS256", signed.getHeader().getAlgorithm().getName());
            assertEquals(Base64.getEncoder().encodeToString(java.security.MessageDigest.getInstance("SHA-256")
                    .digest(leaf.getEncoded())), signed.getHeader().toJSONObject().get("x5t#S256"));
            assertEquals(Collections.singletonList(request.url().toString()), signed.getJWTClaimsSet().getAudience());
            assertTrue(signed.verify(new RSASSAVerifier((RSAPublicKey) pair.getPublic())));
            return TestHelper.expectedResponse(200, TestHelper.getSuccessfulTokenResponse(new HashMap<>()));
        });
        application(ClientCredentialFactory.createFromCertificate(pair.getPrivate(), leaf), http, false)
                .acquireToken(ClientCredentialParameters.builder(Collections.singleton("scope")).build()).get();
        verify(http).send(any());
    }

    @Test
    void signingFailureDoesNotSendTokenRequest() throws Exception {
        KeyPair pair = ec("secp256r1");
        Provider provider = new Provider("MSALRemovedSigner", 1.0, "Test-only opaque-key provider") {};
        provider.put("Signature.SHA256withECDSA", OpaqueSignature.class.getName());
        provider.put("Signature.SHA256withECDSA SupportedKeyClasses", OpaqueKey.class.getName());
        IClientCredential credential;
        Security.insertProviderAt(provider, 1);
        try {
            credential = ClientCredentialFactory.createFromCertificate(
                    new OpaqueKey(pair.getPrivate()), certificate(pair, pair, null));
        } finally {
            Security.removeProvider(provider.getName());
        }
        DefaultHttpClient http = mock(DefaultHttpClient.class);
        ConfidentialClientApplication app = application(credential, http, false);
        java.util.concurrent.ExecutionException error = assertThrows(java.util.concurrent.ExecutionException.class,
                () -> app.acquireToken(ClientCredentialParameters.builder(Collections.singleton("scope")).build()).get());
        assertTrue(error.getCause() instanceof MsalClientException);
        verify(http, never()).send(any());
    }
}
