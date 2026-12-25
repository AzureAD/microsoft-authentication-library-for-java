// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

package com.microsoft.aad.msal4j.validation;

import com.microsoft.aad.msal4j.*;
import com.nimbusds.jwt.SignedJWT;
import org.bouncycastle.jce.provider.X509CertificateObject;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.security.*;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ExecutionException;

import static org.junit.jupiter.api.Assertions.*;
import static com.microsoft.aad.msal4j.validation.MlDsaFixtures.*;

class MlDsaOpaqueKeyTest {
    private static final String ALG = "ML-DSA-44";

    static final class Handle implements PrivateKey {
        private final PrivateKey key;
        private final Provider backend;
        private int initializations;
        private boolean denySigning;

        Handle(PrivateKey key, Provider backend) {
            this.key = key;
            this.backend = backend;
        }

        public String getAlgorithm() { return "ML-DSA"; }
        public String getFormat() { return null; }
        public byte[] getEncoded() { throw new AssertionError("Private key export attempted"); }
    }

    static final class PublicHandle implements PublicKey {
        private final PublicKey key;
        private final Provider backend;

        PublicHandle(PublicKey key, Provider backend) {
            this.key = key;
            this.backend = backend;
        }

        public String getAlgorithm() { return "ML-DSA"; }
        public String getFormat() { return null; }
        public byte[] getEncoded() { return null; }
    }

    public static class HandleSigner extends SignatureSpi {
        private Signature signature;
        private Handle handle;

        protected void engineInitSign(PrivateKey key) throws InvalidKeyException {
            if (!(key instanceof Handle)) throw new InvalidKeyException("Not a provider handle");
            handle = (Handle) key;
            handle.initializations++;
            if (handle.key == null) throw new InvalidKeyException("Handle access denied");
            try {
                signature = Signature.getInstance("ML-DSA", handle.backend);
            } catch (NoSuchAlgorithmException e) {
                throw new InvalidKeyException(e);
            }
            signature.initSign(handle.key);
        }

        protected void engineInitVerify(PublicKey key) throws InvalidKeyException {
            if (!(key instanceof PublicHandle)) throw new InvalidKeyException("Not a provider public key");
            PublicHandle publicHandle = (PublicHandle) key;
            try {
                signature = Signature.getInstance("ML-DSA", publicHandle.backend);
            } catch (NoSuchAlgorithmException e) {
                throw new InvalidKeyException(e);
            }
            signature.initVerify(publicHandle.key);
        }

        protected void engineUpdate(byte b) throws SignatureException { signature.update(b); }
        protected void engineUpdate(byte[] b, int off, int len) throws SignatureException { signature.update(b, off, len); }
        protected byte[] engineSign() throws SignatureException {
            if (handle.denySigning) throw new SignatureException("Operation denied");
            return signature.sign();
        }
        protected boolean engineVerify(byte[] sig) throws SignatureException { return signature.verify(sig); }
        protected void engineSetParameter(String name, Object value) { throw new UnsupportedOperationException(); }
        protected Object engineGetParameter(String name) { throw new UnsupportedOperationException(); }
    }

    public static final class LockedSigner extends HandleSigner {
        protected void engineInitSign(PrivateKey key) {
            throw new ProviderException("Signing device locked");
        }
    }

    @Test
    void lockedDeviceDoesNotFallBackToGenericService() throws Exception {
        requireCapableRuntime();
        KeyPair pair = KeyPairGenerator.getInstance(ALG).generateKeyPair();
        X509Certificate leaf = certificate(pair, pair, ALG);
        Signature nativeSigner = Signature.getInstance(ALG);
        nativeSigner.initSign(pair.getPrivate());
        Handle handle = new Handle(pair.getPrivate(), nativeSigner.getProvider());
        Provider locked = new Provider("MsalLockedMlDsa", 1.0, "Test-only, locked signing device") {};
        locked.put("Signature." + ALG, LockedSigner.class.getName());
        locked.put("Signature." + ALG + " SupportedKeyClasses", Handle.class.getName());
        locked.put("Signature.ML-DSA", HandleSigner.class.getName());
        locked.put("Signature.ML-DSA SupportedKeyClasses", Handle.class.getName());
        Security.insertProviderAt(locked, 1);
        try {
            assertThrows(ProviderException.class, () -> ClientCredentialFactory.createFromCertificate(handle, leaf));
            assertEquals(0, handle.initializations, "Do not switch services after a device error");
        } finally {
            Security.removeProvider(locked.getName());
        }
    }

    @ParameterizedTest
    @CsvSource({"ML-DSA-44,2420", "ML-DSA-65,3309", "ML-DSA-87,4627"})
    void genericOnlyProviderSignsWithOriginalHandles(String algorithm, int bytes) throws Exception {
        requireCapableRuntime();
        KeyPair pair = KeyPairGenerator.getInstance(algorithm).generateKeyPair();
        X509Certificate leaf = certificate(pair, pair, algorithm);
        Signature nativeSigner = Signature.getInstance(algorithm);
        nativeSigner.initSign(pair.getPrivate());
        Provider backend = nativeSigner.getProvider();
        Handle handle = new Handle(pair.getPrivate(), backend);
        PublicHandle publicHandle = new PublicHandle(pair.getPublic(), backend);
        X509Certificate providerLeaf = new X509CertificateObject(
                org.bouncycastle.asn1.x509.Certificate.getInstance(leaf.getEncoded())) {
            public PublicKey getPublicKey() { return publicHandle; }
        };
        Provider generic = new Provider("MsalGenericMlDsa", 1.0, "Test-only, generic service without aliases") {};
        generic.put("Signature.ML-DSA", HandleSigner.class.getName());
        generic.put("Signature.ML-DSA SupportedKeyClasses", Handle.class.getName() + "|" + PublicHandle.class.getName());
        Security.addProvider(generic);
        try {
            IClientCertificate credential = ClientCredentialFactory.createFromCertificate(handle, providerLeaf);
            List<SignedJWT> posts = new ArrayList<>();
            ConfidentialClientApplication app = app(credential, false, request -> {
                posts.add(outgoing(request));
                return success(posts.size());
            });
            ClientCredentialParameters parameters = ClientCredentialParameters.builder(Collections.singleton("scope"))
                    .skipCache(true).build();
            app.acquireToken(parameters).get();
            SignedJWT jwt = posts.get(0);
            assertEquals(algorithm, jwt.getHeader().getAlgorithm().getName());
            assertEquals(bytes, jwt.getSignature().decode().length);
            Signature verifier = independentVerifier(algorithm, leaf);
            verifier.update(jwt.getSigningInput());
            assertTrue(verifier.verify(jwt.getSignature().decode()));
            assertEquals(2, handle.initializations); // key match and JWS used this very handle

            handle.denySigning = true;
            ExecutionException denied = assertThrows(ExecutionException.class, () -> app.acquireToken(parameters).get());
            assertTrue(denied.getCause() instanceof MsalClientException);
            assertEquals(1, posts.size(), "A failed signature must not submit another POST");
            assertEquals(3, handle.initializations, "Do not retry a signing operation after access is denied");
        } finally {
            Security.removeProvider(generic.getName());
        }
    }

    @Test
    void delayedSelectionUsesOriginalKeyWithoutExport() throws Exception {
        requireCapableRuntime();
        KeyPair pair = KeyPairGenerator.getInstance(ALG).generateKeyPair();
        X509Certificate leaf = certificate(pair, pair, ALG);
        Signature nativeSigner = Signature.getInstance(ALG);
        nativeSigner.initSign(pair.getPrivate());
        Provider backend = nativeSigner.getProvider();
        Provider handles = new Provider("MsalMlDsaHandles", 1.0, "Test-only, signing-only opaque keys") {};
        handles.put("Signature." + ALG, HandleSigner.class.getName());
        handles.put("Signature." + ALG + " SupportedKeyClasses", Handle.class.getName());
        // Put it after the default signer: selecting a provider before initSign(handle) would fail.
        Security.addProvider(handles);
        try {
            IClientCertificate credential = ClientCredentialFactory.createFromCertificate(
                    new Handle(pair.getPrivate(), backend), leaf);
            app(credential, false, request -> {
                SignedJWT jwt = outgoing(request);
                Signature verifier = independentVerifier(ALG, leaf);
                verifier.update(jwt.getSigningInput());
                assertTrue(verifier.verify(jwt.getSignature().decode()));
                return success(1);
            }).acquireToken(ClientCredentialParameters.builder(Collections.singleton("scope")).build()).get();
            assertThrows(IllegalArgumentException.class, () -> ClientCredentialFactory.createFromCertificate(
                    new Handle(null, backend), leaf));
        } finally {
            Security.removeProvider(handles.getName());
        }
    }
}
