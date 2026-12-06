// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

package com.microsoft.aad.msal4j;

import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;

import java.security.*;
import java.security.cert.X509Certificate;

import static org.junit.jupiter.api.Assertions.*;

class MlDsaOpaqueKeyTest {
    private static final String ALG = "ML-DSA-44";

    static final class Handle implements PrivateKey {
        private final PrivateKey key;
        private final Provider backend;

        Handle(PrivateKey key, Provider backend) {
            this.key = key;
            this.backend = backend;
        }

        public String getAlgorithm() { return "ML-DSA"; }
        public String getFormat() { return null; }
        public byte[] getEncoded() { throw new AssertionError("Private key export attempted"); }
    }

    public static final class HandleSigner extends SignatureSpi {
        private Signature signature;

        protected void engineInitSign(PrivateKey key) throws InvalidKeyException {
            if (!(key instanceof Handle)) throw new InvalidKeyException("Not a provider handle");
            Handle handle = (Handle) key;
            if (handle.key == null) throw new InvalidKeyException("Handle access denied");
            try {
                signature = Signature.getInstance(ALG, handle.backend);
            } catch (NoSuchAlgorithmException e) {
                throw new InvalidKeyException(e);
            }
            signature.initSign(handle.key);
        }

        protected void engineInitVerify(PublicKey ignored) throws InvalidKeyException {
            throw new InvalidKeyException("Signing-only provider");
        }

        protected void engineUpdate(byte b) throws SignatureException { signature.update(b); }
        protected void engineUpdate(byte[] b, int off, int len) throws SignatureException { signature.update(b, off, len); }
        protected byte[] engineSign() throws SignatureException { return signature.sign(); }
        protected boolean engineVerify(byte[] sig) { throw new UnsupportedOperationException(); }
        protected void engineSetParameter(String name, Object value) { throw new UnsupportedOperationException(); }
        protected Object engineGetParameter(String name) { throw new UnsupportedOperationException(); }
    }

    @Test
    void delayedSelectionUsesOriginalKeyWithoutExport() throws Exception {
        MlDsaCertificateTest.requireCapableRuntime();
        KeyPair pair = KeyPairGenerator.getInstance(ALG).generateKeyPair();
        X509Certificate leaf = MlDsaCertificateTest.certificate(pair, pair, ALG);
        Signature nativeSigner = Signature.getInstance(ALG);
        nativeSigner.initSign(pair.getPrivate());
        Provider backend = nativeSigner.getProvider();
        Provider handles = new Provider("MsalMlDsaHandles", 1.0, "Test-only, signing-only opaque keys") {};
        handles.put("Signature." + ALG, HandleSigner.class.getName());
        handles.put("Signature." + ALG + " SupportedKeyClasses", Handle.class.getName());
        // Put it after the default signer: selecting a provider before initSign(handle) would fail.
        Security.addProvider(handles);
        try {
            ClientCertificate credential = (ClientCertificate) ClientCredentialFactory.createFromCertificate(
                    new Handle(pair.getPrivate(), backend), leaf);
            SignedJWT jwt = SignedJWT.parse(JwtHelper.buildJwt("client", credential, "aud", false, false).assertion());
            Signature verifier = MlDsaCertificateTest.independentVerifier(ALG, leaf);
            verifier.update(jwt.getSigningInput());
            assertTrue(verifier.verify(jwt.getSignature().decode()));
            assertThrows(IllegalArgumentException.class, () -> ClientCredentialFactory.createFromCertificate(
                    new Handle(null, backend), leaf));
        } finally {
            Security.removeProvider(handles.getName());
        }
    }
}
