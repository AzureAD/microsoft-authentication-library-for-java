// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.
package com.microsoft.msal.symcrypt;

import java.io.ByteArrayOutputStream;
import java.security.*;
import java.security.cert.X509Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.io.ByteArrayInputStream;
import java.util.Arrays;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.jcajce.provider.asymmetric.mldsa.BCMLDSAPrivateKey;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** Internal versioned handshake with MSAL. Neither provider is registered with Security. */
public final class CompanionV1 {
    public static KeyStore keyStore() throws KeyStoreException {
        return KeyStore.getInstance("PKCS12", Parser.PROVIDER);
    }

    public static PublicKey publicKey(X509Certificate leaf) throws CertificateException {
        // Verify the actual leaf. Old Java's generic X509Key reconstructs the AlgorithmIdentifier
        // with DER NULL, and an opaque provider public handle need not expose an encoding at all.
        return CertificateFactory.getInstance("X.509", Parser.PROVIDER)
                .generateCertificate(new ByteArrayInputStream(leaf.getEncoded())).getPublicKey();
    }

    private static final class Parser {
        private static final Provider PROVIDER = new BouncyCastleProvider();
    }

    public static Signature signature(String algorithm) throws GeneralSecurityException {
        int set;
        switch (algorithm) {
            case "ML-DSA-44": set = 1; break;
            case "ML-DSA-65": set = 2; break;
            case "ML-DSA-87": set = 3; break;
            default: throw new NoSuchAlgorithmException(algorithm);
        }
        return new PureSignature(algorithm, set, NativeModule.get());
    }

    private static final class PureSignature extends Signature {
        private final int set;
        private final NativeModule module;
        private final ByteArrayOutputStream message = new ByteArrayOutputStream();
        private BCMLDSAPrivateKey privateKey;
        private byte[] publicKey;

        PureSignature(String name, int set, NativeModule module) {
            super(name);
            this.set = set;
            this.module = module;
        }

        protected void engineInitSign(PrivateKey key) throws InvalidKeyException {
            // Only this concrete software key has a known, extractable representation.
            if (key.getClass() != BCMLDSAPrivateKey.class || !getAlgorithm().equals(key.getAlgorithm()))
                throw new InvalidKeyException("Expected matching BC software key; opaque keys require their JCA signer");
            privateKey = (BCMLDSAPrivateKey) key;
            publicKey = null;
            message.reset();
        }

        protected void engineInitVerify(PublicKey key) throws InvalidKeyException {
            try {
                SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(key.getEncoded());
                if (!("2.16.840.1.101.3.4.3." + (16 + set)).equals(spki.getAlgorithm().getAlgorithm().getId())
                        || spki.getAlgorithm().getParameters() != null)
                    throw new InvalidKeyException("Mismatched ML-DSA subject key");
                publicKey = spki.getPublicKeyData().getOctets();
                privateKey = null;
                message.reset();
            } catch (RuntimeException e) {
                throw new InvalidKeyException("Invalid ML-DSA public key encoding", e);
            }
        }

        protected void engineUpdate(byte b) { message.write(b); }
        protected void engineUpdate(byte[] bytes, int off, int len) { message.write(bytes, off, len); }

        protected byte[] engineSign() throws SignatureException {
            byte[] raw = privateKey.getSeed();
            int format = raw == null ? 2 : 1;
            if (raw == null) raw = privateKey.getPrivateData();
            if (raw == null) throw new SignatureException("Missing software private key material");
            try {
                byte[] result = new byte[new int[]{2420, 3309, 4627}[set - 1]];
                module.process(set, format, raw, message.toByteArray(), result);
                return result;
            } finally {
                Arrays.fill(raw, (byte) 0);
                message.reset();
            }
        }

        protected boolean engineVerify(byte[] signature) throws SignatureException {
            try {
                return module.process(set, 3, publicKey, message.toByteArray(), signature);
            } finally {
                message.reset();
            }
        }

        @Deprecated protected void engineSetParameter(String p, Object v) { throw new InvalidParameterException(); }
        @Deprecated protected Object engineGetParameter(String p) { throw new InvalidParameterException(); }
    }

    private CompanionV1() {}
}
