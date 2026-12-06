// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

package com.microsoft.aad.msal4j;

import java.security.*;
import java.security.cert.X509Certificate;
import java.util.Arrays;

enum MlDsaProfile {
    ML44("ML-DSA-44", 17, 2420),
    ML65("ML-DSA-65", 18, 3309),
    ML87("ML-DSA-87", 19, 4627);

    final String algorithm;
    final int signatureBytes;
    private final byte[] oid;

    MlDsaProfile(String algorithm, int suffix, int signatureBytes) {
        this.algorithm = algorithm;
        this.signatureBytes = signatureBytes;
        // 2.16.840.1.101.3.4.3.{17,18,19}
        this.oid = new byte[]{0x60, (byte) 0x86, 0x48, 1, 0x65, 3, 4, 3, (byte) suffix};
    }

    static MlDsaProfile fromSubjectOid(byte[] oid) {
        for (MlDsaProfile profile : values()) {
            if (Arrays.equals(profile.oid, oid)) return profile;
        }
        return null;
    }

    static void validateUsage(boolean[] usage) {
        if (usage == null) return;
        // X.509 KeyUsage bit positions: digitalSignature, contentCommitment, keyCertSign, cRLSign.
        boolean signing = false;
        for (int bit = 0; bit < usage.length; bit++) {
            if (!usage[bit]) continue;
            if (bit == 0 || bit == 1 || bit == 5 || bit == 6) {
                signing = true;
            } else if (bit == 2 || bit == 3 || bit == 4 || bit == 7 || bit == 8) {
                throw new IllegalArgumentException("ML-DSA KeyUsage cannot permit encipherment or key agreement");
            }
        }
        if (!signing) throw new IllegalArgumentException("ML-DSA KeyUsage does not permit signing");
    }

    Signature signer(PrivateKey key) throws GeneralSecurityException {
        return initialized(signature -> signature.initSign(key), null);
    }

    Signature verifier(X509Certificate leaf) throws GeneralSecurityException {
        return initialized(signature -> signature.initVerify(leaf.getPublicKey()), leaf);
    }

    private Signature initialized(KeyInitializer initializer, X509Certificate leaf) throws GeneralSecurityException {
        try {
            Signature signature = Signature.getInstance(algorithm);
            initializer.init(signature);
            return signature;
        } catch (NoSuchAlgorithmException | InvalidKeyException namedFailure) {
            // Some providers expose only the family service. Let init select its provider;
            // never export the key or retry update/sign/verify operations.
            Signature generic;
            try {
                generic = Signature.getInstance("ML-DSA");
            } catch (NoSuchAlgorithmException unavailable) {
                namedFailure.addSuppressed(unavailable);
                if (namedFailure instanceof NoSuchAlgorithmException && MlDsaCompanion.installed()
                        && !hasDeclaredService()) {
                    try {
                        Signature signature = MlDsaCompanion.signature(algorithm);
                        if (leaf == null) initializer.init(signature);
                        else signature.initVerify(MlDsaCompanion.publicKey(leaf));
                        return signature;
                    } catch (LinkageError e) {
                        throw new GeneralSecurityException("Incompatible ML-DSA companion dependency", e);
                    }
                }
                throw namedFailure;
            }
            try {
                initializer.init(generic);
            } catch (InvalidKeyException rejected) {
                if (rejected != namedFailure) rejected.addSuppressed(namedFailure);
                throw rejected;
            }
            return generic;
        }
    }

    private interface KeyInitializer {
        void init(Signature signature) throws InvalidKeyException;
    }

    private boolean hasDeclaredService() {
        // JCA can also throw NoSuchAlgorithmException when a declared service fails to load.
        // That is a provider configuration/initialization error, not permission to export a key.
        for (Provider provider : Security.getProviders()) {
            if (provider.getService("Signature", algorithm) != null ||
                    provider.getService("Signature", "ML-DSA") != null) return true;
        }
        return false;
    }
}
