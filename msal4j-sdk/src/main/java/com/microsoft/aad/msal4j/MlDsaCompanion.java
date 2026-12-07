// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.
package com.microsoft.aad.msal4j;

import java.lang.reflect.InvocationTargetException;
import java.security.*;
import java.security.cert.X509Certificate;

/** Optional classpath contract. Do not initialize the companion on native or classical paths. */
final class MlDsaCompanion {
    private static final String ENTRY = "com.microsoft.msal.symcrypt.CompanionV1";

    static boolean installed() {
        return MlDsaCompanion.class.getClassLoader().getResource(ENTRY.replace('.', '/') + ".class") != null;
    }

    static Signature signature(String algorithm) throws GeneralSecurityException {
        return invoke("signature", Signature.class, new Class<?>[]{String.class}, algorithm);
    }

    static PublicKey publicKey(X509Certificate leaf) throws GeneralSecurityException {
        return invoke("publicKey", PublicKey.class, new Class<?>[]{X509Certificate.class}, leaf);
    }

    static KeyStore keyStore() throws GeneralSecurityException {
        return invoke("keyStore", KeyStore.class, new Class<?>[0]);
    }

    private static <T> T invoke(String method, Class<T> type, Class<?>[] params, Object... args)
            throws GeneralSecurityException {
        try {
            Class<?> entry = Class.forName(ENTRY, true, MlDsaCompanion.class.getClassLoader());
            return type.cast(entry.getMethod(method, params).invoke(null, args));
        } catch (InvocationTargetException e) {
            Throwable cause = e.getCause();
            if (cause instanceof GeneralSecurityException) throw (GeneralSecurityException) cause;
            if (cause instanceof Error && !(cause instanceof LinkageError)) throw (Error) cause;
            throw new GeneralSecurityException("ML-DSA companion initialization failed", cause);
        } catch (ReflectiveOperationException | ClassCastException | LinkageError e) {
            throw new GeneralSecurityException("Incompatible ML-DSA companion", e);
        }
    }

    private MlDsaCompanion() {}
}
