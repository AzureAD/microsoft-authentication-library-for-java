// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

package com.microsoft.aad.msal4j;

import java.io.IOException;
import java.io.InputStream;
import java.security.*;
import java.security.cert.Certificate;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.nio.charset.StandardCharsets;
import java.util.*;

final class ClientCertificate implements IClientCertificate {

    public static final String DEFAULT_PKCS12_PASSWORD = "";

    private final PrivateKey privateKey;

    private final List<X509Certificate> publicKeyCertificateChain;

    enum SigningProfile {
        RSA("RS256", "SHA256withRSA", 0, 0),
        P256("ES256", "SHA256withECDSA", 32, 0),
        P384("ES384", "SHA384withECDSA", 48, 0),
        P521("ES512", "SHA512withECDSA", 66, 0),
        ML44("ML-DSA-44", "ML-DSA-44", 0, 2420),
        ML65("ML-DSA-65", "ML-DSA-65", 0, 3309),
        ML87("ML-DSA-87", "ML-DSA-87", 0, 4627);

        final String jose;
        final String jca;
        final int ecComponentBytes;
        final int rawSignatureBytes;

        SigningProfile(String jose, String jca, int ecComponentBytes, int rawSignatureBytes) {
            this.jose = jose;
            this.jca = jca;
            this.ecComponentBytes = ecComponentBytes;
            this.rawSignatureBytes = rawSignatureBytes;
        }

        Signature signer(PrivateKey key) throws GeneralSecurityException {
            return initialized(signature -> signature.initSign(key));
        }

        Signature verifier(PublicKey key) throws GeneralSecurityException {
            return initialized(signature -> signature.initVerify(key));
        }

        private Signature initialized(KeyInitializer initializer) throws GeneralSecurityException {
            try {
                Signature signature = Signature.getInstance(jca);
                initializer.init(signature);
                return signature;
            } catch (NoSuchAlgorithmException | InvalidKeyException namedFailure) {
                if (rawSignatureBytes == 0) throw namedFailure;
                // A provider may expose only the family service for this key. Let init select
                // its provider; never export the key or retry update/sign/verify operations.
                Signature generic;
                try {
                    generic = Signature.getInstance("ML-DSA");
                } catch (NoSuchAlgorithmException unavailable) {
                    namedFailure.addSuppressed(unavailable);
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
    }

    private final SigningProfile profile;

    SigningProfile signingProfile() {
        return profile;
    }

    ClientCertificate
            (PrivateKey privateKey, List<X509Certificate> publicKeyCertificateChain) {
        if (privateKey == null) {
            throw new NullPointerException("PrivateKey is null or empty");
        }

        this.profile = resolveSignature(privateKey, publicKeyCertificateChain);
        this.publicKeyCertificateChain = profile == SigningProfile.RSA ? publicKeyCertificateChain :
                new ArrayList<>(publicKeyCertificateChain);
        this.privateKey = privateKey;
    }

    private static SigningProfile resolveSignature(PrivateKey key, List<X509Certificate> chain) {
        if (chain == null || chain.isEmpty() || chain.get(0) == null) {
            if (isMlDsaKey(key)) throw new IllegalArgumentException("ML-DSA leaf certificate is missing");
            return SigningProfile.RSA;
        }
        X509Certificate leaf = chain.get(0);
        SigningProfile profile;
        try {
            // Read the original subject AlgorithmIdentifier, independent of the issuer or provider aliases.
            Der cert = new Der(leaf.getEncoded());
            Der outer = cert.read(0x30);
            Der tbs = outer.read(0x30);
            if (tbs.peek() == 0xa0) {
                tbs.read(0xa0);
            }
            for (int i = 0; i < 5; i++) {
                tbs.skip();
            }
            Der spki = tbs.read(0x30);
            Der algorithm = spki.read(0x30);
            profile = subjectProfile(algorithm);
        } catch (CertificateEncodingException | IOException e) {
            throw new IllegalArgumentException("Invalid certificate SubjectPublicKeyInfo encoding", e);
        }
        if (profile == SigningProfile.RSA) {
            if (isMlDsaKey(key)) {
                throw new IllegalArgumentException("ML-DSA private key does not match certificate");
            }
            return profile;
        }
        boolean[] usage = leaf.getKeyUsage();
        if (usage != null && usage.length > 4 && usage[4] && !usage[0] && !usage[1]) {
            throw new IllegalArgumentException("Key-agreement certificate cannot sign assertions");
        }
        try {
            Signature signer = profile.signer(key);
            byte[] challenge = "MSAL certificate key match".getBytes(StandardCharsets.US_ASCII);
            signer.update(challenge);
            Signature verifier = profile.verifier(leaf.getPublicKey());
            verifier.update(challenge);
            if (!verifier.verify(signer.sign())) {
                throw new IllegalArgumentException(profile.jose + " private key does not match certificate");
            }
            return profile;
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalArgumentException("No configured JCA signature provider supports " + profile.jca, e);
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("Cannot use certificate or private key with " + profile.jca, e);
        }
    }

    private static boolean isMlDsaKey(PrivateKey key) {
        String name = key.getAlgorithm();
        return name != null && (name.regionMatches(true, 0, "ML-DSA", 0, 6)
                || "2.16.840.1.101.3.4.3.17".equals(name)
                || "2.16.840.1.101.3.4.3.18".equals(name)
                || "2.16.840.1.101.3.4.3.19".equals(name));
    }

    private static SigningProfile subjectProfile(Der algorithm) throws IOException {
        byte[] oid = algorithm.readBytes(0x06);
        // id-ml-dsa-{44,65,87}: 2.16.840.1.101.3.4.3.{17,18,19}; parameters MUST be absent.
        if (oid.length == 9 && Arrays.equals(Arrays.copyOf(oid, 8),
                new byte[]{0x60, (byte) 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03})
                && oid[8] >= 17 && oid[8] <= 19) {
            if (!algorithm.empty()) throw new IllegalArgumentException("Invalid ML-DSA parameters");
            return oid[8] == 17 ? SigningProfile.ML44 : oid[8] == 18 ? SigningProfile.ML65 : SigningProfile.ML87;
        }
        if (Arrays.equals(oid, new byte[]{0x2a, (byte) 0x86, 0x48, (byte) 0xce, 0x3d, 0x02, 0x01})) {
            byte[] curve = algorithm.readBytes(0x06);
            if (!algorithm.empty()) throw new IllegalArgumentException("Invalid EC parameters");
            if (Arrays.equals(curve, new byte[]{0x2a, (byte) 0x86, 0x48, (byte) 0xce, 0x3d, 0x03, 0x01, 0x07})) return SigningProfile.P256;
            if (Arrays.equals(curve, new byte[]{0x2b, (byte) 0x81, 0x04, 0x00, 0x22})) return SigningProfile.P384;
            if (Arrays.equals(curve, new byte[]{0x2b, (byte) 0x81, 0x04, 0x00, 0x23})) return SigningProfile.P521;
            throw new IllegalArgumentException("Unsupported EC certificate curve");
        }
        // Preserve the existing RSA signing policy; the provider enforces any RSA-PSS key restrictions.
        if (Arrays.equals(oid, new byte[]{0x2a, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xf7, 0x0d, 1, 1, 1}) ||
                Arrays.equals(oid, new byte[]{0x2a, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xf7, 0x0d, 1, 1, 10})) {
            return SigningProfile.RSA;
        }
        throw new IllegalArgumentException("Unsupported certificate subject key algorithm");
    }

    private static final class Der {
        private final byte[] data;
        private int pos;
        private final int end;

        Der(byte[] data) {
            this(data, 0, data.length);
        }

        private Der(byte[] data, int pos, int end) {
            this.data = data;
            this.pos = pos;
            this.end = end;
        }

        int peek() throws java.io.IOException {
            if (pos >= end) throw new java.io.IOException("Truncated DER");
            return data[pos] & 0xff;
        }

        Der read(int tag) throws java.io.IOException {
            if (peek() != tag) throw new java.io.IOException("Unexpected DER tag");
            pos++;
            int size = length();
            Der result = new Der(data, pos, pos + size);
            pos += size;
            return result;
        }

        byte[] readBytes(int tag) throws java.io.IOException {
            Der value = read(tag);
            return Arrays.copyOfRange(data, value.pos, value.end);
        }

        void skip() throws java.io.IOException {
            peek();
            pos++;
            int size = length();
            pos += size;
        }

        boolean empty() {
            return pos == end;
        }

        private int length() throws java.io.IOException {
            if (pos >= end) throw new java.io.IOException("Truncated DER length");
            int first = data[pos++] & 0xff;
            int count = first & 0x7f;
            if (first == 0x80 || (first > 0x80 && (count > 3 || count == 0 || pos + count > end))) {
                throw new java.io.IOException("Invalid DER length");
            }
            int size = first < 0x80 ? first : 0;
            if (first > 0x80) {
                for (int i = 0; i < count; i++) size = (size << 8) | (data[pos++] & 0xff);
                if (size < 128 || (count > 1 && size < (1 << (8 * (count - 1))))) {
                    throw new java.io.IOException("Non-minimal DER length");
                }
            }
            if (size > end - pos) throw new java.io.IOException("DER length exceeds input");
            return size;
        }
    }

    @Override
    public String publicCertificateHash256()
            throws CertificateEncodingException, NoSuchAlgorithmException {

        return Base64.getEncoder().encodeToString(ClientCertificate
                .getHashSha256(publicKeyCertificateChain.get(0).getEncoded()));
    }

    public String publicCertificateHash()
            throws CertificateEncodingException, NoSuchAlgorithmException {

        return Base64.getEncoder().encodeToString(ClientCertificate
                .getHashSha1(publicKeyCertificateChain.get(0).getEncoded()));
    }

    public List<String> getEncodedPublicKeyCertificateChain() throws CertificateEncodingException {
        List<String> result = new ArrayList<>();

        for (X509Certificate cert : publicKeyCertificateChain) {
            result.add(Base64.getEncoder().encodeToString(cert.getEncoded()));
        }
        return result;
    }

    /**
     * Gets a newly created JWT assertion using the certificate.
     * <p>
     * This method creates a fresh JWT assertion on each call, which prevents issues
     * with token expiration and ensures each request has a unique assertion.
     *
     * @param authority The authority for which the assertion is being created, must not be null
     * @param clientId The client ID of the application, used as the subject of the JWT
     * @param sendX5c Whether to include the x5c claim (certificate chain) in the JWT
     * @return A JWT assertion for client authentication
     * @throws NullPointerException if authority is null
     */
    public String getAssertion(Authority authority, String clientId, boolean sendX5c) {
        if (authority == null) {
            throw new NullPointerException("Authority cannot be null");
        }

        boolean useSha1 = Authority.detectAuthorityType(authority.canonicalAuthorityUrl()) == AuthorityType.ADFS;

        return JwtHelper.buildJwt(
                clientId,
                this,
                authority.selfSignedJwtAudience(),
                sendX5c,
                useSha1).assertion();
    }

    static ClientCertificate create(InputStream pkcs12Certificate, String password)
            throws KeyStoreException, NoSuchAlgorithmException,
            CertificateException, IOException, UnrecoverableKeyException {
        // treat null password as default one - empty string
        if (password == null) {
            password = DEFAULT_PKCS12_PASSWORD;
        }

        final KeyStore keystore = KeyStore.getInstance("PKCS12");
        keystore.load(pkcs12Certificate, password.toCharArray());

        String alias = getPrivateKeyAlias(keystore);

        ArrayList<X509Certificate> publicKeyCertificateChain = new ArrayList<>();
        PrivateKey privateKey = (PrivateKey) keystore.getKey(alias, password.toCharArray());

        X509Certificate publicKeyCertificate = (X509Certificate) keystore.getCertificate(alias);
        Certificate[] chain = keystore.getCertificateChain(alias);

        if (chain != null && chain.length > 0) {
            for (Certificate c : chain) {
                publicKeyCertificateChain.add((X509Certificate) c);
            }
        } else {
            publicKeyCertificateChain.add(publicKeyCertificate);
        }

        return new ClientCertificate(privateKey, publicKeyCertificateChain);
    }

    static String getPrivateKeyAlias(KeyStore keystore) throws KeyStoreException {
        String alias = null;
        final Enumeration<String> aliases = keystore.aliases();
        while (aliases.hasMoreElements()) {
            String currentAlias = aliases.nextElement();
            if (keystore.entryInstanceOf(currentAlias, KeyStore.PrivateKeyEntry.class)) {
                if (alias != null) {
                    throw new IllegalArgumentException("more than one certificate alias found in input stream");
                }
                alias = currentAlias;
            }
        }

        if (alias == null) {
            throw new IllegalArgumentException("certificate not loaded from input stream");
        }

        return alias;
    }

    static ClientCertificate create(final PrivateKey key, final X509Certificate publicKeyCertificate) {
        return new ClientCertificate(key, Arrays.asList(publicKeyCertificate));
    }

    private static byte[] getHashSha1(final byte[] inputBytes) throws NoSuchAlgorithmException {
        final MessageDigest md = MessageDigest.getInstance("SHA-1"); // CodeQL [SM05136] ADFS scenarios require SHA-1 hashing, and we cannot remove our use until ADFS does.
        md.update(inputBytes);
        return md.digest();
    }

    private static byte[] getHashSha256(final byte[] inputBytes) throws NoSuchAlgorithmException {
        final MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update(inputBytes);
        return md.digest();
    }

    public PrivateKey privateKey() {
        return this.privateKey;
    }
}
