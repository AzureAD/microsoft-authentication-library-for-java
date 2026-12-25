// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

package com.microsoft.aad.msal4j;

import java.io.IOException;
import java.io.InputStream;
import java.io.BufferedInputStream;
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
    enum EcProfile {
        P256("SHA256withECDSA", "ES256", 32),
        P384("SHA384withECDSA", "ES384", 48),
        P521("SHA512withECDSA", "ES512", 66);

        final String jcaAlgorithm;
        final String joseAlgorithm;
        final int componentSize;

        EcProfile(String jcaAlgorithm, String joseAlgorithm, int componentSize) {
            this.jcaAlgorithm = jcaAlgorithm;
            this.joseAlgorithm = joseAlgorithm;
            this.componentSize = componentSize;
        }
    }

    private final EcProfile ecProfile;
    private final MlDsaProfile mlDsaProfile;

    ClientCertificate
            (PrivateKey privateKey, List<X509Certificate> publicKeyCertificateChain) {
        if (privateKey == null) {
            throw new NullPointerException("PrivateKey is null or empty");
        }

        List<X509Certificate> snapshot = publicKeyCertificateChain == null ? null : new ArrayList<>(publicKeyCertificateChain);
        this.mlDsaProfile = resolveMlDsaSignature(privateKey, snapshot);
        this.ecProfile = mlDsaProfile == null ? resolveEcSignature(privateKey, snapshot) : null;
        this.publicKeyCertificateChain = ecProfile == null && mlDsaProfile == null ? publicKeyCertificateChain : snapshot;
        this.privateKey = privateKey;
    }

    EcProfile ecProfile() {
        return ecProfile;
    }

    MlDsaProfile mlDsaProfile() {
        return mlDsaProfile;
    }

    private static MlDsaProfile resolveMlDsaSignature(PrivateKey key, List<X509Certificate> chain) {
        X509Certificate leaf = chain == null || chain.isEmpty() ? null : chain.get(0);
        PublicKey publicKey = leaf == null ? null : leaf.getPublicKey();
        if (publicKey == null || isEcAlgorithm(publicKey.getAlgorithm()) ||
                publicKey instanceof java.security.interfaces.RSAPublicKey || "RSA".equalsIgnoreCase(publicKey.getAlgorithm())) {
            String name = key.getAlgorithm();
            if (name != null && (name.regionMatches(true, 0, "ML-DSA", 0, 6) ||
                    (name.startsWith("2.") && name.matches("2\\.16\\.840\\.1\\.101\\.3\\.4\\.3\\.(17|18|19)")))) {
                throw new IllegalArgumentException("ML-DSA private key requires a matching leaf certificate");
            }
            return null;
        }
        MlDsaProfile profile;
        try {
            Der algorithm = subjectAlgorithm(leaf);
            profile = MlDsaProfile.fromSubjectOid(algorithm.readBytes(0x06));
            if (profile == null) return null;
            if (!algorithm.empty()) throw new IllegalArgumentException("Invalid ML-DSA parameters");
        } catch (CertificateEncodingException | IOException e) {
            throw new IllegalArgumentException("Invalid certificate SubjectPublicKeyInfo encoding", e);
        }
        MlDsaProfile.validateUsage(leaf.getKeyUsage());
        try {
            verifyKeyMatch(profile.signer(key), profile.verifier(leaf), profile.algorithm);
            return profile;
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalArgumentException("No configured JCA signature provider supports " + profile.algorithm, e);
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("Cannot use certificate or private key with " + profile.algorithm, e);
        }
    }

    private static Der subjectAlgorithm(X509Certificate leaf) throws IOException, CertificateEncodingException {
        Der tbs = new Der(leaf.getEncoded()).read(0x30).read(0x30);
        if (tbs.peek() == 0xa0) tbs.read(0xa0);
        for (int i = 0; i < 5; i++) tbs.skip();
        return tbs.read(0x30).read(0x30);
    }

    private static void verifyKeyMatch(Signature signer, Signature verifier, String family) throws SignatureException {
        byte[] challenge = "MSAL certificate key match".getBytes(StandardCharsets.US_ASCII);
        signer.update(challenge);
        verifier.update(challenge);
        if (!verifier.verify(signer.sign())) {
            throw new IllegalArgumentException(family + " private key does not match certificate");
        }
    }

    private static EcProfile resolveEcSignature(PrivateKey key, List<X509Certificate> chain) {
        boolean ecKey = isEcAlgorithm(key.getAlgorithm());
        if (chain == null || chain.isEmpty() || chain.get(0) == null) {
            if (ecKey) {
                throw new IllegalArgumentException("EC private key requires a leaf certificate");
            }
            return null;
        }
        PublicKey publicKey = chain.get(0).getPublicKey();
        if (!isEcAlgorithm(publicKey.getAlgorithm())) {
            if (!ecKey && (publicKey instanceof java.security.interfaces.RSAPublicKey ||
                    "RSA".equalsIgnoreCase(publicKey.getAlgorithm()))) {
                return null;
            }
            throw new IllegalArgumentException("Unsupported or mismatched certificate key algorithm");
        }

        X509Certificate leaf = chain.get(0);
        boolean[] usage = leaf.getKeyUsage();
        if (usage != null && usage.length > 4 && usage[4] &&
                !(usage.length > 0 && usage[0]) && !(usage.length > 1 && usage[1])) {
            throw new IllegalArgumentException("EC key-agreement certificate cannot sign assertions");
        }

        try {
            // Read the curve from the certificate's original SubjectPublicKeyInfo, not
            // from provider-reconstructed EC parameters or the issuer certificate.
            Der algorithm = subjectAlgorithm(leaf);
            byte[] ecPublicKeyOid = {0x2a, (byte) 0x86, 0x48, (byte) 0xce, 0x3d, 0x02, 0x01};
            if (!Arrays.equals(ecPublicKeyOid, algorithm.readBytes(0x06))) {
                throw new IllegalArgumentException("Not an EC SubjectPublicKeyInfo");
            }
            byte[] curve = algorithm.readBytes(0x06);
            if (!algorithm.empty()) {
                throw new IllegalArgumentException("Invalid EC parameters");
            }
            EcProfile profile;
            if (Arrays.equals(curve, new byte[]{0x2a, (byte) 0x86, 0x48, (byte) 0xce, 0x3d, 0x03, 0x01, 0x07})) {
                profile = EcProfile.P256;
            } else if (Arrays.equals(curve, new byte[]{0x2b, (byte) 0x81, 0x04, 0x00, 0x22})) {
                profile = EcProfile.P384;
            } else if (Arrays.equals(curve, new byte[]{0x2b, (byte) 0x81, 0x04, 0x00, 0x23})) {
                profile = EcProfile.P521;
            } else {
                throw new IllegalArgumentException("Unsupported EC certificate curve");
            }

            Signature signer = Signature.getInstance(profile.jcaAlgorithm);
            signer.initSign(key);
            Signature verifier = Signature.getInstance(profile.jcaAlgorithm);
            verifier.initVerify(leaf.getPublicKey());
            verifyKeyMatch(signer, verifier, "EC");
            return profile;
        } catch (GeneralSecurityException | java.io.IOException e) {
            throw new IllegalArgumentException("Invalid EC certificate or private key", e);
        }
    }

    private static boolean isEcAlgorithm(String algorithm) {
        return "EC".equalsIgnoreCase(algorithm) || "ECDSA".equalsIgnoreCase(algorithm);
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

        return Base64.getEncoder().encodeToString(leafHash256());
    }

    byte[] leafHash256() throws CertificateEncodingException, NoSuchAlgorithmException {
        return getHashSha256(publicKeyCertificateChain.get(0).getEncoded());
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
        // Preserve the native loader's integrity, entry-count, alias and chain decisions.
        // Replay only a bounded PFX after a specific missing ML-DSA KeyFactory failure.
        BufferedInputStream replay = null;
        if (pkcs12Certificate != null && MlDsaCompanion.installed()) {
            replay = new BufferedInputStream(pkcs12Certificate);
            replay.mark(16 * 1024 * 1024);
        }
        char[] protection = password.toCharArray();
        try {
            keystore.load(replay == null ? pkcs12Certificate : replay, protection);
            return recover(keystore, replay, protection);
        } finally {
            Arrays.fill(protection, '\0');
        }
    }

    private static ClientCertificate recover(KeyStore keystore, BufferedInputStream replay, char[] protection)
            throws KeyStoreException, UnrecoverableKeyException, NoSuchAlgorithmException, IOException, CertificateException {
        String alias = getPrivateKeyAlias(keystore);

        ArrayList<X509Certificate> publicKeyCertificateChain = new ArrayList<>();
        X509Certificate publicKeyCertificate = (X509Certificate) keystore.getCertificate(alias);
        PrivateKey privateKey;
        try {
            privateKey = (PrivateKey) keystore.getKey(alias, protection);
        } catch (UnrecoverableKeyException unavailable) {
            if (replay == null || !(unavailable.getCause() instanceof NoSuchAlgorithmException)
                    || publicKeyCertificate == null) throw unavailable;
            Der algorithm = subjectAlgorithm(publicKeyCertificate);
            MlDsaProfile profile = MlDsaProfile.fromSubjectOid(algorithm.readBytes(0x06));
            if (profile == null || !algorithm.empty()) throw unavailable;
            // SunPKCS12 also wraps unavailable PBE services; do not retry those failures.
            if (!(publicKeyCertificate.getPublicKey().getAlgorithm() + " KeyFactory not available")
                    .equals(unavailable.getCause().getMessage())) throw unavailable;
            try {
                replay.reset();
                KeyStore parser = MlDsaCompanion.keyStore();
                parser.load(replay, protection);
                privateKey = (PrivateKey) parser.getKey(alias, protection);
                if (privateKey == null) throw new UnrecoverableKeyException("ML-DSA private key missing");
            } catch (GeneralSecurityException e) {
                UnrecoverableKeyException failure = new UnrecoverableKeyException("Cannot load ML-DSA private key");
                failure.initCause(e);
                throw failure;
            }
        }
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
