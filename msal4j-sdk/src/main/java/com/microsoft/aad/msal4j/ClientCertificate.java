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
    private final String ecSignatureAlgorithm;

    ClientCertificate
            (PrivateKey privateKey, List<X509Certificate> publicKeyCertificateChain) {
        if (privateKey == null) {
            throw new NullPointerException("PrivateKey is null or empty");
        }

        this.ecSignatureAlgorithm = resolveEcSignature(privateKey, publicKeyCertificateChain);
        this.publicKeyCertificateChain = ecSignatureAlgorithm == null ? publicKeyCertificateChain :
                new ArrayList<>(publicKeyCertificateChain);
        this.privateKey = privateKey;
    }

    String ecSignatureAlgorithm() {
        return ecSignatureAlgorithm;
    }

    private static String resolveEcSignature(PrivateKey key, List<X509Certificate> chain) {
        if (chain == null || chain.isEmpty() || chain.get(0) == null) {
            return null;
        }
        String publicAlgorithm = chain.get(0).getPublicKey().getAlgorithm();
        if (!"EC".equalsIgnoreCase(publicAlgorithm) && !"ECDSA".equalsIgnoreCase(publicAlgorithm)) {
            return null;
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
            byte[] ecPublicKeyOid = {0x2a, (byte) 0x86, 0x48, (byte) 0xce, 0x3d, 0x02, 0x01};
            if (!Arrays.equals(ecPublicKeyOid, algorithm.readBytes(0x06))) {
                throw new IllegalArgumentException("Not an EC SubjectPublicKeyInfo");
            }
            byte[] curve = algorithm.readBytes(0x06);
            if (!algorithm.empty()) {
                throw new IllegalArgumentException("Invalid EC parameters");
            }
            String signingAlgorithm;
            if (Arrays.equals(curve, new byte[]{0x2a, (byte) 0x86, 0x48, (byte) 0xce, 0x3d, 0x03, 0x01, 0x07})) {
                signingAlgorithm = "SHA256withECDSA";
            } else if (Arrays.equals(curve, new byte[]{0x2b, (byte) 0x81, 0x04, 0x00, 0x22})) {
                signingAlgorithm = "SHA384withECDSA";
            } else if (Arrays.equals(curve, new byte[]{0x2b, (byte) 0x81, 0x04, 0x00, 0x23})) {
                signingAlgorithm = "SHA512withECDSA";
            } else {
                throw new IllegalArgumentException("Unsupported EC certificate curve");
            }

            Signature signer = Signature.getInstance(signingAlgorithm);
            signer.initSign(key);
            byte[] challenge = "MSAL certificate key match".getBytes(StandardCharsets.US_ASCII);
            signer.update(challenge);
            Signature verifier = Signature.getInstance(signingAlgorithm);
            verifier.initVerify(leaf.getPublicKey());
            verifier.update(challenge);
            if (!verifier.verify(signer.sign())) {
                throw new IllegalArgumentException("EC private key does not match certificate");
            }
            return signingAlgorithm;
        } catch (GeneralSecurityException | java.io.IOException e) {
            throw new IllegalArgumentException("Invalid EC certificate or private key", e);
        }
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
