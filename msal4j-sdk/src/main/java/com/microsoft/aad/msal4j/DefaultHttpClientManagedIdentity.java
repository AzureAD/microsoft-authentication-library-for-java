// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

package com.microsoft.aad.msal4j;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSocketFactory;
import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.Proxy;
import java.net.URL;
import java.net.URLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.security.KeyManagementException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.Certificate;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;

/** An extension for the default HttpClient which is meant to perform any extra HTTP behavior needed for a managed identity flow.
 * <p>
 * The Service Fabric flow requires HTTPS, an exact server certificate pin, and no redirects.
 */
class DefaultHttpClientManagedIdentity extends DefaultHttpClient {

    DefaultHttpClientManagedIdentity(Proxy proxy, SSLSocketFactory sslSocketFactory, Integer connectTimeout, Integer readTimeout) {
        super(proxy, sslSocketFactory, connectTimeout, readTimeout);
    }

    @Override
    HttpURLConnection openConnection(final URL finalURL)
            throws IOException {
        if (!"https".equalsIgnoreCase(finalURL.getProtocol())) {
            throw new SSLException("[Managed Identity] The Service Fabric managed identity endpoint must use HTTPS.");
        }

        String thumbprint = AbstractManagedIdentitySource.getEnvironmentVariables()
                .getEnvironmentVariable(Constants.IDENTITY_SERVER_THUMBPRINT);
        if (StringHelper.isNullOrBlank(thumbprint)) {
            throw new SSLException("[Managed Identity] IDENTITY_SERVER_THUMBPRINT must be configured for Service Fabric managed identity.");
        }
        try {
            parseCertificateThumbprint(thumbprint);
        } catch (IllegalArgumentException e) {
            throw new SSLException("[Managed Identity] IDENTITY_SERVER_THUMBPRINT is invalid for Service Fabric managed identity.", e);
        }

        URLConnection connection;

        if (proxy != null) {
            connection = finalURL.openConnection(proxy);
        } else {
            connection = finalURL.openConnection();
        }

        if (!(connection instanceof HttpsURLConnection)) {
            throw new SSLException("[Managed Identity] The Service Fabric managed identity endpoint must provide an HTTPS connection.");
        }

        HttpsURLConnection httpsConnection = (HttpsURLConnection) connection;
        httpsConnection.setConnectTimeout(connectTimeout);
        httpsConnection.setReadTimeout(readTimeout);
        httpsConnection.setInstanceFollowRedirects(false);
        addTrustedCertificateThumbprint(httpsConnection, thumbprint);
        return httpsConnection;
    }

    /**
     *
     * Pins the specified HTTPS URL Connection to work against a specific server-side certificate with
     * the specified thumbprint only.
     *
     * @param httpsUrlConnection The https url connection to configure
     * @param certificateThumbprint The SHA-1 thumbprint of the leaf certificate, optionally separated by colons or whitespace
     */
    public static void addTrustedCertificateThumbprint(HttpsURLConnection httpsUrlConnection,
                                                       String certificateThumbprint) {
        final byte[] expectedThumbprint = parseCertificateThumbprint(certificateThumbprint);

        // Create a Trust manager that trusts only certificate with specified thumbprint.
        TrustManager[] certificateTrust = new TrustManager[]{new X509TrustManager() {
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[]{};
            }

            public void checkClientTrusted(X509Certificate[] certificates, String authenticationType)
                    throws CertificateException {
                throw new CertificateException("No client side certificate configured.");
            }

            public void checkServerTrusted(X509Certificate[] certificates, String authenticationType)
                    throws CertificateException {
                if (certificates == null || certificates.length == 0 || certificates[0] == null) {
                    throw new CertificateException("Did not receive any certificate from the server.");
                }

                // Only the leaf is authenticated by proof of private-key possession during TLS.
                try {
                    if (!matchesThumbprint(certificates[0], expectedThumbprint)) {
                        throw new CertificateException("Thumbprint of the server leaf certificate did not match the expected thumbprint.");
                    }
                } catch (NoSuchAlgorithmException e) {
                    throw new CertificateException("SHA-1 is unavailable for certificate thumbprint validation.", e);
                }
            }
        }
        };

        SSLSocketFactory sslSocketFactory;
        try {
            SSLContext sslContext = SSLContext.getInstance("TLS");
            sslContext.init(null, certificateTrust, null);
            sslSocketFactory = sslContext.getSocketFactory();
        } catch (NoSuchAlgorithmException | KeyManagementException e) {
            throw new IllegalStateException("Error creating pinned SSL context.", e);
        }

        httpsUrlConnection.setSSLSocketFactory(sslSocketFactory);
        // Service Fabric authenticates the peer by exact leaf-certificate pin rather than hostname.
        httpsUrlConnection.setHostnameVerifier((hostname, session) -> {
            if (session == null) {
                return false;
            }
            try {
                Certificate[] peerCertificates = session.getPeerCertificates();
                return peerCertificates != null
                        && peerCertificates.length > 0
                        && peerCertificates[0] instanceof X509Certificate
                        && matchesThumbprint((X509Certificate) peerCertificates[0], expectedThumbprint);
            } catch (SSLPeerUnverifiedException | CertificateEncodingException | NoSuchAlgorithmException e) {
                return false;
            }
        });
    }

    private static boolean matchesThumbprint(X509Certificate certificate, byte[] expectedThumbprint)
            throws CertificateEncodingException, NoSuchAlgorithmException {
        MessageDigest messageDigest = MessageDigest.getInstance("SHA-1"); // CodeQL [SM05136] Service Fabric supplies SHA-1 certificate thumbprints.
        return MessageDigest.isEqual(expectedThumbprint, messageDigest.digest(certificate.getEncoded()));
    }

    private static byte[] parseCertificateThumbprint(String certificateThumbprint) {
        if (certificateThumbprint == null) {
            throw new IllegalArgumentException("The server certificate thumbprint must be configured.");
        }
        String normalized = certificateThumbprint.replaceAll("[:\\s]", "");
        if (!normalized.matches("[0-9a-fA-F]{40}")) {
            throw new IllegalArgumentException("The server certificate thumbprint must contain exactly 40 hexadecimal digits.");
        }
        byte[] thumbprint = new byte[20];
        for (int i = 0; i < thumbprint.length; i++) {
            thumbprint[i] = (byte) Integer.parseInt(normalized.substring(i * 2, i * 2 + 2), 16);
        }
        return thumbprint;
    }
}
