// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

package com.microsoft.aad.msal4j;

import java.io.IOException;
import java.io.InputStream;
import java.security.*;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.function.Function;

import static com.microsoft.aad.msal4j.ParameterValidationUtils.validateNotNull;

/**
 * Factory for creating client credentials used in confidential client flows. For more details, see
 * https://aka.ms/msal4j-client-credentials
 */
public class ClientCredentialFactory {

    /**
     * Static method to create a {@link ClientSecret} instance from a client secret
     *
     * @param secret secret of application requesting a token
     * @return {@link ClientSecret}
     */
    public static IClientSecret createFromSecret(String secret) {
        return new ClientSecret(secret);
    }

    /**
     * Static method to create a {@link ClientCertificate} instance from a password-protected certificate.
     *
     * The keystore provider must support the certificate and private-key encoding,
     * including for ML-DSA credentials.
     * @param pkcs12Certificate InputStream containing PKCS12 formatted certificate
     * @param password          certificate password
     * @return {@link ClientCertificate}
     * @throws CertificateException
     * @throws UnrecoverableKeyException
     * @throws NoSuchAlgorithmException
     * @throws KeyStoreException
     * @throws NoSuchProviderException
     * @throws IOException
     */
    public static IClientCertificate createFromCertificate(final InputStream pkcs12Certificate, final String password)
            throws CertificateException, UnrecoverableKeyException, NoSuchAlgorithmException,
            KeyStoreException, NoSuchProviderException, IOException {
        return ClientCertificate.create(pkcs12Certificate, password);
    }

    /**
     * Static method to create a {@link ClientCertificate} instance from a private key/public certificate pair.
     *
     * Automatically signs RS256 for RSA certificates or ES256/ES384/ES512 for named
     * P-256/P-384/P-521 EC leaf certificates, or ML-DSA-44/65/87 for matching
     * ML-DSA leaf certificates on capable JCA providers. EC and ML-DSA keys must match the leaf.
     * EC KeyUsage that permits only key agreement cannot sign assertions. ML-DSA KeyUsage,
     * if present, must permit signing and must not permit encipherment or key agreement.
     *
     * @param key                  private key to sign the assertion (including non-exportable keys)
     * @param publicKeyCertificate x509 leaf certificate used for thumbprint and algorithm selection
     * @return {@link ClientCertificate}
     */
    public static IClientCertificate createFromCertificate(final PrivateKey key, final X509Certificate publicKeyCertificate) {
        validateNotNull("publicKeyCertificate", publicKeyCertificate);

        return ClientCertificate.create(key, publicKeyCertificate);
    }

    /**
     * Static method to create a {@link ClientCertificate} instance from a certificate chain.
     *
     * Supports RSA, named P-256/P-384/P-521 EC, and ML-DSA leaf certificates as above.
     *
     * @param key                       private key to sign the assertion.
     * @param publicKeyCertificateChain ordered with the user's certificate first followed by zero or more certificate authorities
     * @return {@link ClientCertificate}
     */
    public static IClientCertificate createFromCertificateChain(PrivateKey key, List<X509Certificate> publicKeyCertificateChain) {
        if (key == null || publicKeyCertificateChain == null || publicKeyCertificateChain.isEmpty()) {
            throw new IllegalArgumentException("null or empty input parameter");
        }
        return new ClientCertificate(key, publicKeyCertificateChain);
    }

    /**
     * Static method to create a {@link ClientAssertion} instance from a JWT token encoded as a base64 URL encoded string.
     *
     * @param clientAssertion JWT token encoded as a base64 URL encoded string
     * @return {@link ClientAssertion}
     */
    public static IClientAssertion createFromClientAssertion(String clientAssertion) {
        return new ClientAssertion(clientAssertion);
    }

    /**
     * Static method to create a {@link ClientAssertion} instance from a provided Callable.
     * The callable will be invoked each time the assertion is needed, allowing for dynamic
     * generation of assertions.
     *
     * @param callable Callable that produces a JWT token encoded as a base64 URL encoded string
     * @return {@link ClientAssertion} that will invoke the callable each time assertion() is called
     * @throws NullPointerException if callable is null
     */
    public static IClientAssertion createFromCallback(Callable<String> callable) {
        if (callable == null) {
            throw new NullPointerException("callable");
        }

        return new ClientAssertion(callable);
    }

    /**
     * Static method to create a {@link ClientAssertion} instance from a provided Function that
     * receives {@link AssertionRequestOptions} context. The function will be invoked each time
     * the assertion is needed, allowing for dynamic generation of assertions based on the
     * request context (such as the FMI path in agent identity scenarios).
     *
     * @param assertionProvider Function that receives {@link AssertionRequestOptions} and produces
     *                          a JWT token encoded as a base64 URL encoded string
     * @return {@link ClientAssertion} that will invoke the function each time assertion() is called
     * @throws NullPointerException if assertionProvider is null
     */
    public static IClientAssertion createFromCallback(Function<AssertionRequestOptions, String> assertionProvider) {
        if (assertionProvider == null) {
            throw new NullPointerException("assertionProvider");
        }

        return new ClientAssertion(assertionProvider);
    }
}
