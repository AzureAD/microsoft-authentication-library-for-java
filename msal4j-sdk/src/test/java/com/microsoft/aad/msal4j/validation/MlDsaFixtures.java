// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

package com.microsoft.aad.msal4j.validation;

import com.microsoft.aad.msal4j.*;
import com.nimbusds.jwt.SignedJWT;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Assumptions;

import javax.security.auth.x500.X500Principal;
import java.math.BigInteger;
import java.net.URLDecoder;
import java.security.*;
import java.security.cert.X509Certificate;
import java.security.spec.X509EncodedKeySpec;
import java.util.*;

/** Disposable credentials and an independent verifier shared with the packaged-JAR consumer. */
public final class MlDsaFixtures {
    public static final Provider INDEPENDENT = new BouncyCastleProvider();
    public static final String[] ALGORITHMS = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"};

    public static Signature independentVerifier(String algorithm, X509Certificate leaf) throws Exception {
        Signature verifier = Signature.getInstance(algorithm, INDEPENDENT);
        verifier.initVerify(KeyFactory.getInstance(algorithm, INDEPENDENT)
                .generatePublic(new X509EncodedKeySpec(leaf.getPublicKey().getEncoded())));
        return verifier;
    }

    public static void requireCapableRuntime() throws Exception {
        try {
            Signature.getInstance("ML-DSA-44");
        } catch (NoSuchAlgorithmException e) {
            if (Boolean.getBoolean("msal.requireMlDsa")) throw e;
            Assumptions.assumeTrue(false, "Requires configured ML-DSA provider");
        }
    }

    public static X509Certificate certificate(KeyPair subject, KeyPair issuer, String algorithm) throws Exception {
        return certificate(subject, issuer, algorithm, null);
    }

    static X509Certificate certificate(KeyPair subject, KeyPair issuer, String algorithm, Integer usage) throws Exception {
        X500Principal name = new X500Principal("CN=ephemeral-issuer");
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(name,
                new BigInteger(80, new SecureRandom()), new Date(0), new Date(4102444800000L),
                subject == issuer ? name : new X500Principal("CN=ephemeral-client"), subject.getPublic());
        if (usage != null) builder.addExtension(Extension.keyUsage, true, new KeyUsage(usage));
        return new JcaX509CertificateConverter().getCertificate(builder.build(
                new JcaContentSignerBuilder(algorithm).build(issuer.getPrivate())));
    }

    public static SignedJWT outgoing(HttpRequest request) throws Exception {
        for (String field : request.body().split("&")) {
            if (field.startsWith("client_assertion=")) return SignedJWT.parse(URLDecoder.decode(field.substring(17), "UTF-8"));
        }
        throw new AssertionError("Missing client_assertion");
    }

    static ConfidentialClientApplication app(IClientCertificate credential, boolean chain, IHttpClient transport) throws Exception {
        return ConfidentialClientApplication.builder("client", credential).authority("https://login.microsoftonline.com/tenant")
                .instanceDiscovery(false).validateAuthority(false).sendX5c(chain).httpClient(transport).build();
    }

    static HttpResponse success(int number) {
        return new HttpResponse().statusCode(200).body("{\"access_token\":\"test-" + number +
                "\",\"token_type\":\"Bearer\",\"expires_in\":3600}");
    }

    private MlDsaFixtures() {}
}
