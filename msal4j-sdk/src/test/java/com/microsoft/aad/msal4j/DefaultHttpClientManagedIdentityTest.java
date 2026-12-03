// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

package com.microsoft.aad.msal4j;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedStatic;

import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedKeyManager;
import javax.net.ssl.X509TrustManager;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Collections;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class DefaultHttpClientManagedIdentityTest {

    @TempDir
    static Path directory;

    private static KeyStore legitimate;
    private static KeyStore rogue;
    private static final char[] PASSWORD = "test-password".toCharArray();
    private static final String SECRET = "dummy-service-fabric-secret";

    @BeforeAll
    static void generateCertificates() throws Exception {
        legitimate = generateCertificate("legitimate");
        rogue = generateCertificate("rogue");
    }

    @ParameterizedTest
    @CsvSource({"true,false", "true,true", "false,false", "false,true"})
    void send_authenticatesOnlyTheLeaf(boolean matchingLeaf, boolean appendOtherCertificate) throws Exception {
        KeyStore identity = matchingLeaf ? legitimate : rogue;
        X509Certificate leaf = certificate(identity);
        X509Certificate[] chain = appendOtherCertificate
                ? new X509Certificate[]{leaf, certificate(matchingLeaf ? rogue : legitimate)}
                : new X509Certificate[]{leaf};
        AtomicBoolean secretReceived = new AtomicBoolean();
        HttpsServer server = server(context(identity, chain));
        server.createContext("/", exchange -> {
            secretReceived.set(SECRET.equals(exchange.getRequestHeaders().getFirst("secret")));
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        server.start();
        try {
            // Deliberately use a hostname absent from the certificate: the exact leaf pin is the identity.
            URL endpoint = endpoint(server);
            String pin = thumbprint(certificate(legitimate)).toUpperCase(Locale.ROOT);
            pin = " \t" + pin.replaceAll("(..)(?!$)", "$1: ") + "\r\n";
            IEnvironmentVariables environment = environment(pin);
            try (MockedStatic<AbstractManagedIdentitySource> source = mockStatic(AbstractManagedIdentitySource.class)) {
                source.when(AbstractManagedIdentitySource::getEnvironmentVariables).thenReturn(environment);
                DefaultHttpClientManagedIdentity client = client();
                HttpRequest request = new HttpRequest(HttpMethod.GET, endpoint.toString(),
                        Collections.singletonMap("secret", SECRET));
                if (matchingLeaf) {
                    assertEquals(200, client.send(request).statusCode());
                    assertTrue(secretReceived.get());
                } else {
                    SSLException exception = assertThrows(SSLException.class, () -> client.send(request));
                    Throwable cause = exception;
                    while (cause.getCause() != null) {
                        cause = cause.getCause();
                    }
                    assertInstanceOf(CertificateException.class, cause);
                    assertFalse(secretReceived.get(), "No HTTP credential may be sent after a pin mismatch");
                }
            }
        } finally {
            server.stop(0);
        }
    }

    @ParameterizedTest
    @ValueSource(ints = {301, 302, 303, 307, 308})
    void send_doesNotForwardSecretsOnRedirect(int status) throws Exception {
        SSLContext context = context(legitimate, new X509Certificate[]{certificate(legitimate)});
        AtomicBoolean targetReached = new AtomicBoolean();
        AtomicBoolean secretReceived = new AtomicBoolean();
        HttpsServer target = server(context);
        target.createContext("/", exchange -> {
            targetReached.set(true);
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        HttpsServer origin = server(context);
        // Different port with the same valid pin on loopback, so TLS or IPv6 lookup cannot mask a redirect-policy failure.
        String location = endpoint(target).toString();
        origin.createContext("/", exchange -> {
            secretReceived.set(SECRET.equals(exchange.getRequestHeaders().getFirst("secret")));
            exchange.getResponseHeaders().set("Location", location);
            exchange.sendResponseHeaders(status, -1);
            exchange.close();
        });
        try {
            target.start();
            origin.start();
            IEnvironmentVariables environment = environment(thumbprint(certificate(legitimate)));
            try (MockedStatic<AbstractManagedIdentitySource> source = mockStatic(AbstractManagedIdentitySource.class)) {
                source.when(AbstractManagedIdentitySource::getEnvironmentVariables).thenReturn(environment);
                HttpRequest request = new HttpRequest(HttpMethod.GET, endpoint(origin).toString(),
                        Collections.singletonMap("secret", SECRET));
                assertEquals(status, client().send(request).statusCode());
                assertTrue(secretReceived.get());
                assertFalse(targetReached.get(), "Redirect targets must never receive a request");
            }
        } finally {
            origin.stop(0);
            target.stop(0);
        }
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {" ", "\t", "00", "gggggggggggggggggggggggggggggggggggggggg"})
    void openConnection_rejectsMissingOrMalformedPinBeforeOpeningConnection(String pin) throws Exception {
        URL url = mock(URL.class);
        when(url.getProtocol()).thenReturn("https");
        IEnvironmentVariables environment = environment(pin);
        try (MockedStatic<AbstractManagedIdentitySource> source = mockStatic(AbstractManagedIdentitySource.class)) {
            source.when(AbstractManagedIdentitySource::getEnvironmentVariables).thenReturn(environment);
            assertThrows(SSLException.class, () -> client().openConnection(url));
            verify(url, never()).openConnection();
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"http", "file", "ftp"})
    void openConnection_rejectsNonHttpsBeforeOpeningConnection(String protocol) throws Exception {
        URL url = mock(URL.class);
        when(url.getProtocol()).thenReturn(protocol);
        assertThrows(SSLException.class, () -> client().openConnection(url));
        verify(url, never()).openConnection();
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {" ", "00", "000000000000000000000000000000000000000000",
            "gggggggggggggggggggggggggggggggggggggggg"})
    void addTrustedCertificateThumbprint_rejectsMalformedPinWithoutWeakeningTls(String pin) {
        HttpsURLConnection connection = mock(HttpsURLConnection.class);
        assertThrows(IllegalArgumentException.class,
                () -> DefaultHttpClientManagedIdentity.addTrustedCertificateThumbprint(connection, pin));
        verifyNoInteractions(connection);
    }

    @Test
    void trustManager_rejectsMissingAndUnencodableLeafWithCertificateException() throws Exception {
        SSLContext context = mock(SSLContext.class);
        when(context.getSocketFactory()).thenReturn(mock(SSLSocketFactory.class));
        try (MockedStatic<SSLContext> contexts = mockStatic(SSLContext.class)) {
            contexts.when(() -> SSLContext.getInstance("TLS")).thenReturn(context);
            DefaultHttpClientManagedIdentity.addTrustedCertificateThumbprint(
                    mock(HttpsURLConnection.class), thumbprint(certificate(legitimate)));
        }
        ArgumentCaptor<TrustManager[]> managers = ArgumentCaptor.forClass(TrustManager[].class);
        verify(context).init(isNull(), managers.capture(), isNull());
        X509TrustManager manager = (X509TrustManager) managers.getValue()[0];
        assertThrows(CertificateException.class, () -> manager.checkServerTrusted(null, "RSA"));
        assertThrows(CertificateException.class, () -> manager.checkServerTrusted(new X509Certificate[0], "RSA"));
        assertThrows(CertificateException.class,
                () -> manager.checkServerTrusted(new X509Certificate[]{null}, "RSA"));
        X509Certificate unencodable = mock(X509Certificate.class);
        when(unencodable.getEncoded()).thenThrow(new CertificateEncodingException("Invalid certificate"));
        assertThrows(CertificateException.class,
                () -> manager.checkServerTrusted(new X509Certificate[]{unencodable}, "RSA"));
    }

    @Test
    void hostnameVerifier_acceptsOnlyMatchingLeafCertificate() throws Exception {
        HttpsURLConnection connection = mock(HttpsURLConnection.class);
        X509Certificate legitCert = certificate(legitimate);
        X509Certificate rogueCert = certificate(rogue);
        DefaultHttpClientManagedIdentity.addTrustedCertificateThumbprint(connection, thumbprint(legitCert));

        ArgumentCaptor<HostnameVerifier> verifierCaptor = ArgumentCaptor.forClass(HostnameVerifier.class);
        verify(connection).setHostnameVerifier(verifierCaptor.capture());
        HostnameVerifier verifier = verifierCaptor.getValue();

        assertTrue(verifier.verify("unrelated-host", sessionWith(new Certificate[]{legitCert})));
        assertTrue(verifier.verify("unrelated-host", sessionWith(new Certificate[]{legitCert, rogueCert})));

        assertFalse(verifier.verify("unrelated-host", null));
        assertFalse(verifier.verify("unrelated-host", sessionWith(null)));
        assertFalse(verifier.verify("unrelated-host", sessionWith(new Certificate[0])));
        assertFalse(verifier.verify("unrelated-host", sessionWith(new Certificate[]{null})));
        assertFalse(verifier.verify("unrelated-host", sessionWith(new Certificate[]{rogueCert})));
        assertFalse(verifier.verify("unrelated-host", sessionWith(new Certificate[]{rogueCert, legitCert})));
        assertFalse(verifier.verify("unrelated-host", sessionWith(new Certificate[]{mock(Certificate.class)})));

        SSLSession unverifiedSession = mock(SSLSession.class);
        when(unverifiedSession.getPeerCertificates()).thenThrow(new SSLPeerUnverifiedException("Unverified"));
        assertFalse(verifier.verify("unrelated-host", unverifiedSession));

        X509Certificate unencodable = mock(X509Certificate.class);
        when(unencodable.getEncoded()).thenThrow(new CertificateEncodingException("Invalid certificate"));
        assertFalse(verifier.verify("unrelated-host", sessionWith(new Certificate[]{unencodable})));
    }

    private static SSLSession sessionWith(Certificate[] certificates) throws Exception {
        SSLSession session = mock(SSLSession.class);
        when(session.getPeerCertificates()).thenReturn(certificates);
        return session;
    }

    private static DefaultHttpClientManagedIdentity client() {
        return new DefaultHttpClientManagedIdentity(null, null, 5000, 5000);
    }

    private static IEnvironmentVariables environment(String pin) {
        IEnvironmentVariables environment = mock(IEnvironmentVariables.class);
        when(environment.getEnvironmentVariable(Constants.IDENTITY_SERVER_THUMBPRINT)).thenReturn(pin);
        return environment;
    }

    private static URL endpoint(HttpsServer server) throws Exception {
        return new URL("https://127.0.0.1:" + server.getAddress().getPort() + "/");
    }

    private static HttpsServer server(SSLContext context) throws Exception {
        HttpsServer server = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(context));
        return server;
    }

    private static X509Certificate certificate(KeyStore keyStore) throws Exception {
        return (X509Certificate) keyStore.getCertificate("server");
    }

    private static String thumbprint(X509Certificate certificate) throws Exception {
        StringBuilder pin = new StringBuilder();
        for (byte value : MessageDigest.getInstance("SHA-1").digest(certificate.getEncoded())) {
            pin.append(String.format("%02x", value & 0xff));
        }
        return pin.toString();
    }

    private static KeyStore generateCertificate(String name) throws Exception {
        Path javaHome = Paths.get(System.getProperty("java.home"));
        if ("jre".equalsIgnoreCase(javaHome.getFileName().toString())) {
            javaHome = javaHome.getParent();
        }
        Path keytool = javaHome.resolve("bin").resolve(
                System.getProperty("os.name").startsWith("Windows") ? "keytool.exe" : "keytool");
        Path path = directory.resolve(name + ".p12");
        Path log = directory.resolve(name + ".log");
        Process generator = new ProcessBuilder(keytool.toString(), "-genkeypair", "-alias", "server",
                "-keystore", path.toString(), "-storetype", "PKCS12",
                "-storepass", new String(PASSWORD), "-keypass", new String(PASSWORD),
                "-keyalg", "RSA", "-keysize", "2048", "-validity", "2",
                "-dname", "CN=" + name, "-noprompt")
                .redirectErrorStream(true).redirectOutput(log.toFile()).start();
        try {
            assertTrue(generator.waitFor(30, TimeUnit.SECONDS), "Test certificate generation timed out");
            assertEquals(0, generator.exitValue(), new String(Files.readAllBytes(log), StandardCharsets.UTF_8));
        } finally {
            if (generator.isAlive()) {
                generator.destroyForcibly();
            }
        }
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (InputStream input = Files.newInputStream(path)) {
            keyStore.load(input, PASSWORD);
        }
        return keyStore;
    }

    private static SSLContext context(KeyStore identity, X509Certificate[] chain) throws Exception {
        PrivateKey key = (PrivateKey) identity.getKey("server", PASSWORD);
        X509ExtendedKeyManager manager = new X509ExtendedKeyManager() {
            public String[] getClientAliases(String keyType, Principal[] issuers) { return null; }
            public String chooseClientAlias(String[] keyTypes, Principal[] issuers, Socket socket) { return null; }
            public String[] getServerAliases(String keyType, Principal[] issuers) {
                return "RSA".equals(keyType) ? new String[]{"server"} : null;
            }
            public String chooseServerAlias(String keyType, Principal[] issuers, Socket socket) {
                return "RSA".equals(keyType) ? "server" : null;
            }
            public String chooseEngineServerAlias(String keyType, Principal[] issuers, SSLEngine engine) {
                return chooseServerAlias(keyType, issuers, null);
            }
            public X509Certificate[] getCertificateChain(String alias) { return chain; }
            public PrivateKey getPrivateKey(String alias) { return key; }
        };
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(new KeyManager[]{manager}, null, null);
        return context;
    }
}
