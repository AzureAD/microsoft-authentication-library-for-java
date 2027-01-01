// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

package com.microsoft.aad.msal4j;

import org.apache.commons.io.IOUtils;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URI;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

class AuthorizationResponseHandlerTest {

    @ParameterizedTest
    @ValueSource(strings = {"error", "error_description"})
    void defaultErrorPageEscapesUntrustedFields(String field) throws Exception {
        String payload = "<script>document.title='MSAL_LOCAL_REGRESSION'</script>"
                + "<img src=x onerror=\"document.title='MSAL_EVENT_REGRESSION'\">"
                + "&lt;svg onload=alert(1)&gt;";
        String escaped = "&lt;script&gt;document.title=&#39;MSAL_LOCAL_REGRESSION&#39;&lt;/script&gt;"
                + "&lt;img src=x onerror=&quot;document.title=&#39;MSAL_EVENT_REGRESSION&#39;&quot;&gt;"
                + "&amp;lt;svg onload=alert(1)&amp;gt;";
        for (SystemBrowserOptions options : new SystemBrowserOptions[]{
                null, SystemBrowserOptions.builder().build()}) {
            for (String state : new String[]{"", "&state=incorrect-state"}) {
                String body = field.equals("error") ? "error=" + encode(payload)
                        : "error=access_denied&error_description=" + encode(payload);
                Response response = post(body + state, options);

                assertHtmlHeaders(response, true);
                assertTrue(response.body.contains(escaped), response.body);
                assertFalse(response.body.contains("<script>"), response.body);
                assertFalse(response.body.contains("<img"), response.body);
                assertEquals(payload, field.equals("error") ? response.result.error()
                        : response.result.errorDescription());
            }
        }
    }

    @Test
    void normalErrorDetailsRemainReadableAndUnchangedInResult() throws Exception {
        String description = "User's choice \"cancel\" & retry <later> \u00e9";
        Response response = post("error=access_denied&error_description=" + encode(description), null);

        assertTrue(response.body.contains("error access_denied error_description: "
                + "User&#39;s choice &quot;cancel&quot; &amp; retry &lt;later&gt; \u00e9"));
        assertEquals(description, response.result.errorDescription());
        assertEquals(AuthorizationResult.AuthorizationStatus.ProtocolError, response.result.status());
    }

    @Test
    void readsRawUtf8RegardlessOfPlatformEncoding() throws Exception {
        Response response = post("error=access_denied&error_description=caf\u00e9", null);
        assertEquals("caf\u00e9", response.result.errorDescription());
        assertTrue(response.body.contains("caf\u00e9"));
    }

    @Test
    void missingDescriptionUsesDefaultText() throws Exception {
        Response response = post("error=access_denied", null);

        assertTrue(response.body.contains("error access_denied error_description: No description available"));
        assertNull(response.result.errorDescription());
    }

    @Test
    void emptyResponseUsesStaticUnknownErrorDetails() throws Exception {
        Response response = post("", null);

        assertEquals(200, response.status);
        assertTrue(response.body.contains(AuthenticationErrorCode.INVALID_AUTHORIZATION_RESULT));
        assertEquals(AuthorizationResult.AuthorizationStatus.UnknownError, response.result.status());
    }

    @Test
    void customErrorHtmlIsNotEscapedOrInterpolated() throws Exception {
        String customHtml = "<html><body><b>Application error</b> {0} {1}</body></html>";
        Response response = post("error=" + encode("<script>unexpected()</script>"),
                SystemBrowserOptions.builder().htmlMessageError(customHtml).build());

        assertHtmlHeaders(response, false);
        assertEquals(customHtml, response.body);
    }

    @Test
    void errorRedirectWithoutCustomHtmlPreservesResult() throws Exception {
        URI redirect = new URI("http://localhost/error");
        Response response = post("error=access_denied",
                SystemBrowserOptions.builder().browserRedirectError(redirect).build());

        assertRedirect(response, redirect.toString());
        assertEquals("access_denied", response.result.error());
    }

    @Test
    void errorRedirectTakesPrecedenceOverHtml() throws Exception {
        String redirect = "http://localhost/error";
        Response response = post("error=" + encode("<script>unexpected()</script>"),
                SystemBrowserOptions.builder().browserRedirectError(new URI(redirect))
                        .htmlMessageError("<b>Custom error</b>").build());

        assertRedirect(response, redirect);
    }

    @Test
    void successfulAuthorizationPreservesCodeStateAndCustomHtml() throws Exception {
        Response defaultResponse = post("code=synthetic-code&state=synthetic-state", null);
        assertHtmlHeaders(defaultResponse, true);
        assertTrue(defaultResponse.body.contains("Authentication complete."));
        assertEquals("synthetic-code", defaultResponse.result.code());
        assertEquals("synthetic-state", defaultResponse.result.state());
        assertEquals(AuthorizationResult.AuthorizationStatus.Success, defaultResponse.result.status());

        String customHtml = "<html><body><b>Done</b></body></html>";
        Response customResponse = post("code=synthetic-code&state=synthetic-state",
                SystemBrowserOptions.builder().htmlMessageSuccess(customHtml).build());
        assertHtmlHeaders(customResponse, false);
        assertEquals(customHtml, customResponse.body);
    }

    @Test
    void successRedirectTakesPrecedenceOverHtml() throws Exception {
        String redirect = "http://localhost/success";
        Response response = post("code=synthetic-code&state=synthetic-state",
                SystemBrowserOptions.builder().browserRedirectSuccess(new URI(redirect))
                        .htmlMessageSuccess("<b>Custom success</b>").build());

        assertRedirect(response, redirect);
    }

    private static void assertHtmlHeaders(Response response, boolean defaultHtml) {
        assertEquals(200, response.status);
        assertEquals("text/html; charset=UTF-8", response.contentType);
        assertEquals("nosniff", response.contentTypeOptions);
        assertEquals("no-store", response.cacheControl);
        assertEquals(defaultHtml ? "default-src 'none'; frame-ancestors 'none'" : null, response.csp);
    }

    private static void assertRedirect(Response response, String redirect) {
        assertEquals(302, response.status);
        assertNull(response.contentTypeOptions);
        assertNull(response.cacheControl);
        assertNull(response.csp);
        assertEquals(redirect, response.location);
        assertEquals("", response.body);
    }

    private static String encode(String value) throws Exception {
        return URLEncoder.encode(value, "UTF-8");
    }

    private static Response post(String body, SystemBrowserOptions options) throws Exception {
        LinkedBlockingQueue<AuthorizationResult> queue = new LinkedBlockingQueue<>();
        HttpListener listener = new HttpListener();
        HttpURLConnection connection = null;
        try {
            listener.startListener(0, new AuthorizationResponseHandler(queue, options));
            URL url = new URI("http", null, InetAddress.getLoopbackAddress().getHostAddress(),
                    listener.port(), "/", null, null).toURL();
            connection = (HttpURLConnection) url.openConnection();
            connection.setConnectTimeout(5000);
            connection.setReadTimeout(5000);
            connection.setInstanceFollowRedirects(false);
            connection.setRequestMethod("POST");
            connection.setRequestProperty("Content-Type", "application/x-www-form-urlencoded");
            connection.setDoOutput(true);
            byte[] request = body.getBytes(StandardCharsets.UTF_8);
            connection.setFixedLengthStreamingMode(request.length);
            try (OutputStream output = connection.getOutputStream()) {
                output.write(request);
            }

            Response response = new Response();
            response.status = connection.getResponseCode();
            response.contentType = connection.getHeaderField("Content-Type");
            response.contentTypeOptions = connection.getHeaderField("X-Content-Type-Options");
            response.cacheControl = connection.getHeaderField("Cache-Control");
            response.csp = connection.getHeaderField("Content-Security-Policy");
            response.location = connection.getHeaderField("Location");
            try (InputStream input = connection.getInputStream()) {
                response.body = IOUtils.toString(input, StandardCharsets.UTF_8);
            }
            response.result = queue.poll(5, TimeUnit.SECONDS);
            assertNotNull(response.result);
            return response;
        } finally {
            if (connection != null) {
                connection.disconnect();
            }
            listener.stopListener();
        }
    }

    private static class Response {
        int status;
        String contentType;
        String contentTypeOptions;
        String cacheControl;
        String csp;
        String location;
        String body;
        AuthorizationResult result;
    }
}
