// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

package com.microsoft.aad.msal4j;

import org.junit.jupiter.api.Test;

import java.net.HttpURLConnection;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MsalServiceExceptionFactoryTest {

    private static HttpResponse response(int statusCode, String body) {
        HttpResponse response = new HttpResponse();
        response.statusCode(statusCode);
        response.body(body);
        response.addHeader("Retry-After", "7");
        return response;
    }

    @Test
    void plainTextBody_keepsStatusCodeBodyAndHeaders() {
        MsalServiceException ex = MsalServiceExceptionFactory.fromHttpResponse(
                response(HttpStatus.HTTP_TOO_MANY_REQUESTS, "Too Many Requests"));

        assertEquals(AuthenticationErrorCode.UNKNOWN, ex.errorCode());
        assertEquals(HttpStatus.HTTP_TOO_MANY_REQUESTS, ex.statusCode());
        assertEquals(Collections.singletonList("7"), ex.headers().get("Retry-After"));
        assertTrue(ex.getMessage().contains("429"), ex.getMessage());
        assertTrue(ex.getMessage().contains("Too Many Requests"), ex.getMessage());
    }

    @Test
    void htmlBody_keepsStatusCodeAndBody() {
        MsalServiceException ex = MsalServiceExceptionFactory.fromHttpResponse(
                response(HttpStatus.HTTP_UNAVAILABLE, "<html><body>Service Unavailable</body></html>"));

        assertEquals(AuthenticationErrorCode.UNKNOWN, ex.errorCode());
        assertEquals(HttpStatus.HTTP_UNAVAILABLE, ex.statusCode());
        assertTrue(ex.getMessage().contains("Service Unavailable"), ex.getMessage());
    }

    @Test
    void jsonThatIsNotAnObject_keepsStatusCodeAndBody() {
        MsalServiceException ex = MsalServiceExceptionFactory.fromHttpResponse(
                response(HttpURLConnection.HTTP_BAD_GATEWAY, "[\"bad gateway\"]"));

        assertEquals(AuthenticationErrorCode.UNKNOWN, ex.errorCode());
        assertEquals(HttpURLConnection.HTTP_BAD_GATEWAY, ex.statusCode());
        assertTrue(ex.getMessage().contains("bad gateway"), ex.getMessage());
    }

    @Test
    void emptyBody_keepsStatusCodeAndHeaders() {
        MsalServiceException ex = MsalServiceExceptionFactory.fromHttpResponse(
                response(HttpStatus.HTTP_TOO_MANY_REQUESTS, ""));

        assertEquals(AuthenticationErrorCode.UNKNOWN, ex.errorCode());
        assertEquals(HttpStatus.HTTP_TOO_MANY_REQUESTS, ex.statusCode());
        assertEquals(Collections.singletonList("7"), ex.headers().get("Retry-After"));
        assertTrue(ex.getMessage().contains("with no response body"), ex.getMessage());
    }

    @Test
    void nullJsonBody_keepsStatusCodeAndHeaders() {
        MsalServiceException ex = MsalServiceExceptionFactory.fromHttpResponse(
                response(HttpStatus.HTTP_UNAVAILABLE, "null"));

        assertEquals(AuthenticationErrorCode.UNKNOWN, ex.errorCode());
        assertEquals(HttpStatus.HTTP_UNAVAILABLE, ex.statusCode());
        assertEquals(Collections.singletonList("7"), ex.headers().get("Retry-After"));
    }

    @Test
    void jsonWithoutErrorFields_keepsStatusCodeAndHeaders() {
        MsalServiceException ex = MsalServiceExceptionFactory.fromHttpResponse(
                response(HttpStatus.HTTP_INTERNAL_ERROR, "{\"message\":\"boom\"}"));

        assertEquals(AuthenticationErrorCode.UNKNOWN, ex.errorCode());
        assertEquals(HttpStatus.HTTP_INTERNAL_ERROR, ex.statusCode());
        assertEquals(Collections.singletonList("7"), ex.headers().get("Retry-After"));
        assertTrue(ex.getMessage().contains("boom"), ex.getMessage());
    }

    @Test
    void errorResponse_isUnchanged() {
        MsalServiceException ex = MsalServiceExceptionFactory.fromHttpResponse(response(HttpStatus.HTTP_BAD_REQUEST,
                "{\"error\":\"invalid_client\",\"error_description\":\"AADSTS7000215: bad secret\"}"));

        assertEquals("invalid_client", ex.errorCode());
        assertEquals(HttpStatus.HTTP_BAD_REQUEST, ex.statusCode());
        assertEquals("AADSTS7000215: bad secret", ex.getMessage());
    }
}
