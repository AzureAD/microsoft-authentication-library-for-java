// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

package com.microsoft.aad.msal4j;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.BlockingQueue;
import java.util.stream.Collectors;

class AuthorizationResponseHandler implements HttpHandler {

    private static final Logger LOG = LoggerFactory.getLogger(AuthorizationResponseHandler.class);

    private static final String DEFAULT_SUCCESS_MESSAGE = "<html><head><title>Authentication Complete</title></head>" +
            "  <body> Authentication complete. You can close the browser and return to the application." +
            "  </body></html>";

    private static final String DEFAULT_FAILURE_MESSAGE = "<html><head><title>Authentication Failed</title></head> " +
            "<body> Authentication failed. You can return to the application. Feel free to close this browser tab. " +
            "</br></br></br></br> Error details: error {0} error_description: {1} </body> </html>";

    private BlockingQueue<AuthorizationResult> authorizationResultQueue;
    private SystemBrowserOptions systemBrowserOptions;

    AuthorizationResponseHandler(BlockingQueue<AuthorizationResult> authorizationResultQueue,
                                 SystemBrowserOptions systemBrowserOptions) {
        this.authorizationResultQueue = authorizationResultQueue;
        this.systemBrowserOptions = systemBrowserOptions;
    }

    @Override
    public void handle(HttpExchange httpExchange) throws IOException {
        try {
            if (!httpExchange.getRequestURI().getPath().equalsIgnoreCase("/")) {
                httpExchange.sendResponseHeaders(HttpStatus.HTTP_OK, 0);
                return;
            }
            String responseBody = new BufferedReader(new InputStreamReader(
                    httpExchange.getRequestBody(), StandardCharsets.UTF_8)).lines().collect(Collectors.joining("\n"));

            AuthorizationResult result = AuthorizationResult.fromResponseBody(responseBody);
            sendResponse(httpExchange, result);
            authorizationResultQueue.put(result);

        } catch (InterruptedException ex) {
            LOG.error("Error reading response from socket: {}", ex.getMessage());
            throw new MsalClientException(ex);
        } finally {
            httpExchange.close();
        }
    }

    private void sendResponse(HttpExchange httpExchange, AuthorizationResult result)
            throws IOException {

        switch (result.status()) {
            case Success:
                sendSuccessResponse(httpExchange);
                break;
            case ProtocolError:
            case UnknownError:
                sendErrorResponse(httpExchange, result);
                break;
        }
    }

    private void sendSuccessResponse(HttpExchange httpExchange) throws IOException {
        if (systemBrowserOptions == null || systemBrowserOptions.browserRedirectSuccess() == null) {
            String customHtml = systemBrowserOptions == null ? null : systemBrowserOptions.htmlMessageSuccess();
            boolean isDefaultHtml = customHtml == null;
            send200Response(httpExchange, isDefaultHtml ? DEFAULT_SUCCESS_MESSAGE : customHtml, isDefaultHtml);
        } else {
            send302Response(httpExchange, systemBrowserOptions().browserRedirectSuccess().toString());
        }
    }

    private void sendErrorResponse(HttpExchange httpExchange, AuthorizationResult result) throws IOException {
        String response = systemBrowserOptions == null ? null : systemBrowserOptions.htmlMessageError();
        boolean isDefaultHtml = response == null;

        // Format the message with actual error details if using default message
        if (isDefaultHtml) {
            String errorCode = result.error() != null ? result.error() : "unknown";
            String errorDescription = result.errorDescription() != null ? result.errorDescription() : "No description available";
            response = java.text.MessageFormat.format(DEFAULT_FAILURE_MESSAGE,
                    escapeHtmlText(errorCode), escapeHtmlText(errorDescription));
            LOG.error("Error details: error {} error_description: {}", errorCode, errorDescription);
        }

        if (systemBrowserOptions == null || systemBrowserOptions.browserRedirectError() == null) {
            send200Response(httpExchange, response, isDefaultHtml);
        } else {
            send302Response(httpExchange, systemBrowserOptions().browserRedirectError().toString());
        }
    }

    // Only for HTML text nodes, not JavaScript or URL contexts.
    private static String escapeHtmlText(String value) {
        return value.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&#39;");
    }

    private void send302Response(HttpExchange httpExchange, String redirectUri) throws IOException {
        Headers responseHeaders = httpExchange.getResponseHeaders();
        responseHeaders.set("Location", redirectUri);
        httpExchange.sendResponseHeaders(HttpStatus.HTTP_FOUND, 0);
    }

    private void send200Response(HttpExchange httpExchange, String response, boolean isDefaultHtml) throws IOException {
        byte[] responseBytes = response.getBytes(StandardCharsets.UTF_8);
        Headers headers = httpExchange.getResponseHeaders();
        headers.set("Content-Type", "text/html; charset=UTF-8");
        headers.set("X-Content-Type-Options", "nosniff");
        headers.set("Cache-Control", "no-store");
        if (isDefaultHtml) {
            headers.set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'");
        }
        httpExchange.sendResponseHeaders(HttpStatus.HTTP_OK, responseBytes.length);
        OutputStream os = httpExchange.getResponseBody();
        os.write(responseBytes);
        os.close();
    }

    BlockingQueue<AuthorizationResult> authorizationResultQueue() {
        return this.authorizationResultQueue;
    }

    SystemBrowserOptions systemBrowserOptions() {
        return this.systemBrowserOptions;
    }
}
