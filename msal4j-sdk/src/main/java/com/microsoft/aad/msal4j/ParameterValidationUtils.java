// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

package com.microsoft.aad.msal4j;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Set;

class ParameterValidationUtils {

    static URI validateEndpointUri(String endpoint) {
        if (endpoint != null && !endpoint.isEmpty()) {
            boolean invalidCharacter = endpoint.codePoints().anyMatch(c ->
                    Character.isWhitespace(c) || Character.isSpaceChar(c) || Character.isISOControl(c));
            if (!invalidCharacter) {
                try {
                    URI uri = new URI(endpoint);
                    if ("https".equalsIgnoreCase(uri.getScheme()) && uri.getHost() != null
                            && uri.getRawUserInfo() == null && uri.getRawFragment() == null
                            && uri.getPort() <= 65535) {
                        return uri;
                    }
                } catch (URISyntaxException ignored) {
                    // Invalid discovery endpoints must not reach HTTP or browser execution.
                }
            }
        }
        throw new MsalClientException("Endpoint must be a valid absolute HTTPS URI without whitespace, userinfo, or fragments",
                AuthenticationErrorCode.INVALID_ENDPOINT_URI);
    }

    static void validateNotBlank(String name, String value) {
        if (StringHelper.isBlank(value)) {
            throw new IllegalArgumentException(name + " is null or empty");
        }
    }

    static void validateNotNull(String name, Object obj) {
        if (obj == null) {
            throw new IllegalArgumentException(name + " is null");
        }
    }

    static void validateNotEmpty(String name, Set<String> set) {
        if (set == null || set.isEmpty()) {
            throw new IllegalArgumentException(name + " is null or empty");
        }
    }

    static void validateNotEmpty(String name, char[] arr) {
        if (arr == null || arr.length == 0) {
            throw new IllegalArgumentException(name + " is null or empty");
        }
    }
}
