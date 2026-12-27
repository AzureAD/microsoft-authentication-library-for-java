// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

package com.microsoft.aad.msal4j;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

class MsalServiceExceptionFactory {

    private MsalServiceExceptionFactory() {
    }

    static MsalServiceException fromHttpResponse(IHttpResponse response) {
        String responseBody = response.body();
        if (StringHelper.isBlank(responseBody)) {
            return unknownServiceException(response, String.format(
                    "Unknown service exception. Http request returned status code %s with no response body",
                    response.statusCode()));
        }

        ErrorResponse errorResponse;
        try {
            errorResponse = JsonHelper.convertJsonStringToJsonSerializableObject(responseBody, ErrorResponse::fromJson);
        } catch (MsalJsonParsingException e) {
            // Not every error comes from the identity service in the documented JSON format: a gateway or proxy
            // in front of it can answer a 429 or 503 with plain text or HTML. Report the HTTP error instead of
            // a JSON parsing failure that hides the status code and the Retry-After header.
            return unknownServiceException(response, unknownBodyMessage(response, responseBody));
        }

        // A body of "null" is valid JSON but carries no error.
        if (errorResponse == null) {
            return unknownServiceException(response, unknownBodyMessage(response, responseBody));
        }

        if (errorResponse.error() != null &&
                errorResponse.error().equalsIgnoreCase(AuthenticationErrorCode.INVALID_GRANT) && isInteractionRequired(errorResponse.subError)) {
            return new MsalInteractionRequiredException(errorResponse, response.headers());
        }


        if (!StringHelper.isBlank(errorResponse.error()) && !StringHelper.isBlank(errorResponse.errorDescription)) {

            errorResponse.statusCode(response.statusCode());
            return new MsalServiceException(
                    errorResponse,
                    response.headers());
        }

        return unknownServiceException(response, unknownBodyMessage(response, responseBody));
    }

    private static String unknownBodyMessage(IHttpResponse response, String responseBody) {
        return String.format(
                "Unknown service exception. Http request returned status code: %s with http body: %s",
                response.statusCode(),
                responseBody);
    }

    private static MsalServiceException unknownServiceException(IHttpResponse response, String description) {
        ErrorResponse unknown = new ErrorResponse();
        unknown.error = AuthenticationErrorCode.UNKNOWN;
        unknown.errorDescription = description;
        unknown.statusCode(response.statusCode());

        return new MsalServiceException(
                unknown,
                response.headers() != null ? response.headers() : Collections.emptyMap());
    }

    private static boolean isInteractionRequired(String subError) {

        String[] nonUiSubErrors = {"client_mismatch", "protection_policy_required"};
        Set<String> set = new HashSet<>(Arrays.asList(nonUiSubErrors));

        if (StringHelper.isBlank(subError)) {
            return true;
        }

        return !set.contains(subError);
    }
}
