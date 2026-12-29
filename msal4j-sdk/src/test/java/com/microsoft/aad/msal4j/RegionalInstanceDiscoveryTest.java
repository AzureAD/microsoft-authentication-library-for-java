// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

package com.microsoft.aad.msal4j;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutionException;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

/**
 * Tests for instance discovery behavior when an Azure region is configured. Only the HTTP layer is mocked.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class RegionalInstanceDiscoveryTest {

    private static final String AUTHORITY_HOST = "login.contoso.com";
    private static final String AUTHORITY = "https://" + AUTHORITY_HOST + "/my-tenant/";
    private static final String REGION = "eastus";
    private static final String REGIONAL_HOST = REGION + "." + AUTHORITY_HOST;
    private static final String REGIONAL_AUTHORITY = "https://" + REGIONAL_HOST + "/my-tenant/";

    private static final String VALID_INSTANCE_DISCOVERY_RESPONSE = "{"
            + "\"tenant_discovery_endpoint\":\"" + AUTHORITY + "v2.0/.well-known/openid-configuration\","
            + "\"api-version\":\"1.1\",\"metadata\":[]}";

    private static final String INVALID_INSTANCE_RESPONSE = "{\"error\":\"invalid_instance\","
            + "\"error_description\":\"AADSTS50049: Unknown or invalid instance.\",\"error_codes\":[50049]}";

    @BeforeEach
    void setup() {
        AadInstanceDiscoveryProvider.cache.clear();
        AadInstanceDiscoveryProvider.validatedHosts.clear();
    }

    @Test
    void validatedAuthority_tokenRequestsUseRegionalHost() throws Exception {
        List<HttpRequest> requests = new CopyOnWriteArrayList<>();
        IHttpClient httpClient = httpClient(requests, 200, VALID_INSTANCE_DISCOVERY_RESPONSE);
        ConfidentialClientApplication cca = application(AUTHORITY, true, httpClient);

        for (int i = 0; i < 2; i++) {
            IAuthenticationResult result = cca.acquireToken(clientCredentialParameters()).get();
            assertNotNull(result.accessToken());
        }

        assertEquals(1, count(requests, "discovery/instance"));
        List<HttpRequest> tokenRequests = filter(requests, "oauth2/v2.0/token");
        assertEquals(2, tokenRequests.size());
        tokenRequests.forEach(request -> assertEquals(REGIONAL_HOST, request.url().getHost()));
    }

    @Test
    void invalidAuthority_noTokenRequestsAreSent() throws Exception {
        List<HttpRequest> requests = new CopyOnWriteArrayList<>();
        IHttpClient httpClient = httpClient(requests, 400, INVALID_INSTANCE_RESPONSE);

        ConfidentialClientApplication cca = application(AUTHORITY, true, httpClient);
        for (int i = 0; i < 2; i++) {
            assertInvalidInstance(cca);
        }

        assertInvalidInstance(application(REGIONAL_AUTHORITY, true, httpClient));
        assertInvalidInstance(application(REGIONAL_AUTHORITY, false, httpClient));

        assertEquals(0, count(requests, "oauth2/v2.0/token"));
    }

    @Test
    void metadataFromApplicationWithoutValidation_isNotUsedByApplicationWithValidation() throws Exception {
        List<HttpRequest> requests = new CopyOnWriteArrayList<>();

        //Instance discovery is unavailable, so an application that does not validate its authority uses fallback metadata
        IHttpClient unavailableClient = httpClient(requests, 503,
                "{\"error\":\"temporarily_unavailable\",\"error_description\":\"Service unavailable\"}");
        IAuthenticationResult result = application(AUTHORITY, false, unavailableClient)
                .acquireToken(clientCredentialParameters()).get();
        assertNotNull(result.accessToken());
        assertEquals(1, count(requests, "oauth2/v2.0/token"));

        //Applications that validate the authority or the regional host do not rely on that metadata
        requests.clear();
        IHttpClient invalidInstanceClient = httpClient(requests, 400, INVALID_INSTANCE_RESPONSE);
        assertInvalidInstance(application(AUTHORITY, true, invalidInstanceClient));
        assertInvalidInstance(application(REGIONAL_AUTHORITY, true, invalidInstanceClient));

        assertEquals(2, count(requests, "discovery/instance"));
        assertEquals(0, count(requests, "oauth2/v2.0/token"));
    }

    @ParameterizedTest
    @ValueSource(ints = {200, 404})
    void invalidAuthorityWithAutodetectedRegion_noTokenRequestsAreSent(int imdsStatus) throws Exception {
        List<HttpRequest> requests = new CopyOnWriteArrayList<>();
        IHttpClient httpClient = httpClient(requests, 400, INVALID_INSTANCE_RESPONSE,
                imdsStatus, "{\"location\":\"" + REGION + "\"}");

        ConfidentialClientApplication cca = ConfidentialClientApplication
                .builder("test-client-id", ClientCredentialFactory.createFromSecret("test-client-secret"))
                .authority(AUTHORITY)
                .autoDetectRegion(true)
                .httpClient(httpClient)
                .build();
        for (int i = 0; i < 2; i++) {
            assertInvalidInstance(cca);
        }

        assertInvalidInstance(application(REGIONAL_AUTHORITY, true, httpClient));

        assertEquals(0, count(requests, "oauth2/v2.0/token"));
    }

    private void assertInvalidInstance(ConfidentialClientApplication cca) {
        ExecutionException ex = assertThrows(ExecutionException.class, () ->
                cca.acquireToken(clientCredentialParameters()).get());

        assertInstanceOf(MsalServiceException.class, ex.getCause());
        assertEquals(AuthenticationErrorCode.INVALID_INSTANCE, ((MsalServiceException) ex.getCause()).errorCode());
    }

    private ConfidentialClientApplication application(String authority, boolean validateAuthority, IHttpClient httpClient)
            throws Exception {
        return ConfidentialClientApplication
                .builder("test-client-id", ClientCredentialFactory.createFromSecret("test-client-secret"))
                .authority(authority)
                .azureRegion(REGION)
                .validateAuthority(validateAuthority)
                .httpClient(httpClient)
                .build();
    }

    private ClientCredentialParameters clientCredentialParameters() {
        return ClientCredentialParameters.builder(Collections.singleton("https://resource/.default"))
                .skipCache(true)
                .build();
    }

    private IHttpClient httpClient(List<HttpRequest> requests, int discoveryStatus, String discoveryBody) throws Exception {
        return httpClient(requests, discoveryStatus, discoveryBody, 404, "");
    }

    private IHttpClient httpClient(List<HttpRequest> requests, int discoveryStatus, String discoveryBody,
                                   int imdsStatus, String imdsBody) throws Exception {
        IHttpClient httpClient = mock(IHttpClient.class);

        when(httpClient.send(any(HttpRequest.class))).thenAnswer(invocation -> {
            HttpRequest request = invocation.getArgument(0);
            requests.add(request);
            String url = request.url().toString();

            if (url.contains("169.254.169.254")) {
                return TestHelper.expectedResponse(imdsStatus, imdsBody);
            }
            if (url.contains("discovery/instance")) {
                return TestHelper.expectedResponse(discoveryStatus, discoveryBody);
            }
            if (url.contains("oauth2/v2.0/token")) {
                return TestHelper.expectedResponse(200, TestHelper.getSuccessfulTokenResponse(new HashMap<>()));
            }

            fail("Unexpected request URL: " + url);
            return null;
        });

        return httpClient;
    }

    private static List<HttpRequest> filter(List<HttpRequest> requests, String path) {
        List<HttpRequest> filtered = new CopyOnWriteArrayList<>();
        for (HttpRequest request : requests) {
            if (request.url().toString().contains(path)) {
                filtered.add(request);
            }
        }
        return filtered;
    }

    private static int count(List<HttpRequest> requests, String path) {
        return filter(requests, path).size();
    }
}
