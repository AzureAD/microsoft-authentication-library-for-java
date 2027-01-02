// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

package com.microsoft.aad.msal4j;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.net.SocketException;
import java.net.URI;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

class PublicClientAuthorityValidationTest {
    private final Set<String> scopes = Collections.singleton("scope");
    private final List<String> requests = new ArrayList<>();
    private PublicClientApplication app;

    @BeforeEach
    void setup() throws Exception {
        app = PublicClientApplication.builder("client_id")
                .authority("https://authority.invalid/tenant/")
                .httpClient(request -> {
                    requests.add(request.url().getHost() + request.url().getPath());
                    throw new SocketException("Discovery unavailable");
                }).build();
    }

    @AfterEach
    void clearTestMetadata() {
        for (String host : new String[]{"authority.invalid", "realm.invalid"}) {
            AadInstanceDiscoveryProvider.cache.remove(host);
            AadInstanceDiscoveryProvider.unvalidatedHosts.remove(host);
        }
    }

    @Test
    void passwordGrantValidatesBeforeRealmDiscovery() {
        assertValidationFailed(app.acquireToken(UserNamePasswordParameters.builder(
                scopes, "user@example.invalid", new char[]{'x'}).build()));
    }

    @Test
    void integratedAuthenticationValidatesBeforeRealmDiscovery() {
        assertValidationFailed(app.acquireToken(IntegratedWindowsAuthenticationParameters.builder(
                scopes, "user@example.invalid").build()));
    }

    @Test
    void interactiveFlowValidatesBeforeOpeningBrowser() {
        SystemBrowserOptions browser = SystemBrowserOptions.builder()
                .openBrowserAction(url -> fail("Browser should not open")).build();
        assertValidationFailed(app.acquireToken(InteractiveRequestParameters.builder(URI.create("http://localhost"))
                .scopes(scopes).systemBrowserOptions(browser).build()));
    }

    @ParameterizedTest
    @CsvSource({
            "Other, https://sts.example.invalid/mex",
            "WSTrust, http://sts.example.invalid/mex",
            "WSTrust, https://other.example.invalid/mex"
    })
    void passwordGrantChecksRealmResponseBeforeRequestingMetadata(String protocol, String metadata) throws Exception {
        PublicClientApplication client = PublicClientApplication.builder("client_id")
                .authority("https://realm.invalid/tenant/")
                .instanceDiscovery(false)
                .httpClient(request -> {
                    requests.add(request.url().getPath());
                    return new HttpResponse().statusCode(HttpStatus.HTTP_OK).body(
                            "{\"account_type\":\"Federated\",\"federation_protocol\":\"" + protocol + "\","
                                    + "\"federation_active_auth_url\":\"https://sts.example.invalid/auth\","
                                    + "\"federation_metadata_url\":\"" + metadata + "\"}");
                }).build();

        CompletableFuture<IAuthenticationResult> result = client.acquireToken(UserNamePasswordParameters.builder(
                scopes, "user+tag@example.invalid", new char[]{'x'}).build());
        CompletionException error = assertThrows(CompletionException.class, result::join);
        assertEquals(AuthenticationErrorCode.USER_REALM_DISCOVERY_FAILED,
                ((MsalClientException) error.getCause()).errorCode());
        assertEquals(Collections.singletonList("/common/userrealm/user%2Btag%40example.invalid"), requests);
    }

    @Test
    void federationEndpointsMustUseTheSameHttpsHost() {
        UserDiscoveryResponse realm = JsonHelper.convertJsonStringToJsonSerializableObject(
                "{\"federation_protocol\":\"WSTrust\",\"federation_active_auth_url\":\"https://sts.example.invalid/auth\","
                        + "\"federation_metadata_url\":\"https://sts.example.invalid/mex\"}", UserDiscoveryResponse::fromJson);
        assertEquals("https://sts.example.invalid/mex", realm.validatedMetadataUrl("realm.invalid"));
        assertThrows(MsalClientException.class, () ->
                WSTrustRequest.validateEndpoint("https://other.example.invalid/auth", "sts.example.invalid"));
    }

    @Test
    void missingActiveAuthUrlRequiresAuthorityHost() {
        UserDiscoveryResponse realm = JsonHelper.convertJsonStringToJsonSerializableObject(
                "{\"federation_protocol\":\"WSTrust\",\"federation_metadata_url\":\"https://realm.invalid/mex\"}",
                UserDiscoveryResponse::fromJson);
        assertEquals("https://realm.invalid/mex", realm.validatedMetadataUrl("realm.invalid"));
        assertThrows(MsalClientException.class, () -> realm.validatedMetadataUrl("other.invalid"));
    }

    @Test
    void onlyKnownCloudHostsAreAcceptedFromAuthorizationResults() {
        String response = "code=test&cloud_instance_host_name=";
        assertNull(AuthorizationResult.fromResponseBody(response + "unknown.invalid").environment());
        assertEquals("login.microsoftonline.us",
                AuthorizationResult.fromResponseBody(response + "login.microsoftonline.us").environment());
    }

    private void assertValidationFailed(CompletableFuture<IAuthenticationResult> result) {
        CompletionException error = assertThrows(CompletionException.class, result::join);
        assertTrue(error.getCause() instanceof MsalClientException);
        assertEquals(AuthenticationErrorCode.AUTHORITY_VALIDATION_FAILED,
                ((MsalClientException) error.getCause()).errorCode());
        assertEquals(Collections.singletonList("login.microsoftonline.com/common/discovery/instance"), requests);
    }
}
