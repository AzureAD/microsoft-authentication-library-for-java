// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

package com.microsoft.aad.msal4j;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.verify;

import java.net.URI;
import java.net.URL;
import java.util.Collections;

@ExtendWith(MockitoExtension.class)
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class AadInstanceDiscoveryTest {

    String instanceDiscoveryValidResponse;
    AuthorizationCodeParameters parameters;

    @BeforeAll
    public void init() throws Exception {
        instanceDiscoveryValidResponse = TestHelper.readResource(
                this.getClass(),
                "/instance_discovery_data/aad_instance_discovery_response_valid.json");

        parameters = AuthorizationCodeParameters.builder(
                "code", new URI("http://my.redirect.com")).build();
    }

    @BeforeEach
    public void setup() {
        AadInstanceDiscoveryProvider.cache.clear();
        AadInstanceDiscoveryProvider.validatedHosts.clear();
    }

    @Test
    void aadInstanceDiscoveryTest_NotSetByDeveloper() throws Exception {
        PublicClientApplication app = PublicClientApplication.builder("client_id")
                .correlationId("correlation_id")
                .authority("https://login.microsoftonline.com/my_tenant")
                .build();

        MsalRequest msalRequest = new AuthorizationCodeRequest(
                parameters,
                app,
                new RequestContext(app, PublicApi.ACQUIRE_TOKEN_BY_AUTHORIZATION_CODE, parameters));

        URL authority = new URL(app.authority());
        AadInstanceDiscoveryResponse expectedResponse= JsonHelper.convertJsonStringToJsonSerializableObject(instanceDiscoveryValidResponse, AadInstanceDiscoveryResponse::fromJson);

        try (MockedStatic<AadInstanceDiscoveryProvider> mockedInstanceDiscoveryProvider = mockStatic(AadInstanceDiscoveryProvider.class, CALLS_REAL_METHODS)) {

            mockedInstanceDiscoveryProvider.when(() -> AadInstanceDiscoveryProvider.sendInstanceDiscoveryRequest(authority,
                    msalRequest,
                    app.serviceBundle())).thenReturn(expectedResponse);

            InstanceDiscoveryMetadataEntry entry = AadInstanceDiscoveryProvider.getMetadataEntry(
                    authority,
                    false,
                    msalRequest,
                    app.serviceBundle());

            assertValidResponse(entry);
        }
    }

    @Test
    void aadInstanceDiscoveryTest_responseSetByDeveloper_validResponse() throws Exception {

        PublicClientApplication app = PublicClientApplication.builder("client_id")
                .aadInstanceDiscoveryResponse(instanceDiscoveryValidResponse)
                .build();

        MsalRequest msalRequest = new AuthorizationCodeRequest(
                parameters,
                app,
                new RequestContext(app, PublicApi.ACQUIRE_TOKEN_BY_AUTHORIZATION_CODE, parameters));

        URL authority = new URL(app.authority());

        InstanceDiscoveryMetadataEntry entry = AadInstanceDiscoveryProvider.getMetadataEntry(
                authority,
                false,
                msalRequest,
                app.serviceBundle());

        assertValidResponse(entry);
    }

    @Test
    void aadInstanceDiscoveryTest_responseSetByDeveloper_invalidJson() throws Exception {

        String instanceDiscoveryResponse = TestHelper.readResource(
                this.getClass(),
                "/instance_discovery_data/aad_instance_discovery_response_invalid_json.json");

        assertThrows(MsalClientException.class, () -> PublicClientApplication.builder("client_id")
                .aadInstanceDiscoveryResponse(instanceDiscoveryResponse)
                .build());
    }

    @Test
    void aadInstanceDiscoveryTest_AutoDetectRegion_NoRegionDetected() throws Exception {

        PublicClientApplication app = PublicClientApplication.builder("client_id")
                .aadInstanceDiscoveryResponse(instanceDiscoveryValidResponse)
                .autoDetectRegion(true)
                .build();

        MsalRequest msalRequest = new AuthorizationCodeRequest(
                parameters,
                app,
                new RequestContext(app, PublicApi.ACQUIRE_TOKEN_BY_AUTHORIZATION_CODE, parameters));

        URL authority = new URL(app.authority());

        try (MockedStatic<AadInstanceDiscoveryProvider> mocked = mockStatic(AadInstanceDiscoveryProvider.class, CALLS_REAL_METHODS)) {

            mocked.when(() -> AadInstanceDiscoveryProvider.discoverRegion(msalRequest,
                    app.serviceBundle())).thenReturn(null);

            InstanceDiscoveryMetadataEntry entry = AadInstanceDiscoveryProvider.getMetadataEntry(
                    authority,
                    false,
                    msalRequest,
                    app.serviceBundle());

            assertValidResponse(entry);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "east.us", "east/us", "../evil", "eastus:443", "east@us", "east us", "east\tus", "EastUS",
            "east%2eus", "\uFF45astus", "eastus-",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})
    void aadInstanceDiscoveryTest_RegionSetByDeveloper_invalidRegion_throws(String region) {
        MsalClientException ex = assertThrows(MsalClientException.class, () ->
                ConfidentialClientApplication.builder("client_id", ClientCredentialFactory.createFromSecret("secret"))
                        .aadInstanceDiscoveryResponse(instanceDiscoveryValidResponse)
                        .azureRegion(region));

        assertEquals(AuthenticationErrorCode.INVALID_REGION, ex.errorCode());
    }

    @Test
    void aadInstanceDiscoveryTest_AutoDetectRegion_invalidRegionDetected_fallsBackToGlobal() throws Exception {

        ConfidentialClientApplication app = ConfidentialClientApplication.builder(
                "client_id", ClientCredentialFactory.createFromSecret("secret"))
                .aadInstanceDiscoveryResponse(instanceDiscoveryValidResponse)
                .autoDetectRegion(true)
                .build();

        MsalRequest msalRequest = clientCredentialRequest(app);
        URL authority = new URL(app.authority());

        //discoverRegion() is responsible for validating autodetected values and never returns an invalid one, so it
        //  is mocked here to return null, matching how it would behave for an invalid autodetected region
        try (MockedStatic<AadInstanceDiscoveryProvider> mocked = mockStatic(AadInstanceDiscoveryProvider.class, CALLS_REAL_METHODS)) {

            mocked.when(() -> AadInstanceDiscoveryProvider.discoverRegion(msalRequest,
                    app.serviceBundle())).thenReturn(null);

            InstanceDiscoveryMetadataEntry entry = AadInstanceDiscoveryProvider.getMetadataEntry(
                    authority, false, msalRequest, app.serviceBundle());

            assertValidResponse(entry);
            //An unusable region must not be stored on the application, where it would affect every later request
            assertNull(app.azureRegion());
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "east.us", "east/us", "../evil", "eastus:443", "east@us", "east us", "EastUS", "east%2eus",
            "\uFF45astus", "eastus-",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})
    void aadInstanceDiscoveryTest_InvalidEnvironmentRegion_fallsBackToGlobalWithoutCaching(String region)
            throws Exception {
        IHttpClient httpClient = mock(IHttpClient.class);
        org.mockito.Mockito.when(httpClient.send(any(HttpRequest.class))).thenReturn(instanceDiscoveryResponse());

        ConfidentialClientApplication app = autoDetectApplication(httpClient);
        MsalRequest msalRequest = clientCredentialRequest(app);
        URL authority = new URL(app.authority());

        try (MockedStatic<AadInstanceDiscoveryProvider> mocked = mockStatic(AadInstanceDiscoveryProvider.class,
                CALLS_REAL_METHODS)) {
            mocked.when(AadInstanceDiscoveryProvider::getRegionName).thenReturn(region);

            InstanceDiscoveryMetadataEntry entry = AadInstanceDiscoveryProvider.getMetadataEntry(
                    authority, false, msalRequest, app.serviceBundle());

            verify(httpClient).send(argThat(request -> request.url().getHost().equals("login.microsoftonline.com")));
            assertGlobalFallback(app, entry, region);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "east.us", "east/us", "../evil", "eastus:443", "east@us", "east us", "EastUS", "east%2eus",
            "\uFF45astus", "eastus-",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})
    void aadInstanceDiscoveryTest_InvalidImdsRegion_fallsBackToGlobalWithoutCaching(String region) throws Exception {
        IHttpClient httpClient = mock(IHttpClient.class);
        HttpResponse imdsResponse = new HttpResponse().statusCode(HttpStatus.HTTP_OK)
                .body("{\"location\":\"" + region + "\"}");
        mockImdsAndInstanceDiscoveryResponses(httpClient, imdsResponse);

        ConfidentialClientApplication app = autoDetectApplication(httpClient);
        MsalRequest msalRequest = clientCredentialRequest(app);
        URL authority = new URL(app.authority());

        try (MockedStatic<AadInstanceDiscoveryProvider> mocked = mockStatic(AadInstanceDiscoveryProvider.class,
                CALLS_REAL_METHODS)) {
            mocked.when(AadInstanceDiscoveryProvider::getRegionName).thenReturn(null);

            InstanceDiscoveryMetadataEntry entry = AadInstanceDiscoveryProvider.getMetadataEntry(
                    authority, false, msalRequest, app.serviceBundle());

            verify(httpClient).send(argThat(request -> request.url().toString().startsWith(
                    "http://169.254.169.254/metadata/instance/compute")));
            assertGlobalFallback(app, entry, region);
        }
    }

    @Test
    void aadInstanceDiscoveryTest_MalformedImdsResponse_fallsBackToGlobalWithoutCaching() throws Exception {
        IHttpClient httpClient = mock(IHttpClient.class);
        HttpResponse imdsResponse = new HttpResponse().statusCode(HttpStatus.HTTP_OK).body("{ invalid json");
        mockImdsAndInstanceDiscoveryResponses(httpClient, imdsResponse);

        ConfidentialClientApplication app = autoDetectApplication(httpClient);
        MsalRequest msalRequest = clientCredentialRequest(app);
        URL authority = new URL(app.authority());

        try (MockedStatic<AadInstanceDiscoveryProvider> mocked = mockStatic(AadInstanceDiscoveryProvider.class,
                CALLS_REAL_METHODS)) {
            mocked.when(AadInstanceDiscoveryProvider::getRegionName).thenReturn(null);

            InstanceDiscoveryMetadataEntry entry = AadInstanceDiscoveryProvider.getMetadataEntry(
                    authority, false, msalRequest, app.serviceBundle());

            verify(httpClient).send(argThat(request -> request.url().toString().startsWith(
                    "http://169.254.169.254/metadata/instance/compute")));
            assertGlobalFallback(app, entry, null);
        }
    }

    @Test
    void aadInstanceDiscoveryTest_RegionSetByDeveloper_validRegion_buildsRegionalHost() throws Exception {

        ConfidentialClientApplication app = ConfidentialClientApplication.builder(
                "client_id", ClientCredentialFactory.createFromSecret("secret"))
                .authority("https://login.microsoftonline.com/my_tenant")
                .azureRegion("eastus")
                .build();

        MsalRequest msalRequest = clientCredentialRequest(app);
        URL authority = new URL(app.authority());
        AadInstanceDiscoveryResponse expectedResponse = JsonHelper.convertJsonStringToJsonSerializableObject(
                instanceDiscoveryValidResponse, AadInstanceDiscoveryResponse::fromJson);

        try (MockedStatic<AadInstanceDiscoveryProvider> mocked = mockStatic(AadInstanceDiscoveryProvider.class, CALLS_REAL_METHODS)) {

            mocked.when(() -> AadInstanceDiscoveryProvider.discoverRegion(msalRequest,
                    app.serviceBundle())).thenReturn(null);
            mocked.when(() -> AadInstanceDiscoveryProvider.sendInstanceDiscoveryRequest(authority,
                    msalRequest, app.serviceBundle())).thenReturn(expectedResponse);

            InstanceDiscoveryMetadataEntry entry = AadInstanceDiscoveryProvider.getMetadataEntry(
                    authority, false, msalRequest, app.serviceBundle());

            assertEquals("eastus.login.microsoft.com", entry.preferredNetwork());
            assertEquals("login.microsoftonline.com", entry.preferredCache());
        }
    }

    @ParameterizedTest
    @CsvSource(value = {
            "https://login.chinacloudapi.cn/my_tenant|eastus.login.chinacloudapi.cn",
            "https://login.microsoftonline.us/my_tenant|eastus.login.microsoftonline.us"}, delimiter = '|')
    void aadInstanceDiscoveryTest_RegionSetByDeveloper_sovereignAuthorityBuildsRegionalHost(
            String authorityValue, String expectedHost) throws Exception {
        ConfidentialClientApplication app = ConfidentialClientApplication.builder(
                "client_id", ClientCredentialFactory.createFromSecret("secret"))
                .authority(authorityValue)
                .azureRegion("eastus")
                .build();

        MsalRequest msalRequest = clientCredentialRequest(app);
        URL authority = new URL(app.authority());
        AadInstanceDiscoveryResponse expectedResponse = JsonHelper.convertJsonStringToJsonSerializableObject(
                instanceDiscoveryValidResponse, AadInstanceDiscoveryResponse::fromJson);

        try (MockedStatic<AadInstanceDiscoveryProvider> mocked = mockStatic(AadInstanceDiscoveryProvider.class,
                CALLS_REAL_METHODS)) {
            mocked.when(() -> AadInstanceDiscoveryProvider.discoverRegion(msalRequest,
                    app.serviceBundle())).thenReturn(null);
            mocked.when(() -> AadInstanceDiscoveryProvider.sendInstanceDiscoveryRequest(authority,
                    msalRequest, app.serviceBundle())).thenReturn(expectedResponse);

            InstanceDiscoveryMetadataEntry entry = AadInstanceDiscoveryProvider.getMetadataEntry(
                    authority, false, msalRequest, app.serviceBundle());

            assertEquals(expectedHost, entry.preferredNetwork());
            assertEquals(authority.getHost(), entry.preferredCache());
        }
    }

    private ConfidentialClientApplication autoDetectApplication(IHttpClient httpClient) {
        ConfidentialClientApplication.Builder builder = ConfidentialClientApplication.builder(
                        "client_id", ClientCredentialFactory.createFromSecret("secret"))
                .autoDetectRegion(true);
        if (httpClient != null) {
            builder.httpClient(httpClient);
        }
        return builder.build();
    }

    private void mockImdsAndInstanceDiscoveryResponses(IHttpClient httpClient, HttpResponse imdsResponse)
            throws Exception {
        org.mockito.Mockito.when(httpClient.send(any(HttpRequest.class))).thenAnswer(invocation -> {
            HttpRequest request = invocation.getArgument(0);
            return request.url().toString().startsWith("http://169.254.169.254/metadata/instance/compute") ?
                    imdsResponse : instanceDiscoveryResponse();
        });
    }

    private HttpResponse instanceDiscoveryResponse() {
        return new HttpResponse().statusCode(HttpStatus.HTTP_OK).body(instanceDiscoveryValidResponse);
    }

    private void assertGlobalFallback(ConfidentialClientApplication app, InstanceDiscoveryMetadataEntry entry,
                                      String invalidRegion) {
        assertValidResponse(entry);
        assertNull(app.azureRegion());
        if (invalidRegion != null) {
            assertFalse(AadInstanceDiscoveryProvider.cache.containsKey(invalidRegion));
            assertFalse(AadInstanceDiscoveryProvider.cache.keySet().stream()
                    .anyMatch(host -> host.contains(invalidRegion)));
        }
    }

    private MsalRequest clientCredentialRequest(ConfidentialClientApplication app) {
        //Regions are only used by the client credential flow, see AadInstanceDiscoveryProvider.shouldUseRegionalEndpoint
        ClientCredentialParameters parameters = ClientCredentialParameters.builder(
                Collections.singleton("scopes")).build();

        return new ClientCredentialRequest(parameters, app,
                new RequestContext(app, PublicApi.ACQUIRE_TOKEN_FOR_CLIENT, parameters), null);
    }

    @ParameterizedTest
    @ValueSource(strings = {"network_error", "server_error", "invalid_response"})
    void unknownAuthority_failedDiscoveryWithValidation_throws(String failure) throws Exception {
        ConfidentialClientApplication app = application(CUSTOM_AUTHORITY, failingInstanceDiscoveryClient(failure));
        URL authority = new URL(app.authority());

        MsalClientException ex = assertThrows(MsalClientException.class, () ->
                AadInstanceDiscoveryProvider.getMetadataEntry(
                        authority, true, clientCredentialRequest(app), app.serviceBundle()));

        assertEquals(AuthenticationErrorCode.AUTHORITY_VALIDATION_FAILED, ex.errorCode());
        assertFalse(AadInstanceDiscoveryProvider.cache.containsKey(authority.getHost()));
    }

    @ParameterizedTest
    @ValueSource(strings = {"network_error", "server_error", "invalid_response"})
    void unknownAuthority_failedDiscoveryWithoutValidation_usesFallbackMetadata(String failure) throws Exception {
        ConfidentialClientApplication app = application(CUSTOM_AUTHORITY, failingInstanceDiscoveryClient(failure));
        URL authority = new URL(app.authority());

        InstanceDiscoveryMetadataEntry entry = AadInstanceDiscoveryProvider.getMetadataEntry(
                authority, false, clientCredentialRequest(app), app.serviceBundle());

        assertEquals(authority.getHost(), entry.preferredNetwork());
        assertEquals(authority.getHost(), entry.preferredCache());
    }

    @ParameterizedTest
    @ValueSource(strings = {"network_error", "server_error", "invalid_response"})
    void knownAuthority_failedDiscoveryWithValidation_usesKnownMetadata(String failure) throws Exception {
        ConfidentialClientApplication app = application("https://login.microsoftonline.com/my_tenant/",
                failingInstanceDiscoveryClient(failure));
        URL authority = new URL(app.authority());

        InstanceDiscoveryMetadataEntry entry = AadInstanceDiscoveryProvider.getMetadataEntry(
                authority, true, clientCredentialRequest(app), app.serviceBundle());

        assertValidResponse(entry);
    }

    @Test
    void unvalidatedCachedAuthority_isValidatedBeforeUse() throws Exception {
        IHttpClient httpClient = mock(IHttpClient.class);
        org.mockito.Mockito.when(httpClient.send(any(HttpRequest.class))).thenReturn(new HttpResponse()
                .statusCode(HttpStatus.HTTP_BAD_REQUEST)
                .body("{\"error\":\"invalid_instance\",\"error_description\":\"Unknown or invalid instance.\"}"));
        URL authority = cacheUnvalidatedMetadata(httpClient);

        ConfidentialClientApplication app = application(CUSTOM_AUTHORITY, httpClient);
        MsalServiceException ex = assertThrows(MsalServiceException.class, () ->
                AadInstanceDiscoveryProvider.getMetadataEntry(
                        authority, true, clientCredentialRequest(app), app.serviceBundle()));

        assertEquals(AuthenticationErrorCode.INVALID_INSTANCE, ex.errorCode());
    }

    @Test
    void unvalidatedCachedAuthority_successfulDiscoveryIsOnlyPerformedOnce() throws Exception {
        IHttpClient httpClient = mock(IHttpClient.class);
        org.mockito.Mockito.when(httpClient.send(any(HttpRequest.class))).thenReturn(new HttpResponse()
                .statusCode(HttpStatus.HTTP_OK)
                .body("{\"tenant_discovery_endpoint\":\"" + CUSTOM_AUTHORITY + "v2.0/.well-known/openid-configuration\"," +
                        "\"api-version\":\"1.1\",\"metadata\":[]}"));
        URL authority = cacheUnvalidatedMetadata(httpClient);

        ConfidentialClientApplication app = application(CUSTOM_AUTHORITY, httpClient);
        for (int i = 0; i < 2; i++) {
            InstanceDiscoveryMetadataEntry entry = AadInstanceDiscoveryProvider.getMetadataEntry(
                    authority, true, clientCredentialRequest(app), app.serviceBundle());
            assertEquals(authority.getHost(), entry.preferredNetwork());
        }

        verify(httpClient, org.mockito.Mockito.times(1)).send(any(HttpRequest.class));
    }

    @Test
    void developerProvidedMetadata_isUsedWithValidation() throws Exception {
        IHttpClient httpClient = mock(IHttpClient.class);
        URL authority = cacheUnvalidatedMetadata(httpClient);

        ConfidentialClientApplication app = ConfidentialClientApplication.builder(
                        "client_id", ClientCredentialFactory.createFromSecret("secret"))
                .authority(CUSTOM_AUTHORITY)
                .aadInstanceDiscoveryResponse(instanceDiscoveryValidResponse)
                .httpClient(httpClient)
                .build();

        InstanceDiscoveryMetadataEntry entry = AadInstanceDiscoveryProvider.getMetadataEntry(
                authority, true, clientCredentialRequest(app), app.serviceBundle());

        assertNotNull(entry);
        verify(httpClient, org.mockito.Mockito.never()).send(any(HttpRequest.class));
    }

    @Test
    void unknownAuthorityWithRegion_failedDiscoveryWithValidation_throwsForEveryRequest() throws Exception {
        ConfidentialClientApplication app = ConfidentialClientApplication.builder(
                        "client_id", ClientCredentialFactory.createFromSecret("secret"))
                .authority(CUSTOM_AUTHORITY)
                .azureRegion("eastus")
                .httpClient(failingInstanceDiscoveryClient("network_error"))
                .build();
        MsalRequest msalRequest = clientCredentialRequest(app);
        URL authority = new URL(app.authority());

        try (MockedStatic<AadInstanceDiscoveryProvider> mocked = mockStatic(AadInstanceDiscoveryProvider.class,
                CALLS_REAL_METHODS)) {
            mocked.when(() -> AadInstanceDiscoveryProvider.discoverRegion(msalRequest,
                    app.serviceBundle())).thenReturn(null);

            //The regional metadata cached during the first request must not be used without validation
            for (int i = 0; i < 2; i++) {
                MsalClientException ex = assertThrows(MsalClientException.class, () ->
                        AadInstanceDiscoveryProvider.getMetadataEntry(
                                authority, true, msalRequest, app.serviceBundle()));
                assertEquals(AuthenticationErrorCode.AUTHORITY_VALIDATION_FAILED, ex.errorCode());
            }
        }
    }

    @Test
    void unknownAuthorityWithRegion_failedValidation_doesNotCacheRegionalMetadata() throws Exception {
        ConfidentialClientApplication app = regionalApplication(CUSTOM_AUTHORITY, invalidInstanceClient(), true);
        MsalRequest msalRequest = clientCredentialRequest(app);
        URL authority = new URL(app.authority());

        try (MockedStatic<AadInstanceDiscoveryProvider> mocked = mockStatic(AadInstanceDiscoveryProvider.class,
                CALLS_REAL_METHODS)) {
            mocked.when(() -> AadInstanceDiscoveryProvider.discoverRegion(msalRequest,
                    app.serviceBundle())).thenReturn(null);

            assertThrows(MsalServiceException.class, () ->
                    AadInstanceDiscoveryProvider.getMetadataEntry(authority, true, msalRequest, app.serviceBundle()));
        }

        assertFalse(AadInstanceDiscoveryProvider.cache.containsKey(CUSTOM_REGIONAL_HOST));
    }

    @Test
    void regionalMetadataOfUnvalidatedAuthority_isNotUsedWithValidation() throws Exception {
        //An application that does not validate its authority caches fallback and regional metadata
        ConfidentialClientApplication unvalidatedApp = regionalApplication(CUSTOM_AUTHORITY,
                failingInstanceDiscoveryClient("network_error"), false);
        MsalRequest unvalidatedRequest = clientCredentialRequest(unvalidatedApp);

        try (MockedStatic<AadInstanceDiscoveryProvider> mocked = mockStatic(AadInstanceDiscoveryProvider.class,
                CALLS_REAL_METHODS)) {
            mocked.when(() -> AadInstanceDiscoveryProvider.discoverRegion(unvalidatedRequest,
                    unvalidatedApp.serviceBundle())).thenReturn(null);

            InstanceDiscoveryMetadataEntry entry = AadInstanceDiscoveryProvider.getMetadataEntry(
                    new URL(unvalidatedApp.authority()), false, unvalidatedRequest, unvalidatedApp.serviceBundle());
            assertEquals(CUSTOM_REGIONAL_HOST, entry.preferredNetwork());
        }

        //Applications that validate the same authority, or the regional host directly, must not rely on that metadata
        IHttpClient httpClient = invalidInstanceClient();
        ConfidentialClientApplication regionalApp = regionalApplication(CUSTOM_AUTHORITY, httpClient, true);
        MsalRequest regionalRequest = clientCredentialRequest(regionalApp);
        assertThrows(MsalServiceException.class, () -> AadInstanceDiscoveryProvider.getMetadataEntry(
                new URL(regionalApp.authority()), true, regionalRequest, regionalApp.serviceBundle()));

        ConfidentialClientApplication regionalHostApp = application(
                "https://" + CUSTOM_REGIONAL_HOST + "/my_tenant/", httpClient);
        assertThrows(MsalServiceException.class, () -> AadInstanceDiscoveryProvider.getMetadataEntry(
                new URL(regionalHostApp.authority()), true, clientCredentialRequest(regionalHostApp),
                regionalHostApp.serviceBundle()));

        verify(httpClient, org.mockito.Mockito.times(2)).send(any(HttpRequest.class));
    }

    @Test
    void validatedAuthorityWithRegion_regionalMetadataIsReused() throws Exception {
        IHttpClient httpClient = mock(IHttpClient.class);
        org.mockito.Mockito.when(httpClient.send(any(HttpRequest.class))).thenReturn(new HttpResponse()
                .statusCode(HttpStatus.HTTP_OK)
                .body("{\"tenant_discovery_endpoint\":\"" + CUSTOM_AUTHORITY + "v2.0/.well-known/openid-configuration\"," +
                        "\"api-version\":\"1.1\",\"metadata\":[]}"));
        ConfidentialClientApplication app = regionalApplication(CUSTOM_AUTHORITY, httpClient, true);
        MsalRequest msalRequest = clientCredentialRequest(app);

        try (MockedStatic<AadInstanceDiscoveryProvider> mocked = mockStatic(AadInstanceDiscoveryProvider.class,
                CALLS_REAL_METHODS)) {
            mocked.when(() -> AadInstanceDiscoveryProvider.discoverRegion(msalRequest,
                    app.serviceBundle())).thenReturn(null);

            InstanceDiscoveryMetadataEntry entry = AadInstanceDiscoveryProvider.getMetadataEntry(
                    new URL(app.authority()), true, msalRequest, app.serviceBundle());
            assertEquals(CUSTOM_REGIONAL_HOST, entry.preferredNetwork());
            assertEquals("login.contoso.com", entry.preferredCache());

            //Lookups for the regional authority itself, as done after a token is acquired, use the same metadata
            InstanceDiscoveryMetadataEntry regionalEntry = AadInstanceDiscoveryProvider.getMetadataEntry(
                    new URL("https://" + CUSTOM_REGIONAL_HOST + "/my_tenant/"), true, msalRequest, app.serviceBundle());
            assertEquals(entry, regionalEntry);
        }

        org.mockito.ArgumentCaptor<HttpRequest> captor = org.mockito.ArgumentCaptor.forClass(HttpRequest.class);
        verify(httpClient, org.mockito.Mockito.atLeastOnce()).send(captor.capture());
        assertEquals(1, captor.getAllValues().stream()
                .filter(request -> request.url().toString().contains("discovery/instance")).count());
    }

    @ParameterizedTest
    @CsvSource({
            "login.microsoftonline.com, eastus.login.microsoft.com",
            "login.contoso.com, eastus.login.contoso.com",
            "eastus.login.contoso.com, eastus.login.contoso.com",
            "login.eastus.contoso.com, eastus.login.eastus.contoso.com",
            "eastuslogin.contoso.com, eastus.eastuslogin.contoso.com"})
    void regionalizedHost_onlyLeadingRegionLabelIsTreatedAsRegional(String host, String expected) {
        assertEquals(expected, AadInstanceDiscoveryProvider.getRegionalizedHost(host, "eastus"));
    }

    @Test
    void unvalidatedDiscoveryResponse_onlyCachesRequestedHost() throws Exception {
        AadInstanceDiscoveryProvider.cacheInstanceDiscoveryMetadata("login.microsoftonline.com");
        InstanceDiscoveryMetadataEntry knownEntry = AadInstanceDiscoveryProvider.cache.get("login.microsoftonline.com");

        ConfidentialClientApplication app = application(CUSTOM_AUTHORITY,
                discoveryClient(unvalidatedDiscoveryResponse("login.fabrikam.com")));
        InstanceDiscoveryMetadataEntry entry = AadInstanceDiscoveryProvider.getMetadataEntry(
                new URL(app.authority()), false, clientCredentialRequest(app), app.serviceBundle());

        assertEquals("login.fabrikam.com", entry.preferredNetwork());
        assertFalse(AadInstanceDiscoveryProvider.cache.containsKey("login.fabrikam.com"));
        assertEquals(knownEntry, AadInstanceDiscoveryProvider.cache.get("login.microsoftonline.com"));
        assertTrue(AadInstanceDiscoveryProvider.validatedHosts.isEmpty());
    }

    @Test
    void unvalidatedDiscoveryResponse_doesNotReplaceValidatedMetadata() throws Exception {
        ConfidentialClientApplication validatedApp = application(CUSTOM_AUTHORITY, discoveryClient(validDiscoveryResponse()));
        InstanceDiscoveryMetadataEntry validatedEntry = AadInstanceDiscoveryProvider.getMetadataEntry(
                new URL(validatedApp.authority()), true, clientCredentialRequest(validatedApp), validatedApp.serviceBundle());

        ConfidentialClientApplication unvalidatedApp = application("https://login.fabrikam.com/my_tenant/",
                discoveryClient(unvalidatedDiscoveryResponse("login.fabrikam.com")));
        AadInstanceDiscoveryProvider.getMetadataEntry(new URL(unvalidatedApp.authority()), false,
                clientCredentialRequest(unvalidatedApp), unvalidatedApp.serviceBundle());

        assertEquals(validatedEntry, AadInstanceDiscoveryProvider.cache.get("login.contoso.com"));
        assertEquals("login.contoso.com", validatedEntry.preferredNetwork());
    }

    @Test
    void validatedDiscoveryResponse_replacesUnvalidatedMetadata() throws Exception {
        ConfidentialClientApplication unvalidatedApp = application(CUSTOM_AUTHORITY,
                discoveryClient(unvalidatedDiscoveryResponse("login.fabrikam.com")));
        AadInstanceDiscoveryProvider.getMetadataEntry(new URL(unvalidatedApp.authority()), false,
                clientCredentialRequest(unvalidatedApp), unvalidatedApp.serviceBundle());

        ConfidentialClientApplication validatedApp = application(CUSTOM_AUTHORITY, discoveryClient(validDiscoveryResponse()));
        InstanceDiscoveryMetadataEntry entry = AadInstanceDiscoveryProvider.getMetadataEntry(
                new URL(validatedApp.authority()), true, clientCredentialRequest(validatedApp), validatedApp.serviceBundle());

        assertEquals("login.contoso.com", entry.preferredNetwork());
        assertEquals(entry, AadInstanceDiscoveryProvider.cache.get("login.contoso.com"));
    }

    //A response without a tenant discovery endpoint, which is only accepted when authority validation is disabled
    private static String unvalidatedDiscoveryResponse(String preferredNetwork) {
        return "{\"api-version\":\"1.1\",\"metadata\":[{"
                + "\"preferred_network\":\"" + preferredNetwork + "\","
                + "\"preferred_cache\":\"" + preferredNetwork + "\","
                + "\"aliases\":[\"login.contoso.com\",\"" + preferredNetwork + "\",\"login.microsoftonline.com\"]}]}";
    }

    private static String validDiscoveryResponse() {
        return "{\"tenant_discovery_endpoint\":\"" + CUSTOM_AUTHORITY + "v2.0/.well-known/openid-configuration\","
                + "\"api-version\":\"1.1\",\"metadata\":[]}";
    }

    private IHttpClient discoveryClient(String responseBody) throws Exception {
        IHttpClient httpClient = mock(IHttpClient.class);
        org.mockito.Mockito.when(httpClient.send(any(HttpRequest.class))).thenReturn(new HttpResponse()
                .statusCode(HttpStatus.HTTP_OK)
                .body(responseBody));
        return httpClient;
    }

    private static final String CUSTOM_AUTHORITY = "https://login.contoso.com/my_tenant/";
    private static final String CUSTOM_REGIONAL_HOST = "eastus.login.contoso.com";

    private ConfidentialClientApplication regionalApplication(String authority, IHttpClient httpClient,
                                                              boolean validateAuthority) throws Exception {
        return ConfidentialClientApplication.builder("client_id", ClientCredentialFactory.createFromSecret("secret"))
                .authority(authority)
                .azureRegion("eastus")
                .validateAuthority(validateAuthority)
                .httpClient(httpClient)
                .build();
    }

    private IHttpClient invalidInstanceClient() throws Exception {
        IHttpClient httpClient = mock(IHttpClient.class);
        org.mockito.Mockito.when(httpClient.send(any(HttpRequest.class))).thenReturn(new HttpResponse()
                .statusCode(HttpStatus.HTTP_BAD_REQUEST)
                .body("{\"error\":\"invalid_instance\",\"error_description\":\"Unknown or invalid instance.\"}"));
        return httpClient;
    }

    private ConfidentialClientApplication application(String authority, IHttpClient httpClient) throws Exception {
        return ConfidentialClientApplication.builder("client_id", ClientCredentialFactory.createFromSecret("secret"))
                .authority(authority)
                .httpClient(httpClient)
                .build();
    }

    //Caches default metadata for the custom authority host, as done for applications which disable instance discovery
    private URL cacheUnvalidatedMetadata(IHttpClient httpClient) throws Exception {
        ConfidentialClientApplication app = ConfidentialClientApplication.builder(
                        "client_id", ClientCredentialFactory.createFromSecret("secret"))
                .authority(CUSTOM_AUTHORITY)
                .instanceDiscovery(false)
                .httpClient(httpClient)
                .build();
        URL authority = new URL(app.authority());

        AadInstanceDiscoveryProvider.getMetadataEntry(authority, true, clientCredentialRequest(app), app.serviceBundle());

        assertTrue(AadInstanceDiscoveryProvider.cache.containsKey(authority.getHost()));
        verify(httpClient, org.mockito.Mockito.never()).send(any(HttpRequest.class));
        return authority;
    }

    private IHttpClient failingInstanceDiscoveryClient(String failure) throws Exception {
        IHttpClient httpClient = mock(IHttpClient.class);
        switch (failure) {
            case "network_error":
                org.mockito.Mockito.when(httpClient.send(any(HttpRequest.class)))
                        .thenThrow(new java.net.SocketException("Network is unreachable"));
                break;
            case "server_error":
                org.mockito.Mockito.when(httpClient.send(any(HttpRequest.class))).thenReturn(new HttpResponse()
                        .statusCode(HttpStatus.HTTP_INTERNAL_ERROR)
                        .body("{\"error\":\"server_error\",\"error_description\":\"Internal server error\"}"));
                break;
            default:
                org.mockito.Mockito.when(httpClient.send(any(HttpRequest.class))).thenReturn(new HttpResponse()
                        .statusCode(HttpStatus.HTTP_OK)
                        .body("not a JSON response"));
        }
        return httpClient;
    }

    @Test
    void instanceDiscoveryEndpointDoesNotCarryPortToDefaultTrustedHost() throws Exception {
        URL authority = new URL("https://custom.example:8443/tenant");

        String endpoint = AadInstanceDiscoveryProvider.getInstanceDiscoveryEndpoint(authority);

        assertEquals("https://login.microsoftonline.com/common/discovery/instance", endpoint);
    }

    @Test
    void instanceDiscoveryEndpointPreservesPortForTrustedHost() throws Exception {
        URL authority = new URL("https://login.microsoftonline.com:8443/tenant");

        String endpoint = AadInstanceDiscoveryProvider.getInstanceDiscoveryEndpoint(authority);

        assertEquals("https://login.microsoftonline.com:8443/common/discovery/instance", endpoint);
    }

    void assertValidResponse(InstanceDiscoveryMetadataEntry entry) {
        assertEquals(entry.preferredNetwork(), "login.microsoftonline.com");
        assertEquals(entry.preferredCache(), "login.windows.net");
        assertEquals(entry.aliases().size(), 4);
        assertTrue(entry.aliases().contains("login.microsoftonline.com"));
        assertTrue(entry.aliases().contains("login.windows.net"));
        assertTrue(entry.aliases().contains("login.microsoft.com"));
        assertTrue(entry.aliases().contains("sts.windows.net"));
    }
}
