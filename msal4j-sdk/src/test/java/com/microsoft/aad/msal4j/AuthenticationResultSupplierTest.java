// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

package com.microsoft.aad.msal4j;

import java.net.URL;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.MockedStatic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.same;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.when;

class AuthenticationResultSupplierTest {

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = {"new-tenant", "contoso.onmicrosoft.com"})
    void testTenantOverrideBeforePreferredNetworkSelection(String tenant) throws Exception {
        AbstractApplicationBase application = mock(AbstractApplicationBase.class);
        MsalRequest request = mock(MsalRequest.class);
        RequestContext context = mock(RequestContext.class);
        IAcquireTokenParameters parameters = mock(IAcquireTokenParameters.class);
        when(request.requestContext()).thenReturn(context);
        when(context.apiParameters()).thenReturn(parameters);
        when(parameters.tenant()).thenReturn(tenant);

        AuthenticationResultSupplier supplier = new AuthenticationResultSupplier(application, request) {
            @Override
            AuthenticationResult execute() {
                throw new UnsupportedOperationException();
            }
        };
        String expectedTenant = tenant == null ? "contoso" : tenant;
        String expectedPath = "/" + expectedTenant + "/";
        InstanceDiscoveryMetadataEntry metadata = new InstanceDiscoveryMetadataEntry();
        metadata.preferredNetwork = "network.example.com";

        try (MockedStatic<AadInstanceDiscoveryProvider> discovery = mockStatic(AadInstanceDiscoveryProvider.class)) {
            discovery.when(() -> AadInstanceDiscoveryProvider.getMetadataEntry(
                    any(URL.class), anyBoolean(), same(request), any())).thenReturn(metadata);

            Authority authority = supplier.getAuthorityWithPrefNetworkHost(
                    "https://contoso.ciamlogin.com:8443/contoso/");

            discovery.verify(() -> AadInstanceDiscoveryProvider.getMetadataEntry(
                    argThat(url -> url.toString().equals("https://contoso.ciamlogin.com:8443" + expectedPath)),
                    anyBoolean(), same(request), any()));
            assertEquals("https://network.example.com:8443" + expectedPath,
                    authority.canonicalAuthorityUrl().toString());
        }
    }
}
