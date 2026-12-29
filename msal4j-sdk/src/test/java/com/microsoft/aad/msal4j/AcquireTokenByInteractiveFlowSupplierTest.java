// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

package com.microsoft.aad.msal4j;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.MockedConstruction;
import org.mockito.MockedStatic;

import java.awt.Desktop;
import java.net.URL;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static org.mockito.Mockito.*;

class AcquireTokenByInteractiveFlowSupplierTest {

    @ParameterizedTest
    @ValueSource(strings = {"mac", "linux"})
    void launchesBrowserByNameWithExactlyOneUrlArgument(String os) throws Exception {
        if (os.equals("linux")) {
            assumeTrue(System.getenv("SUDO_USER") == null || System.getenv("SUDO_USER").isEmpty());
        }
        URL url = new URL("https://idp.example/authorize?state=a%20b&client_id=test-client");
        List<List<String>> commands = new ArrayList<>();
        try (MockedStatic<OSHelper> platform = mockStatic(OSHelper.class);
             MockedStatic<AcquireTokenByInteractiveFlowSupplier> supplier =
                     mockStatic(AcquireTokenByInteractiveFlowSupplier.class, CALLS_REAL_METHODS);
             MockedConstruction<ProcessBuilder> processes = mockConstruction(ProcessBuilder.class,
                     (builder, context) -> commands.add(Arrays.asList((String[]) context.arguments().get(0))))) {
            platform.when(OSHelper::isMac).thenReturn(os.equals("mac"));
            platform.when(OSHelper::isLinux).thenReturn(os.equals("linux"));
            supplier.when(() -> AcquireTokenByInteractiveFlowSupplier.getExecutablePath("xdg-open"))
                    .thenReturn("/first-path-entry/xdg-open");

            AcquireTokenByInteractiveFlowSupplier.openDefaultSystemBrowser(url);

            assertEquals(1, processes.constructed().size());
            assertEquals(Arrays.asList(os.equals("mac") ? "open" : "xdg-open", url.toExternalForm()),
                    commands.get(0));
            verify(processes.constructed().get(0)).start();
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "https://idp.example/sign in page ?client_id=test-client",
            "https://idp.example/sign\tin\tpage?client_id=test-client",
            "http://idp.example/authorize",
            "https://user@idp.example/authorize",
            "https://idp.example/authorize#fragment"
    })
    void rejectsInvalidBrowserUrl(String endpoint) throws Exception {
        try (MockedConstruction<ProcessBuilder> processes = mockConstruction(ProcessBuilder.class);
             MockedStatic<Desktop> desktop = mockStatic(Desktop.class)) {
            MsalClientException exception = assertThrows(MsalClientException.class,
                    () -> AcquireTokenByInteractiveFlowSupplier.openDefaultSystemBrowser(new URL(endpoint)));
            assertEquals(AuthenticationErrorCode.INVALID_ENDPOINT_URI, exception.errorCode());
            assertTrue(processes.constructed().isEmpty());
            desktop.verifyNoInteractions();
        }
    }

    @Test
    void windowsContinuesUsingDesktopBrowse() throws Exception {
        URL url = new URL("https://idp.example/authorize?state=a%20b");
        Desktop browser = mock(Desktop.class);
        try (MockedStatic<OSHelper> platform = mockStatic(OSHelper.class);
             MockedStatic<Desktop> desktop = mockStatic(Desktop.class);
             MockedConstruction<ProcessBuilder> processes = mockConstruction(ProcessBuilder.class)) {
            platform.when(OSHelper::isWindows).thenReturn(true);
            desktop.when(Desktop::isDesktopSupported).thenReturn(true);
            desktop.when(Desktop::getDesktop).thenReturn(browser);
            when(browser.isSupported(Desktop.Action.BROWSE)).thenReturn(true);

            AcquireTokenByInteractiveFlowSupplier.openDefaultSystemBrowser(url);

            verify(browser).browse(url.toURI());
            assertTrue(processes.constructed().isEmpty());
        }
    }
}
