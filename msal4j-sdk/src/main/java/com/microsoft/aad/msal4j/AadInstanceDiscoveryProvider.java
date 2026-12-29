// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

package com.microsoft.aad.msal4j;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.URL;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
import java.util.Map;
import java.util.HashMap;
import java.util.concurrent.*;
import java.util.regex.Pattern;

class AadInstanceDiscoveryProvider {

    private static final String DEFAULT_TRUSTED_HOST = "login.microsoftonline.com";
    private static final String AUTHORIZE_ENDPOINT_TEMPLATE = "https://{host}/{tenant}/oauth2/v2.0/authorize";
    private static final String INSTANCE_DISCOVERY_ENDPOINT_TEMPLATE = "https://{host}/common/discovery/instance";
    private static final String INSTANCE_DISCOVERY_REQUEST_PARAMETERS_TEMPLATE = "?api-version=1.1&authorization_endpoint={authorizeEndpoint}";
    private static final String HOST_TEMPLATE_WITH_REGION = "{region}.login.microsoft.com";
    private static final String SOVEREIGN_HOST_TEMPLATE_WITH_REGION = "{region}.{host}";
    private static final String REGION_NAME = "REGION_NAME";
    private static final int PORT_NOT_SET = -1;

    //Azure region names form a single DNS label: lowercase alphanumeric characters and internal hyphens,
    //starting with a letter and ending with an alphanumeric character (westus, east-us-2, etc.).
    private static final Pattern VALID_REGION = Pattern.compile("^[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$");

    // For information of the current api-version refer: https://docs.microsoft.com/en-us/azure/virtual-machines/windows/instance-metadata-service#versioning
    private static final String DEFAULT_API_VERSION = "2021-02-01";
    private static final String IMDS_ENDPOINT = "http://169.254.169.254/metadata/instance/compute?api-version=" + DEFAULT_API_VERSION;

    private static final int IMDS_TIMEOUT = 2;
    private static final TimeUnit IMDS_TIMEOUT_UNIT = TimeUnit.SECONDS;
    static final TreeSet<String> TRUSTED_HOSTS_SET = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);
    static final TreeSet<String> TRUSTED_SOVEREIGN_HOSTS_SET = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);

    private static final Logger LOG = LoggerFactory.getLogger(AadInstanceDiscoveryProvider.class);

    static ConcurrentHashMap<String, InstanceDiscoveryMetadataEntry> cache = new ConcurrentHashMap<>();

    //Hosts whose metadata was confirmed by instance discovery or provided by the application, plus regional hosts
    //  derived from them. The cache is shared by all applications, so applications that validate authorities only
    //  rely on cached entries for these hosts and for well-known Microsoft hosts.
    static final Set<String> validatedHosts = ConcurrentHashMap.newKeySet();

    static {
        TRUSTED_SOVEREIGN_HOSTS_SET.addAll(Arrays.asList(
                "login.chinacloudapi.cn",
                "login.partner.microsoftonline.cn",
                "login-us.microsoftonline.com",
                "login.microsoftonline.de",
                "login.microsoftonline.us",
                "login.usgovcloudapi.net",
                "login.sovcloud-identity.fr",
                "login.sovcloud-identity.de",
                "login.sovcloud-identity.sg"));

        TRUSTED_HOSTS_SET.addAll(Arrays.asList(
                DEFAULT_TRUSTED_HOST,
                "login.windows.net",
                "login.microsoft.com",
                "sts.windows.net"));

        TRUSTED_HOSTS_SET.addAll(TRUSTED_SOVEREIGN_HOSTS_SET);
    }

    static InstanceDiscoveryMetadataEntry getMetadataEntry(URL authorityUrl,
                                                           boolean validateAuthority,
                                                           MsalRequest msalRequest,
                                                           ServiceBundle serviceBundle) {
        String originalHost = authorityUrl.getHost();
        String host = originalHost;

        //If instanceDiscovery flag set to false OR this is a managed identity scenario, cache a basic instance metadata entry to skip this and future lookups
        if (msalRequest.application() instanceof ManagedIdentityApplication || !((AbstractClientApplicationBase) msalRequest.application()).instanceDiscovery()) {
            if (cache.get(host) == null) {
                LOG.debug("Instance discovery set to false, caching a default entry.");
                cacheInstanceDiscoveryMetadata(host);
            }
            return cache.get(host);
        }

        AbstractClientApplicationBase application = (AbstractClientApplicationBase) msalRequest.application();
        boolean useRegionalEndpoint = shouldUseRegionalEndpoint(msalRequest);
        boolean validationRequired = isAuthorityValidationRequired(validateAuthority, msalRequest);

        //If a region was set by an app developer or previously found through autodetection, adjust the authority host to use it
        if (useRegionalEndpoint && application.azureRegion() != null) {
            host = getRegionalizedHost(originalHost, application.azureRegion());
        }

        //If there is no cached instance metadata, do instance discovery cache the result
        if (cache.get(host) == null) {
            LOG.debug("No cached instance metadata, will attempt instance discovery.");

            if (useRegionalEndpoint) {
                LOG.debug("Region API used, will attempt to discover Azure region.");

                //Server side telemetry requires the result from region discovery when any part of the region API is used
                String detectedRegion = discoverRegion(msalRequest, serviceBundle);

                //If region autodetection is enabled and a specific region was not already set, set the application's
                // region to the discovered region so that future requests can skip the IMDS endpoint call
                if (application.azureRegion() == null
                        && application.autoDetectRegion()
                        && detectedRegion != null) {
                    LOG.debug("Region autodetection found {}, this region will be used for future calls.", detectedRegion);

                    //The regional host is built first so that a region which cannot be used is not stored on the
                    //  application, where it would affect every later request made by that application
                    host = getRegionalizedHost(originalHost, detectedRegion);
                    application.azureRegion = detectedRegion;
                }

                serviceBundle.getServerSideTelemetry().getCurrentRequest().regionOutcome(
                        determineRegionOutcome(detectedRegion, application.azureRegion(), application.autoDetectRegion()));
            }

            doInstanceDiscoveryAndCache(authorityUrl, validateAuthority, msalRequest, serviceBundle);
        } else if (validationRequired && !isValidatedHost(originalHost)) {
            LOG.debug("Cached instance metadata for {} was not validated, will attempt instance discovery.", originalHost);
            doInstanceDiscoveryAndCache(authorityUrl, validateAuthority, msalRequest, serviceBundle);
        }

        if (validationRequired && !isValidatedHost(originalHost)) {
            throw authorityValidationFailedException(originalHost);
        }

        //Regional metadata is only cached once the authority it was derived from has been handled by instance discovery
        if (!host.equalsIgnoreCase(originalHost)) {
            cacheRegionInstanceMetadata(originalHost, host);
        }

        return cache.get(host);
    }

    static Set<String> getAliases(String host) {
        if (cache.containsKey(host)) {
            return cache.get(host).aliases();
        } else {
            return Collections.singleton(host);
        }
    }

    static AadInstanceDiscoveryResponse parseInstanceDiscoveryMetadata(String instanceDiscoveryJson) {

        try {
            return JsonHelper.convertJsonStringToJsonSerializableObject(instanceDiscoveryJson, AadInstanceDiscoveryResponse::fromJson);
        } catch (Exception ex) {
            throw new MsalClientException("Error parsing instance discovery response. Data must be " +
                    "in valid JSON format. For more information, see https://aka.ms/msal4j-instance-discovery",
                    AuthenticationErrorCode.INVALID_INSTANCE_DISCOVERY_METADATA);
        }
    }

    private static void cacheInstanceDiscoveryResponse(String host,
                                                       AadInstanceDiscoveryResponse aadInstanceDiscoveryResponse) {

        boolean hostCached = false;
        if (aadInstanceDiscoveryResponse != null && aadInstanceDiscoveryResponse.metadata() != null) {
            for (InstanceDiscoveryMetadataEntry entry : aadInstanceDiscoveryResponse.metadata()) {
                for (String alias : entry.aliases()) {
                    cache.put(alias, entry);
                    hostCached |= alias.equalsIgnoreCase(host);
                }
            }
        }

        //Replace any metadata previously cached for the host, as it may not have come from a validated source
        if (!hostCached) {
            InstanceDiscoveryMetadataEntry knownEntry = KnownMetadataProvider.getMetadataEntry(host);
            if (knownEntry != null) {
                cache.put(host, knownEntry);
                for (String alias : knownEntry.aliases()) {
                    cache.putIfAbsent(alias, knownEntry);
                }
            } else {
                cache.put(host, new InstanceDiscoveryMetadataEntry(host, host, Collections.singleton(host)));
            }
        }
    }

    /**
     * Caches instance discovery metadata which could not be validated, and which is therefore only used by
     * applications that do not validate authorities. Metadata is only cached for the requested host, and never
     * replaces metadata for hosts which applications that validate authorities rely on.
     */
    private static void cacheUnvalidatedInstanceDiscoveryResponse(String host,
                                                                  AadInstanceDiscoveryResponse aadInstanceDiscoveryResponse) {
        if (aadInstanceDiscoveryResponse == null || aadInstanceDiscoveryResponse.metadata() == null
                || isValidatedHost(host)) {
            cacheInstanceDiscoveryMetadata(host);
            return;
        }

        for (InstanceDiscoveryMetadataEntry entry : aadInstanceDiscoveryResponse.metadata()) {
            for (String alias : entry.aliases()) {
                if (alias.equalsIgnoreCase(host)) {
                    cache.put(host, entry);
                    return;
                }
            }
        }

        cacheInstanceDiscoveryMetadata(host);
    }

    static void cacheInstanceDiscoveryMetadata(String host) {
        InstanceDiscoveryMetadataEntry knownEntry = KnownMetadataProvider.getMetadataEntry(host);
        if (knownEntry != null) {
            for (String alias : knownEntry.aliases()) {
                cache.putIfAbsent(alias, knownEntry);
            }
        } else {
            cache.putIfAbsent(host, new InstanceDiscoveryMetadataEntry(host, host, Collections.singleton(host)));
        }
    }

    private static boolean shouldUseRegionalEndpoint(MsalRequest msalRequest){
        if (((AbstractClientApplicationBase) msalRequest.application()).azureRegion() != null
                || ((AbstractClientApplicationBase) msalRequest.application()).autoDetectRegion()){
            //This class type check is a quick and dirty fix to accommodate changes to the internal workings of the region API
            //
            //ESTS-R only supports a small, but growing, number of scenarios, and the original design failed silently whenever
            //  regions could not be used. To avoid a breaking change this check will allow supported flows to use regions,
            //  and unsupported flows will continue to fall back to global, but with an added warning and a link to more info
            if (msalRequest.getClass() == ClientCredentialRequest.class) {
                return true;
            } else {
                //Avoid unnecessary warnings when looking for cached tokens by checking if request was a silent call
                if (msalRequest.getClass() != SilentRequest.class) {
                    LOG.warn("Regional endpoints are only available for client credential flow, request will fall back to using the global endpoint. See here for more information about supported scenarios: https://aka.ms/msal4j-azure-regions");
                }
                return false;
            }
        }
        return false;
    }

    static void cacheRegionInstanceMetadata(String originalHost, String regionalHost) {

        Set<String> aliases = new HashSet<>();
        aliases.add(originalHost);

        InstanceDiscoveryMetadataEntry regionalEntry = new InstanceDiscoveryMetadataEntry(regionalHost, originalHost, aliases);

        //A regional host is trusted to the same extent as the host it was derived from
        if (isValidatedHost(originalHost)) {
            if (!validatedHosts.contains(normalizeHost(regionalHost)) || !cache.containsKey(regionalHost)) {
                cache.put(regionalHost, regionalEntry);
                validatedHosts.add(normalizeHost(regionalHost));
            }
        } else {
            cache.putIfAbsent(regionalHost, regionalEntry);
        }
    }

    /**
     * Checks a region against the Azure region naming convention and DNS-label constraints required
     * when it is used to construct a regional authority host.
     */
    static boolean isValidRegion(String region) {
        return region != null && VALID_REGION.matcher(region).matches();
    }

    /**
     * Regions which do not follow the Azure region naming convention are rejected, as they would otherwise be
     * used to build a malformed authority host and lead to failed or misdirected token requests.
     */
    static MsalClientException invalidRegionException(String region) {
        return new MsalClientException(String.format("Invalid region '%s': region must start with a lowercase " +
                "letter and contain only lowercase alphanumeric characters and hyphens", region),
                AuthenticationErrorCode.INVALID_REGION);
    }

    static String getRegionalizedHost(String host, String region) {
        String regionalizedHost;

        if (region == null){
            return host;
        }

        //Cached calls may already have the regionalized authority, so if the host already starts with the region just return as-is
        if (host.toLowerCase(Locale.ROOT).startsWith(region + ".")) {
            return host;
        }

        //Basic Microsoft authority hosts (login.microsoftonline.com, login.windows.net, etc.) follow one regional URL template,
        //  whereas sovereign cloud endpoints and any non-Microsoft authorities are assumed to follow another template
        if (TRUSTED_HOSTS_SET.contains(host) && !TRUSTED_SOVEREIGN_HOSTS_SET.contains(host)){
            regionalizedHost = HOST_TEMPLATE_WITH_REGION.
                    replace("{region}", region);

        } else {
            regionalizedHost = SOVEREIGN_HOST_TEMPLATE_WITH_REGION.
                    replace("{region}", region).
                    replace("{host}", host);
        }

        return regionalizedHost;
    }

    private static String getAuthorizeEndpoint(String host, String tenant) {
        return AUTHORIZE_ENDPOINT_TEMPLATE.
                replace("{host}", host).
                replace("{tenant}", tenant);
    }

    static String getInstanceDiscoveryEndpoint(URL authorityUrl) {

        String discoveryHost = TRUSTED_HOSTS_SET.contains(authorityUrl.getHost()) ?
                authorityUrl.getHost() :
                DEFAULT_TRUSTED_HOST;

        if (discoveryHost.equalsIgnoreCase(authorityUrl.getHost())) {
            int port = authorityUrl.getPort() == PORT_NOT_SET ?
                    authorityUrl.getDefaultPort() :
                    authorityUrl.getPort();

            discoveryHost += ":" + port;
        }

        return INSTANCE_DISCOVERY_ENDPOINT_TEMPLATE.
                replace("{host}", discoveryHost);
    }

     static AadInstanceDiscoveryResponse sendInstanceDiscoveryRequest(URL authorityUrl,
                                                                             MsalRequest msalRequest,
                                                                             ServiceBundle serviceBundle) {

        String instanceDiscoveryRequestUrl = getInstanceDiscoveryEndpoint(authorityUrl) +
                formInstanceDiscoveryParameters(authorityUrl);

        IHttpResponse httpResponse = executeRequest(instanceDiscoveryRequestUrl, msalRequest.headers().getReadonlyHeaderMap(), msalRequest, serviceBundle);

        //Error responses are not instance discovery metadata, and may not be JSON. The caller decides whether a failed
        //  request can fall back to default metadata.
        if (httpResponse.statusCode() != HttpStatus.HTTP_OK) {
            throw MsalServiceExceptionFactory.fromHttpResponse(httpResponse);
        }

        AadInstanceDiscoveryResponse response = parseInstanceDiscoveryMetadata(httpResponse.body());
        if (response == null) {
            throw new MsalClientException("Instance discovery response was empty.",
                    AuthenticationErrorCode.INVALID_INSTANCE_DISCOVERY_METADATA);
        }

        return response;
    }

    private static int determineRegionOutcome(String detectedRegion, String providedRegion, boolean autoDetect) {
        int regionOutcomeTelemetryValue = 0;//By default, assume region API was not used
        if (providedRegion != null) {//Developer provided a region
            if (detectedRegion == null) {//Region autodetection failed
                regionOutcomeTelemetryValue = RegionTelemetry.REGION_OUTCOME_DEVELOPER_AUTODETECT_FAILED.telemetryValue;
            } else if (providedRegion.equals(detectedRegion)) {//Provided and detected regions match
                regionOutcomeTelemetryValue = RegionTelemetry.REGION_OUTCOME_DEVELOPER_AUTODETECT_MATCH.telemetryValue;
            } else {//Mismatch between provided and detected regions
                regionOutcomeTelemetryValue = RegionTelemetry.REGION_OUTCOME_DEVELOPER_AUTODETECT_MISMATCH.telemetryValue;
            }
        } else if (autoDetect) {//Developer enabled region autodetection
            if (detectedRegion == null) {//Region autodetection failed
                regionOutcomeTelemetryValue = RegionTelemetry.REGION_OUTCOME_AUTODETECT_FAILED.telemetryValue;
            } else {//Region autodetection succeeded
                regionOutcomeTelemetryValue = RegionTelemetry.REGION_OUTCOME_AUTODETECT_SUCCESS.telemetryValue;
            }
        }

        return regionOutcomeTelemetryValue;
    }

    private static String formInstanceDiscoveryParameters(URL authorityUrl) {
        return INSTANCE_DISCOVERY_REQUEST_PARAMETERS_TEMPLATE.replace("{authorizeEndpoint}",
                getAuthorizeEndpoint(authorityUrl.getHost(),
                        Authority.getTenant(authorityUrl, Authority.detectAuthorityType(authorityUrl))));
    }

    private static IHttpResponse executeRequest(String requestUrl, Map<String, String> headers, MsalRequest msalRequest, ServiceBundle serviceBundle) {
        HttpRequest httpRequest = new HttpRequest(
                HttpMethod.GET,
                requestUrl,
                headers);

        return serviceBundle.getHttpHelper().executeHttpRequest(
                httpRequest,
                msalRequest.requestContext(),
                serviceBundle);
    }

    static String discoverRegion(MsalRequest msalRequest, ServiceBundle serviceBundle) {

        CurrentRequest currentRequest = serviceBundle.getServerSideTelemetry().getCurrentRequest();

        //Check if the REGION_NAME environment variable has a value for the region
        String region = getRegionName();
        if (region != null) {
            LOG.info("Region found in environment variable: {}", region);

            //An autodetected region that does not follow the Azure region naming convention is treated as a
            //  failed autodetection rather than aborting the request, since it was not explicitly set by the caller
            if (!isValidRegion(region)) {
                LOG.warn("Region '{}' from the REGION_NAME environment variable does not follow the Azure region " +
                        "naming convention, ignoring it.", region);
                currentRequest.regionSource(RegionTelemetry.REGION_SOURCE_FAILED_AUTODETECT.telemetryValue);
                return null;
            }

            currentRequest.regionSource(RegionTelemetry.REGION_SOURCE_ENV_VARIABLE.telemetryValue);

            return region;
        }

        //Check the IMDS endpoint to retrieve current region (will only work if application is running in an Azure VM)
        Map<String, String> headers = new HashMap<>();
        headers.put("Metadata", "true");

        ExecutorService executor = Executors.newSingleThreadExecutor();
        Future<IHttpResponse> future = executor.submit(() -> executeRequest(IMDS_ENDPOINT, headers, msalRequest, serviceBundle));

        String detectedRegion = null;

        try {
            LOG.info("Starting call to IMDS endpoint.");
            IHttpResponse httpResponse = future.get(IMDS_TIMEOUT, IMDS_TIMEOUT_UNIT);
            //If call to IMDS endpoint was successful, parse the region from the JSON response body
            if (httpResponse.statusCode() == HttpStatus.HTTP_OK) {
                detectedRegion = parseRegionFromImdsResponse(httpResponse.body());
            }

            if (!StringHelper.isBlank(detectedRegion)) {
                LOG.info("Region retrieved from IMDS endpoint: {}", detectedRegion);
                currentRequest.regionSource(RegionTelemetry.REGION_SOURCE_IMDS.telemetryValue);
            } else {
                LOG.warn("Call to local IMDS failed with status code: {}, or response was empty or missing a region", httpResponse.statusCode());
                currentRequest.regionSource(RegionTelemetry.REGION_SOURCE_FAILED_AUTODETECT.telemetryValue);
            }
        } catch (Exception ex) {
            // handle other exceptions
            //IMDS call failed, cannot find region
            //The IMDS endpoint is only available from within an Azure environment, so the most common cause of this
            //  exception will likely be java.net.SocketException: Network is unreachable: connect
            LOG.warn("Exception during call to local IMDS endpoint: {}", ex.getMessage());
            currentRequest.regionSource(RegionTelemetry.REGION_SOURCE_FAILED_AUTODETECT.telemetryValue);
            future.cancel(true);

        } finally {
            executor.shutdownNow();
        }

        if (StringHelper.isBlank(detectedRegion)) {
            return null;
        }

        //An autodetected region that does not follow the Azure region naming convention is treated as a failed
        //  autodetection rather than aborting the request. Validation happens outside of the try/catch above so
        //  that it is not mistaken for an IMDS communication failure and silently swallowed
        if (!isValidRegion(detectedRegion)) {
            LOG.warn("Region '{}' detected from the IMDS endpoint does not follow the Azure region naming " +
                    "convention, ignoring it.", detectedRegion);
            currentRequest.regionSource(RegionTelemetry.REGION_SOURCE_FAILED_AUTODETECT.telemetryValue);
            return null;
        }

        return detectedRegion;
    }

    static String getRegionName() {
        return System.getenv(REGION_NAME);
    }

    /**
     * Parses the region from the IMDS {@code /compute} JSON response body, reading the
     * {@code location} field. Returns {@code null} when the body is blank, the
     * {@code location} field is missing/null, or the body is not valid JSON, so that all
     * unusable responses funnel into the same failed-autodetection path.
     */
    static String parseRegionFromImdsResponse(String responseBody) {
        if (StringHelper.isBlank(responseBody)) {
            return null;
        }

        try {
            ImdsComputeResponse computeResponse = JsonHelper.convertJsonStringToJsonSerializableObject(
                    responseBody, ImdsComputeResponse::fromJson);

            return computeResponse == null ? null : computeResponse.location();
        } catch (Exception ex) {
            //Malformed JSON: treat as an unusable response (region stays null) so the failure
            //  is consistent with the empty/missing-location cases instead of surfacing a parse error
            LOG.warn("Failed to parse IMDS compute response: {}", ex.getMessage());
            return null;
        }
    }

    private static void doInstanceDiscoveryAndCache(URL authorityUrl,
                                                    boolean validateAuthority,
                                                    MsalRequest msalRequest,
                                                    ServiceBundle serviceBundle) {

        AadInstanceDiscoveryResponse aadInstanceDiscoveryResponse = null;
        String host = authorityUrl.getHost();

        if (msalRequest.application().authenticationAuthority.authorityType.equals(AuthorityType.AAD)) {
            try {
                aadInstanceDiscoveryResponse = sendInstanceDiscoveryRequest(authorityUrl, msalRequest, serviceBundle);
            } catch (MsalServiceException ex) {
                // Throw "invalid_instance" errors: this means the authority itself is invalid.
                if (AuthenticationErrorCode.INVALID_INSTANCE.equals(ex.errorCode())) {
                    throw ex;
                }
                handleFailedInstanceDiscovery(host, validateAuthority, ex);
                return;
            } catch (Exception e) {
                handleFailedInstanceDiscovery(host, validateAuthority, e);
                return;
            }

            if (validateAuthority) {
                validate(aadInstanceDiscoveryResponse);
            }
        }

        if (aadInstanceDiscoveryResponse != null && !StringHelper.isBlank(aadInstanceDiscoveryResponse.tenantDiscoveryEndpoint())) {
            cacheValidatedInstanceDiscoveryResponse(host, aadInstanceDiscoveryResponse);
        } else {
            cacheUnvalidatedInstanceDiscoveryResponse(host, aadInstanceDiscoveryResponse);
        }
    }

    /**
     * Handles instance discovery requests that failed for reasons other than an invalid authority, such as
     * network errors, server errors, or responses that could not be parsed. Fallback metadata may be used
     * if the host is a well-known cloud or authority validation is disabled, otherwise the authority cannot be
     * validated and an exception is thrown.
     */
    private static void handleFailedInstanceDiscovery(String host, boolean validateAuthority, Exception ex) {
        if (validateAuthority && !isKnownHost(host)) {
            LOG.warn("Instance discovery request failed and the authority could not be validated for {}. Error: {}",
                    host, ex.getMessage());
            throw authorityValidationFailedException(host);
        }

        LOG.warn("Instance discovery request failed. MSAL will use fallback instance metadata for {}. Error: {}",
                host, ex.getMessage());
        cacheInstanceDiscoveryMetadata(host);
    }

    private static MsalClientException authorityValidationFailedException(String host) {
        return new MsalClientException(String.format(
                "Unable to validate the authority host '%s' because the instance discovery request failed. " +
                        "Authority validation can only be disabled if the authority is trusted. " +
                        "For more information, see https://aka.ms/msal4j-instance-discovery", host),
                AuthenticationErrorCode.AUTHORITY_VALIDATION_FAILED);
    }

    /**
     * Caches instance discovery metadata which was returned by a successful instance discovery request or
     * provided by the application, and which can therefore be used by applications that validate authorities.
     */
    static void cacheValidatedInstanceDiscoveryResponse(String host, AadInstanceDiscoveryResponse aadInstanceDiscoveryResponse) {
        cacheInstanceDiscoveryResponse(host, aadInstanceDiscoveryResponse);

        validatedHosts.add(normalizeHost(host));
        if (aadInstanceDiscoveryResponse.metadata() != null) {
            for (InstanceDiscoveryMetadataEntry entry : aadInstanceDiscoveryResponse.metadata()) {
                for (String alias : entry.aliases()) {
                    validatedHosts.add(normalizeHost(alias));
                }
                if (entry.preferredNetwork() != null) {
                    validatedHosts.add(normalizeHost(entry.preferredNetwork()));
                }
            }
        }
    }

    private static boolean isAuthorityValidationRequired(boolean validateAuthority, MsalRequest msalRequest) {
        return validateAuthority
                && msalRequest.application().authenticationAuthority.authorityType.equals(AuthorityType.AAD);
    }

    private static boolean isValidatedHost(String host) {
        return isKnownHost(host) || validatedHosts.contains(normalizeHost(host));
    }

    private static boolean isKnownHost(String host) {
        return TRUSTED_HOSTS_SET.contains(host) || KnownMetadataProvider.isKnownEnvironment(host);
    }

    private static String normalizeHost(String host) {
        return host.toLowerCase(Locale.ROOT);
    }

    private static void validate(AadInstanceDiscoveryResponse aadInstanceDiscoveryResponse) {
        if (StringHelper.isBlank(aadInstanceDiscoveryResponse.tenantDiscoveryEndpoint())) {
            throw new MsalServiceException(aadInstanceDiscoveryResponse);
        }
    }
}