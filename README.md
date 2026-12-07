# Microsoft Authentication Library (MSAL) for Java

Build    | Reference Docs
-----------------|---------------
[![Build status](https://identitydivision.visualstudio.com/IDDP/_apis/build/status/CI/Java/MSAL%20Java%20CI%20Build?branchName=dev)](https://identitydivision.visualstudio.com/IDDP/_build/latest?definitionId=762)| [MSAL Java reference](https://learn.microsoft.com/en-us/java/api/com.microsoft.aad.msal4j?view=msal-java-latest)

The Microsoft Authentication Library for Java (MSAL4J) enables applications to integrate with the [Microsoft identity platform](https://docs.microsoft.com/en-us/azure/active-directory/develop/). It allows you to sign in users or apps with Microsoft identities (Azure AD, Microsoft accounts and Azure AD B2C accounts) and obtain tokens to call Microsoft APIs such as [Microsoft Graph](https://graph.microsoft.io/) or your own APIs registered with the Microsoft identity platform. It is built using industry standard OAuth2 and OpenID Connect protocols.

Quick links:

| [Getting Started](https://docs.microsoft.com/en-us/azure/active-directory/develop/web-app-quickstart?pivots=devlang-java) | [Home](https://github.com/AzureAD/microsoft-authentication-library-for-java/wiki) | [Samples](https://github.com/Azure-Samples/ms-identity-msal-java-samples) | [Support](README.md#community-help-and-support) | [Feedback](https://forms.office.com/r/6AhHwQp3pe)
| --- | --- | --- | --- | --- |

## Install

The library supports the following Java environments:
- Java 8 (or higher)

Current version - 1.26.1

You can find the changes for each version in the [change log](https://github.com/AzureAD/microsoft-authentication-library-for-java/blob/dev/changelog.txt).

You can get the com.microsoft.aad.msal4j package through Maven or Gradle.

### Maven
Find [the latest package in the Maven repository](https://mvnrepository.com/artifact/com.microsoft.azure/msal4j).
```xml
<dependency>
    <groupId>com.microsoft.azure</groupId>
    <artifactId>msal4j</artifactId>
    <version>1.26.1</version>
</dependency>
```
### Gradle

```gradle
implementation group: 'com.microsoft.azure', name: 'com.microsoft.aad.msal4j', version: '1.26.1'
```

## Usage

MSAL4J supports multiple [application types and authentication scenarios](https://docs.microsoft.com/azure/active-directory/develop/authentication-flows-app-scenarios).

Refer the [Wiki](https://github.com/AzureAD/microsoft-authentication-library-for-java/wiki) pages for more details on the usage of MSAL Java and the supported scenarios.

### Certificate client assertions

The existing `ClientCredentialFactory.createFromCertificate(privateKey, leafCertificate)`,
`createFromCertificateChain(privateKey, certificates)` (leaf first), and PKCS#12
stream overload automatically sign RS256 for RSA certificates or ES256, ES384,
and ES512 for named P-256, P-384, and P-521 EC leaf certificates, respectively.
No new API or configuration is needed. EC keys must match the leaf certificate;
certificates with key-agreement-only KeyUsage (neither digitalSignature nor
contentCommitment) are rejected. Explicit and unsupported EC parameters are
rejected. Non-exportable private keys work
through a configured JCA signing provider. EC assertions use the unpadded
base64url SHA-256 leaf thumbprint (`x5t#S256`). The existing RSA SHA-1/SHA-256
thumbprint policy remains unchanged. The certificate chain is sent in `x5c`
only when `sendX5c` is enabled.

The same APIs support **ML-DSA-44, ML-DSA-65, and ML-DSA-87** when the JCA
providers on the consuming runtime support the leaf subject key and private
key. MSAL selects the parameter set from the leaf SubjectPublicKeyInfo (not
the issuer), checks the key pair by signing and verifying, and signs the
complete JWS input with pure ML-DSA and an empty context, as specified by
[RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html#section-5). The raw
signature and SHA-256 leaf thumbprint use unpadded base64url. There is no
RSA fallback and no additional provider shipped by MSAL.

When ML-DSA KeyUsage is present, it must permit digital signatures, content
commitment, certificate signing or CRL signing, and must not permit key/data
encipherment, key agreement, encipherOnly or decipherOnly. An absent KeyUsage
is accepted. RSA and ECDSA policies are unchanged.

A token-cache hit needs no assertion. Every token POST gets a newly signed
assertion for the resolved endpoint, including tenant overrides; MSAL Java
does not reuse certificate assertions until (or beyond) their expiration.

A provider may expose a parameter-set-specific `Signature` service or only
`Signature.ML-DSA`; customers need not register aliases. The leaf still
determines the JOSE algorithm. MSAL passes the original key to JCA and does
not retry a signing operation after provider selection.

Java 8 remains the SDK baseline. OpenJDK added ML-DSA in Java 24; provider,
JDK update and key encoding matter, especially for `KeyStore.getInstance("PKCS12")`.
The PKCS#12 overload requires exactly one recoverable private-key entry,
an X.509 leaf, and an encoding accepted by the installed provider. MSAL does
not convert unsupported encodings. Temurin 25.0.5.1's SUN provider was verified
with seed-only, expanded-key-only, and seed-plus-expanded PKCS#8 keys inside
PKCS#12 for all three parameter sets. This is not a guarantee for other
providers or JDK updates. For a provider-managed/non-exportable key,
use the existing `PrivateKey` plus certificate/chain overload instead.
Windows certificate-store access depends on the Java provider and key ACLs,
not solely on Windows or .NET support.

For **non-shipping validation only**, an optional [SymCrypt companion JAR](build/symcrypt-companion/README.md)
can sign on Windows/Linux x86-64 without a configured ML-DSA JCA provider. It does not change
the public credential API, install a provider, or add runtime dependencies to the regular SDK.
See its format matrix, deployment instructions, and approval requirements before use.

The secret-free `ML-DSA certificate credentials` PR check runs the ordinary
Java 8 build and unit tests, then requires real signatures on Temurin 25.
A separate Maven consumer outside the checkout checks the built JAR's digest
and exercises its public APIs (including all four confidential grants). Test
counts, the reviewed commit and JAR SHA-256 are in the workflow summary.
Registered lab integration is not part of this check. For registered-credential testing,
run only reviewed code on the authorized Windows agent, never in a PR job.
Bind `MSAL_MLDSA_TENANT_ID`, `MSAL_MLDSA_CLIENT_ID`, `MSAL_MLDSA_SCOPE` and
`MSAL_MLDSA_ALGORITHM` (expected algorithm), and either `MSAL_MLDSA_STORE_ALIAS`
(CurrentUser Windows-MY) or `MSAL_MLDSA_PFX_PATH` plus `MSAL_MLDSA_PFX_PASSWORD`
from protected job settings. Run once per registered key per server:

```powershell
mvn -B -pl msal4j-sdk '-Dtest=MlDsaRegisteredCredential' '-Dmsal.trustedLive=true' "-Djvm=$env:MLDSA_JVM" '-Djacoco.skip=true' test
```

`MLDSA_JVM` is the full path to the capable `java.exe`. The test uses a fresh
application cache, verifies the outgoing assertion independently, forwards it to
the tenant's real token endpoint, and checks that the next call uses the cache.
Keep PII/debug logging disabled. A local signing or captured-transport pass
alone does not establish ESTS acceptance.

The opt-in registered-P-256 test `EcCertificateLiveTest` checks the outgoing
assertion, a real token, and a cache hit. Set **all** of `MSAL_EC_TENANT_ID`,
`MSAL_EC_CLIENT_ID`, `MSAL_EC_PFX_BASE64`, `MSAL_EC_PFX_PASSWORD`, and
`MSAL_EC_SCOPE` to run it. It skips only when none are configured; partial
configuration and failed authentication fail the test. Do not commit credentials.

## Migrating from ADAL
If your application is using ADAL for Java (ADAL4J), we recommend you to update to use MSAL4J. No new feature work will be done in ADAL4J.

See the [ADAL to MSAL migration](https://github.com/AzureAD/microsoft-authentication-library-for-java/wiki/Migrate-to-MSAL-Java) guide.

## Roadmap

You can follow the latest updates and plans for MSAL Java in the [Roadmap](https://github.com/AzureAD/microsoft-authentication-library-for-java/wiki#roadmap) published on our Wiki.

## Contribution

This project welcomes contributions and suggestions. Most contributions require you to agree to a Contributor License Agreement (CLA) declaring that you have the right to, and actually do, grant us the rights to use your contribution. For details, visit https://cla.microsoft.com.
When you submit a pull request, a CLA-bot will automatically determine whether you need to provide a CLA and decorate the PR appropriately (e.g., label, comment). Simply follow the instructions provided by the bot. You will only need to do this once across all repos using our CLA.
This project has adopted the Microsoft Open Source Code of Conduct. For more information see the Code of Conduct FAQ or contact opencode@microsoft.com with any additional questions or comments.

## Samples and Documentation

We provide a [full suite of sample applications](https://aka.ms/aaddevsamplesv2) and [documentation](https://docs.microsoft.com/en-us/azure/active-directory/develop/) to help you get started with learning the Microsoft identity platform.

## Community Help and Support

We leverage [Stack Overflow](http://stackoverflow.com/) to work with the community on supporting Azure Active Directory and its SDKs, including this one! We highly recommend you ask your questions on Stack Overflow (we're all on there!) Also browser existing issues to see if someone has had your question before.

We recommend you use the "msal" tag so we can see it! Here is the latest Q&A on Stack Overflow for MSAL: [http://stackoverflow.com/questions/tagged/msal](http://stackoverflow.com/questions/tagged/msal)

## Submit Feedback
We'd like your thoughts on this library. Please complete [this short survey.](https://forms.office.com/r/6AhHwQp3pe)

## Security Reporting

If you find a security issue with our libraries or services please report it to [secure@microsoft.com](mailto:secure@microsoft.com) with as much detail as possible. Your submission may be eligible for a bounty through the [Microsoft Bounty](http://aka.ms/bugbounty) program. Please do not post security issues to GitHub Issues or any other public site. We will contact you shortly upon receiving the information. We encourage you to get notifications of when security incidents occur by visiting [this page](https://technet.microsoft.com/security/dd252948) and subscribing to Security Advisory Alerts.

## We Value and Adhere to the Microsoft Open Source Code of Conduct

This project has adopted the [Microsoft Open Source Code of Conduct](https://opensource.microsoft.com/codeofconduct/). For more information see the [Code of Conduct FAQ](https://opensource.microsoft.com/codeofconduct/faq/) or contact [opencode@microsoft.com](mailto:opencode@microsoft.com) with any additional questions or comments.
