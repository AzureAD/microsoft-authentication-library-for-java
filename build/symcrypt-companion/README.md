# Optional Java ML-DSA companion (validation only)

No artifact is released or supported for production by this change. Use the existing
`ClientCredentialFactory.createFromCertificate(pfxStream, password)` or
`createFromCertificate[Chain](privateKey, leafOrChain)` and ordinary token APIs.
No callback, algorithm selector, JCA configuration, compiler or runtime download is required.

| Input | Without a suitable configured JCA signature service, companion present |
|---|---|
| Single-key, password-protected SunPKCS12 PFX, native loader can authenticate/read the alias and certificate chain but cannot recover an ML-DSA private key | All three parameter sets. Tested RFC 9881 seed `[0]`, expanded `OCTET STRING`, and matching seed+expanded `SEQUENCE`. MSAL replays at most 16 MiB to BC's PKCS12 keystore only after the SunPKCS12 missing subject-OID KeyFactory error. Does not bypass an unsupported PBE/MAC, malformed PFX, bad password, missing/extra key alias or access error. |
| Already loaded concrete BC 1.87 ML-DSA software private key + X.509 leaf/chain | Accepted when algorithm and leaf match. Pure SymCrypt imports the 32-byte seed if available, otherwise the expanded key. Verification uses the subject bits in the original leaf, not the issuer or a reconstructed Java 8 SPKI. |
| Opaque HSM, Windows-MY or other provider-owned key | Requires its configured JCA signer. Never exported to this bridge. Other private-key implementations, including arbitrary objects advertising `PKCS#8`, are not automatically extractable. |
| PEM or raw PKCS#8/SPKI, or a store Java cannot open | No new public importer. A call to `KeyFactory`/`CertificateFactory` or store access **before calling MSAL** can still fail on old Java; the companion cannot intercept it. Use a supported PFX or provide already-loaded key and certificate objects. |
| Configured native/provider signing, including opaque keys; RSA and EC | Existing flow remains preferred. Rejection by an available signer, failed key proof, or a signing error is not retried with SymCrypt. No RSA/ECDSA fallback. |

### Build once, install, consume offline

The **artifact producer**, not the application, runs PowerShell 7 `./prepare.ps1` in this directory,
then `mvn install` (use a private `-Dmaven.repo.local=...` for validation). To build without a
GitHub download, pass `-ArchiveDirectory <verified-release-cache>` to the script. `mvn clean`
removes the prepared resources: prepare again after cleaning. The resulting standalone
`com.microsoft.msal.validation:msal4j-symcrypt:103.13.0-validation.1` JAR contains both prebuilt
modules and upstream notices. No C/C++ toolchain, NuGet artifact or source build is used.
The [separate Maven consumer](../mldsa-consumer/pom.xml) shows the optional application dependency
under its `symcrypt-validation` profile; resolve the JAR, its POM and pinned transitive JNA 5.19.1
and BC bcprov-jdk18on 1.87 at **deployment**, not token acquisition. Use a regular shared application
classpath; Android, other CPUs/OSes, OSGi and JPMS module-path deployments are not validated.

The companion uses an absolute private path, verifies the module digest **before**
loading it with JNA, resolves every required symbol and checks
`SymCryptModuleInitEx(103,13)`. Linux needs an executable filesystem and a compatible
glibc/x86-64 environment. Do not set JNA boot-path overrides or use untrusted classpaths,
temp directories, LocalAppData paths, or native-loader environments. Key handles are freed after
each operation; temporary private bytes are cleared. Linux removes its temporary library and
directory at normal shutdown. The upstream Windows DLL deliberately pins itself until process
exit, so Windows keeps **one non-secret module per digest** under
`%LOCALAPPDATA%\msal4j-symcrypt-validation\<sha256>` (ordinary private per-user ACL required).
Each JVM verifies both packaged and cached bytes; no per-launch DLL or install file is retained.
After stopping JVMs, deployment owners may remove retired digest directories. A hard crash can
leave non-secret temporary files for host cleanup.

### Provenance, maintenance and release boundary

Upstream: [microsoft/SymCrypt v103.13.0](https://github.com/microsoft/SymCrypt/releases/tag/v103.13.0),
commit `286762b7730e2b780678f5ab11fef2b1bad639e0`. `prepare.ps1` pins the SHA-256 of both the
official Windows amd64 ZIP / Linux generic amd64 tarball and each extracted release library.
Only release DLL/SO and upstream MIT LICENSE/NOTICE are embedded; no test modules, debug
symbols, SDK headers or signing material. The binding uses only `ModuleInitEx`, `MlDsakeyAllocate`,
`MlDsakeySetValue`, `MlDsakeyFree`, `MlDsaSign`, `MlDsaVerify` from the exact release header
(all names prefixed `SymCrypt`). JNA `long` represents 64-bit `SIZE_T` on these two ABIs;
flags zero, context NULL/0, no prehash or no-FIPS flag. This is not a FIPS certification claim.

SymCrypt owns upstream fixes. **MSAL Java code owners** must review upstream fixes/advisories,
licenses, provenance, asset/signature policy, JNA/BC versions and ABI, refresh both digest
pairs, validate both platforms and coordinate a new companion version; **application/deployment
owners** update their pinned dependencies and redeploy/restart. Updating a system library
does not patch the private module. There is no auto-update.

The companion is intentionally **outside** the release reactor, has no distribution management,
and disables Maven deployment. Do not publish, sign, attach binaries to PRs or use a production
coordinate without explicit MSAL release/security approval and an assigned shipping/servicing owner.
The secret-free packaged-consumer gate (`build/test-mldsa.ps1`) runs on Windows Server 2022 x64,
Windows Server 2025 x64 and Ubuntu 24.04 x64. It verifies both installed JAR hashes, old-JVM
PFX/grant behavior, absent/tampered modules in copies of the JAR, and native preference.
Captured requests do not establish live ESTS acceptance; never supply production or lab secrets to PR CI.
