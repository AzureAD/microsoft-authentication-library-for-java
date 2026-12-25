// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.
package com.microsoft.msal.symcrypt;

import com.sun.jna.*;
import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.util.*;

/** v103.13.0 ABI, exclusively Windows/Linux x86-64: SIZE_T is 64 bits, UINT32 and enums 32. */
final class NativeModule {
    private static NativeModule instance;
    private final NativeLibrary library;
    private final Function allocate, release, setValue, sign, verify;
    private boolean closed;

    static synchronized NativeModule get() throws GeneralSecurityException {
        if (instance != null) return instance;
        if (!Platform.isIntel() || Native.POINTER_SIZE != 8 || (!Platform.isWindows() && !Platform.isLinux()))
            throw new GeneralSecurityException("No validation SymCrypt module for this OS/architecture");
        boolean windows = Platform.isWindows();
        String file = windows ? "symcrypt.dll" : "libsymcrypt.so.103.13.0";
        String digest = windows ? "55532eb177f309cc68e23e44b58b68f86e0b06cd72405cdb497b53bba09a222a"
                : "3e5f7d6ad1d7740fbce03ba884b6a3b51fc0a815f69715bf946c162619d7b849";
        Path dir = null, path = null, candidate = null;
        NativeLibrary loaded = null;
        try (InputStream in = NativeModule.class.getResourceAsStream("/META-INF/msal4j-symcrypt/" + file)) {
            if (in == null) throw new IOException("Missing packaged SymCrypt " + file);
            dir = windows ? windowsCache(digest) : Files.createTempDirectory("msal4j-symcrypt-").toRealPath();
            path = dir.resolve(file);
            MessageDigest hash = MessageDigest.getInstance("SHA-256");
            candidate = windows ? Files.createTempFile(dir, "install-", ".part") : path;
            Files.copy(new DigestInputStream(in, hash), candidate, StandardCopyOption.REPLACE_EXISTING);
            checkDigest(hash, digest);
            if (windows) {
                // The upstream DLL intentionally pins itself. Reuse one verified per-user file
                // instead of leaking a locked DLL and temporary directory on every JVM exit.
                if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
                    try { Files.move(candidate, path); } catch (FileAlreadyExistsException concurrentInstall) { /* verify below */ }
                }
                if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) throw new IOException("Invalid SymCrypt cache entry");
                try (InputStream cached = new DigestInputStream(Files.newInputStream(path), hash)) {
                    byte[] buffer = new byte[8192];
                    while (cached.read(buffer) != -1) { /* hash the installed file before every load */ }
                }
                checkDigest(hash, digest);
            }
            // Restrict dependent DLL lookup to System32. Never request a module by bare name.
            Map<String, Object> options = new HashMap<>();
            options.put(Library.OPTION_OPEN_FLAGS, windows ? 0x800 : 2);
            options.put(Library.OPTION_CLASSLOADER, NativeModule.class.getClassLoader());
            loaded = NativeLibrary.getInstance(path.toString(), options);
            if (!Files.isSameFile(path, loaded.getFile().toPath())) throw new IOException("Unexpected SymCrypt path");
            NativeModule module = new NativeModule(loaded);
            final Path moduleFile = windows ? null : path, privateDirectory = windows ? null : dir;
            Runtime.getRuntime().addShutdownHook(new Thread(() -> module.close(moduleFile, privateDirectory)));
            instance = module;
            return module;
        } catch (IOException | RuntimeException | LinkageError e) {
            throw new GeneralSecurityException("Cannot load pinned SymCrypt module", e);
        } finally {
            if (windows) delete(candidate);
            if (instance == null) {
                if (loaded != null) loaded.close();
                if (!windows) {
                    delete(path);
                    delete(dir);
                }
            }

        }
    }

    private static Path windowsCache(String digest) throws IOException {
        String local = System.getenv("LOCALAPPDATA");
        if (local == null || !Paths.get(local).isAbsolute()) throw new IOException("No private LocalAppData directory");
        Path home = Paths.get(local).toRealPath();
        Path cache = home.resolve("msal4j-symcrypt-validation").resolve(digest);
        Files.createDirectories(cache);
        if (!cache.equals(cache.toRealPath())) throw new IOException("Redirected SymCrypt cache directory");
        return cache;
    }

    private static void checkDigest(MessageDigest hash, String expected) throws IOException {
        StringBuilder actual = new StringBuilder();
        for (byte b : hash.digest()) actual.append(String.format(Locale.ROOT, "%02x", b));
        if (!expected.contentEquals(actual)) throw new IOException("Invalid packaged SymCrypt digest");
    }

    private NativeModule(NativeLibrary library) throws GeneralSecurityException {
        this.library = library;
        if (library.getFunction("SymCryptModuleInitEx").invokeInt(new Object[]{103, 13}) != 0)
            throw new GeneralSecurityException("Incompatible SymCrypt module ABI");
        allocate = library.getFunction("SymCryptMlDsakeyAllocate");
        release = library.getFunction("SymCryptMlDsakeyFree");
        setValue = library.getFunction("SymCryptMlDsakeySetValue");
        sign = library.getFunction("SymCryptMlDsaSign");
        verify = library.getFunction("SymCryptMlDsaVerify");
    }

    synchronized boolean process(int set, int format, byte[] raw, byte[] msg, byte[] signature)
            throws SignatureException {
        if (closed) throw new SignatureException("SymCrypt module is closed");
        Pointer key = allocate.invokePointer(new Object[]{set});
        if (key == null) throw new SignatureException("SymCrypt key allocation failed");
        try {
            try (Memory value = new Memory(raw.length)) {
                try {
                    value.write(0, raw, 0, raw.length);
                    check(setValue.invokeInt(new Object[]{value, (long)raw.length, format, 0, key}), "key import");
                } finally {
                    value.clear();
                }
            }
            if (format == 3) {
                int result = verify.invokeInt(new Object[]{key, msg, (long)msg.length, null, 0L,
                        signature, (long)signature.length, 0});
                if (result == 0x8010) return false; // SYMCRYPT_SIGNATURE_VERIFICATION_FAILURE
                check(result, "verification");
            } else {
                check(sign.invokeInt(new Object[]{key, msg, (long)msg.length, null, 0L, 0,
                        signature, (long)signature.length}), "signing");
            }
            return true;
        } finally {
            release.invokeVoid(new Object[]{key});
        }
    }

    private static void check(int result, String operation) throws SignatureException {
        if (result != 0) throw new SignatureException("SymCrypt " + operation + " failed: " + result);
    }

    private synchronized void close(Path path, Path dir) {
        closed = true;
        library.close();
        delete(path);
        delete(dir);
    }

    private static void delete(Path path) {
        if (path == null) return;
        try { Files.deleteIfExists(path); } catch (IOException ignored) { path.toFile().deleteOnExit(); }
    }
}
