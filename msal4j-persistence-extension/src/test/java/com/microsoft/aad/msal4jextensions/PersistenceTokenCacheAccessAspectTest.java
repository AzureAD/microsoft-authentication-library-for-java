// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

package com.microsoft.aad.msal4jextensions;

import com.microsoft.aad.msal4j.IAccount;
import com.microsoft.aad.msal4j.ITokenCache;
import com.microsoft.aad.msal4j.ITokenCacheAccessContext;
import com.microsoft.aad.msal4jextensions.persistence.ICacheAccessor;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

public class PersistenceTokenCacheAccessAspectTest {

    @Rule
    public TemporaryFolder folder = new TemporaryFolder();

    private String lockFilePath;
    private String stored;
    private PersistenceTokenCacheAccessAspect aspect;

    @Before
    public void init() throws IOException {
        lockFilePath = new File(folder.getRoot(), ".lockfile").getPath();

        PersistenceSettings settings = PersistenceSettings.builder("test.cache", folder.getRoot().toPath())
                .setLockRetry(10, 1)
                .build();
        aspect = new PersistenceTokenCacheAccessAspect(settings, new ICacheAccessor() {
            public byte[] read() {
                return stored == null ? null : stored.getBytes(StandardCharsets.UTF_8);
            }

            public void write(byte[] data) {
                stored = new String(data, StandardCharsets.UTF_8);
            }

            public void delete() {
                stored = null;
            }
        });
    }

    @Test
    public void readLeavesTheLockFree() throws IOException {
        stored = "cached";
        TestCache cache = new TestCache("");
        ITokenCacheAccessContext read = context(cache, false);

        aspect.beforeCacheAccess(read);
        aspect.afterCacheAccess(read);

        Assert.assertEquals("cached", cache.data);
        assertLockIsFree();
    }

    @Test
    public void writeSavesAndLeavesTheLockFree() throws IOException {
        ITokenCacheAccessContext write = context(new TestCache("new data"), true);

        aspect.beforeCacheAccess(write);
        aspect.afterCacheAccess(write);

        Assert.assertEquals("new data", stored);
        assertLockIsFree();
    }

    // A read that finds the cache file unchanged never takes the lock, so finishing it must not release the
    // lock of a write that is still in progress.
    @Test
    public void readThatSkippedTheLockKeepsAWritersLock() throws IOException {
        ITokenCacheAccessContext write = context(new TestCache(""), true);
        aspect.beforeCacheAccess(write);

        ITokenCacheAccessContext read = context(new TestCache(""), false);
        aspect.beforeCacheAccess(read);
        aspect.afterCacheAccess(read);

        try {
            new CrossProcessCacheFileLock(lockFilePath, 10, 1).lock();
            Assert.fail("The writer's lock was released by the read");
        } catch (CacheFileLockAcquisitionException expected) {
        }

        aspect.afterCacheAccess(write);
        assertLockIsFree();
    }

    private void assertLockIsFree() throws IOException {
        CrossProcessCacheFileLock probe = new CrossProcessCacheFileLock(lockFilePath, 10, 1);
        probe.lock();
        probe.unlock();
    }

    private static ITokenCacheAccessContext context(ITokenCache cache, boolean hasCacheChanged) {
        return new ITokenCacheAccessContext() {
            public ITokenCache tokenCache() {
                return cache;
            }

            public String clientId() {
                return "client";
            }

            public IAccount account() {
                return null;
            }

            public boolean hasCacheChanged() {
                return hasCacheChanged;
            }
        };
    }

    private static class TestCache implements ITokenCache {
        String data;

        TestCache(String data) {
            this.data = data;
        }

        public void deserialize(String data) {
            this.data = data;
        }

        public String serialize() {
            return data;
        }
    }
}
