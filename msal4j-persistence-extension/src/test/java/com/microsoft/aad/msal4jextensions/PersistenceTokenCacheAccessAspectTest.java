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
import java.nio.charset.StandardCharsets;

public class PersistenceTokenCacheAccessAspectTest {

    @Rule
    public TemporaryFolder folder = new TemporaryFolder();

    private File lockFile;
    private InMemoryCacheAccessor accessor;
    private PersistenceTokenCacheAccessAspect aspect;

    @Before
    public void init() throws Exception {
        PersistenceSettings settings = PersistenceSettings.builder("test.cache", folder.getRoot().toPath())
                .setLockRetry(10, 1)
                .build();
        lockFile = new File(folder.getRoot(), ".lockfile");
        accessor = new InMemoryCacheAccessor();
        aspect = new PersistenceTokenCacheAccessAspect(settings, accessor);
    }

    @Test
    public void readReleasesTheLockItTook() {
        accessor.data = "cached";
        FakeTokenCache tokenCache = new FakeTokenCache();
        ITokenCacheAccessContext read = context(tokenCache, false);

        aspect.beforeCacheAccess(read);
        aspect.afterCacheAccess(read);

        Assert.assertEquals("cached", tokenCache.data);
        assertLockIsFree();
    }

    @Test
    public void writeReleasesTheLockAfterSaving() {
        FakeTokenCache tokenCache = new FakeTokenCache();
        tokenCache.data = "new data";
        ITokenCacheAccessContext write = context(tokenCache, true);

        aspect.beforeCacheAccess(write);
        aspect.afterCacheAccess(write);

        Assert.assertEquals("new data", accessor.data);
        assertLockIsFree();
    }

    // A read that finds the cache file unchanged never takes the lock, so finishing it must not release the
    // lock that a write in progress holds.
    @Test
    public void readThatSkippedTheLockDoesNotReleaseAWritersLock() {
        ITokenCacheAccessContext write = context(new FakeTokenCache(), true);
        aspect.beforeCacheAccess(write);

        ITokenCacheAccessContext read = context(new FakeTokenCache(), false);
        aspect.beforeCacheAccess(read);
        aspect.afterCacheAccess(read);

        assertLockIsHeld();

        aspect.afterCacheAccess(write);
        assertLockIsFree();
    }

    private void assertLockIsFree() {
        CrossProcessCacheFileLock probe = new CrossProcessCacheFileLock(lockFile.getPath(), 10, 1);
        try {
            probe.lock();
        } catch (CacheFileLockAcquisitionException e) {
            Assert.fail("The lock should have been released");
        }
        try {
            probe.unlock();
        } catch (java.io.IOException e) {
            Assert.fail(e.getMessage());
        }
    }

    private void assertLockIsHeld() {
        CrossProcessCacheFileLock probe = new CrossProcessCacheFileLock(lockFile.getPath(), 10, 1);
        try {
            probe.lock();
            Assert.fail("The lock should still be held");
        } catch (CacheFileLockAcquisitionException expected) {
            // another holder has it
        }
    }

    private ITokenCacheAccessContext context(ITokenCache tokenCache, boolean hasCacheChanged) {
        return new ITokenCacheAccessContext() {
            @Override
            public ITokenCache tokenCache() {
                return tokenCache;
            }

            @Override
            public String clientId() {
                return "client";
            }

            @Override
            public IAccount account() {
                return null;
            }

            @Override
            public boolean hasCacheChanged() {
                return hasCacheChanged;
            }
        };
    }

    private static class FakeTokenCache implements ITokenCache {
        String data = "";

        @Override
        public void deserialize(String data) {
            this.data = data;
        }

        @Override
        public String serialize() {
            return data;
        }
    }

    private static class InMemoryCacheAccessor implements ICacheAccessor {
        String data;

        @Override
        public byte[] read() {
            return data == null ? null : data.getBytes(StandardCharsets.UTF_8);
        }

        @Override
        public void write(byte[] data) {
            this.data = new String(data, StandardCharsets.UTF_8);
        }

        @Override
        public void delete() {
            data = null;
        }
    }
}
