package com.vault.common.util;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class ObjectKeyTest {

    @Test
    void slashAndUnderscoreKeysNeverCollide() {
        String slash = ObjectKey.storageFileName("a/b", 1L);
        String underscore = ObjectKey.storageFileName("a_b", 1L);
        assertNotEquals(slash, underscore);
        assertTrue(slash.endsWith(".v1.dat"));
        assertTrue(underscore.endsWith(".v1.dat"));
        assertNotEquals(ObjectKey.chunkFileName("a/b", 1L, 0), ObjectKey.chunkFileName("a_b", 1L, 0));
        assertTrue(ObjectKey.chunkFileName("a/b", 2L, 5).endsWith(".v2.c5.dat"));
        assertTrue(ObjectKey.tombstoneFileName("a/b", 3L).endsWith(".v3.tombstone"));
    }

    @Test
    void escapeLikePrefixEscapesSqlWildcardsAndBackslash() {
        assertEquals("a\\_b\\%c\\\\d/", ObjectKey.escapeLikePrefix("a_b%c\\d/"));
        assertEquals("", ObjectKey.escapeLikePrefix(null));
        assertEquals("", ObjectKey.escapeLikePrefix(""));
    }
}
