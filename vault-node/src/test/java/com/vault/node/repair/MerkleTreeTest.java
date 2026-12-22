package com.vault.node.repair;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class MerkleTreeTest {

    @Test
    void rootHashIsDeterministicOrderSensitiveAndDetectsMutation() {
        MerkleTree t1 = new MerkleTree(List.of("a:h1", "b:h2", "c:h3"));
        MerkleTree t1Copy = new MerkleTree(List.of("a:h1", "b:h2", "c:h3"));
        MerkleTree tReordered = new MerkleTree(List.of("c:h3", "a:h1", "b:h2"));
        MerkleTree tMutated = new MerkleTree(List.of("a:h1", "b:MUTATED", "c:h3"));

        assertNotNull(t1.getRootHash());
        assertEquals(64, t1.getRootHash().length());
        assertEquals(t1.getRootHash(), t1Copy.getRootHash());
        assertNotEquals(t1.getRootHash(), tReordered.getRootHash());
        assertNotEquals(t1.getRootHash(), tMutated.getRootHash());
    }

    @Test
    void emptyAndNullInputsReturnNullRoot() {
        assertNull(new MerkleTree(List.of()).getRootHash());
        assertNull(new MerkleTree(null).getRootHash());
    }
}
