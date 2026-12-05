package com.vault.node.service;

import com.vault.common.dto.WriteResult;
import com.vault.common.util.ChecksumUtil;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class LocalStorageServiceTest {

    @TempDir
    Path tempDir;

    private LocalStorageService storageService;

    @BeforeEach
    void setUp() throws Exception {
        storageService = new LocalStorageService();
        ReflectionTestUtils.setField(storageService, "dataDirStr", tempDir.toString());
        storageService.init();
    }

    @Test
    void storeExistingVersionWithSameChecksumIsIdempotentNoOp() throws Exception {
        byte[] payload = "immutable-v1-payload".getBytes(StandardCharsets.UTF_8);
        WriteResult first = storageService.store(
                "docs/immutable.txt", 1L, new ByteArrayInputStream(payload));

        Path finalPath = storageService.getFilePath("docs/immutable.txt", 1L);
        assertTrue(Files.exists(finalPath));
        Object originalFileKey = Files.readAttributes(finalPath, java.nio.file.attribute.BasicFileAttributes.class).fileKey();

        WriteResult second = storageService.store(
                "docs/immutable.txt", 1L, new ByteArrayInputStream(payload));

        assertEquals(first.getChecksumSha256(), second.getChecksumSha256());
        assertEquals(payload.length, second.getSizeBytes());
        assertArrayEquals(payload, Files.readAllBytes(finalPath));
        if (originalFileKey != null) {
            assertEquals(originalFileKey,
                    Files.readAttributes(finalPath, java.nio.file.attribute.BasicFileAttributes.class).fileKey(),
                    "Identical retry must be a no-op without replacing the existing file");
        }
        assertNoTempLeftovers();
    }

    @Test
    void storeExistingVersionWithDifferentPayloadMustThrowAndNotOverwrite() throws Exception {
        byte[] original = "original-v1-bytes".getBytes(StandardCharsets.UTF_8);
        byte[] replacement = "overwritten-v1-bytes".getBytes(StandardCharsets.UTF_8);
        assertEquals(ChecksumUtil.sha256(original).length(), 64);

        storageService.store("docs/immutable.txt", 1L, new ByteArrayInputStream(original));
        Path finalPath = storageService.getFilePath("docs/immutable.txt", 1L);

        assertThrows(FileAlreadyExistsException.class, () ->
                storageService.store("docs/immutable.txt", 1L, new ByteArrayInputStream(replacement)));

        assertArrayEquals(original, Files.readAllBytes(finalPath),
                "Existing immutable version file must not be overwritten");
        assertNoTempLeftovers();
    }

    private void assertNoTempLeftovers() throws Exception {
        Path tmpDir = tempDir.resolve("tmp");
        try (var stream = Files.list(tmpDir)) {
            assertEquals(0L, stream.count(), "No partial temp files should remain in tmp/");
        }
    }
}
