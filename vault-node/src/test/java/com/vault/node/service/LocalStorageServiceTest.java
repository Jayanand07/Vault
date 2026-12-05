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

    @Test
    void replaceCorruptQuarantinesCorruptFileAndInstallsHealthyNonOverwriting() throws Exception {
        byte[] healthy = "healthy-replica-payload".getBytes(StandardCharsets.UTF_8);
        String expectedChecksum = ChecksumUtil.sha256(healthy);

        byte[] corrupt = "corrupt-replica-payload".getBytes(StandardCharsets.UTF_8);
        storageService.store("docs/repair.txt", 1L, new ByteArrayInputStream(corrupt));
        Path finalPath = storageService.getFilePath("docs/repair.txt", 1L);
        assertArrayEquals(corrupt, Files.readAllBytes(finalPath));

        WriteResult repaired = storageService.replaceCorrupt(
                "docs/repair.txt", 1L, expectedChecksum, new ByteArrayInputStream(healthy));

        assertEquals(expectedChecksum, repaired.getChecksumSha256());
        assertEquals(healthy.length, repaired.getSizeBytes());
        assertArrayEquals(healthy, Files.readAllBytes(finalPath));
        assertNoTempLeftovers();

        try (var quarantined = Files.list(storageService.getQuarantineDir())) {
            java.util.List<Path> files = quarantined.toList();
            assertEquals(1, files.size(), "Corrupt file must be moved to quarantine/");
            assertArrayEquals(corrupt, Files.readAllBytes(files.get(0)),
                    "Quarantined file must preserve the corrupt bytes for forensics");
        }
    }

    @Test
    void replaceCorruptRejectsChecksumMismatchWithoutTouchingCorruptFile() throws Exception {
        byte[] healthy = "expected-healthy-payload".getBytes(StandardCharsets.UTF_8);
        String expectedChecksum = ChecksumUtil.sha256(healthy);
        byte[] corruptLocal = "corrupt-local-bytes".getBytes(StandardCharsets.UTF_8);
        byte[] badReplacement = "wrong-replacement-bytes".getBytes(StandardCharsets.UTF_8);

        storageService.store("docs/bad-repair.txt", 1L, new ByteArrayInputStream(corruptLocal));
        Path finalPath = storageService.getFilePath("docs/bad-repair.txt", 1L);

        assertThrows(LocalStorageService.CorruptReplicaException.class, () ->
                storageService.replaceCorrupt(
                        "docs/bad-repair.txt", 1L, expectedChecksum, new ByteArrayInputStream(badReplacement)));

        assertArrayEquals(corruptLocal, Files.readAllBytes(finalPath));
        try (var quarantined = Files.list(storageService.getQuarantineDir())) {
            assertEquals(0L, quarantined.count(), "Rejected replacement must not move files to quarantine/");
        }
        assertNoTempLeftovers();
    }

    @Test
    void replaceCorruptIsNoOpWithoutQuarantineWhenExistingFileIsHealthy() throws Exception {
        byte[] healthy = "already-healthy-payload".getBytes(StandardCharsets.UTF_8);
        String expectedChecksum = ChecksumUtil.sha256(healthy);
        storageService.store("docs/healthy.txt", 1L, new ByteArrayInputStream(healthy));

        WriteResult result = storageService.replaceCorrupt(
                "docs/healthy.txt", 1L, expectedChecksum, new ByteArrayInputStream(healthy));

        assertEquals(expectedChecksum, result.getChecksumSha256());
        try (var quarantined = Files.list(storageService.getQuarantineDir())) {
            assertEquals(0L, quarantined.count(), "Healthy existing file must not be quarantined");
        }
        assertNoTempLeftovers();
    }

    @Test
    void replaceCorruptInstallsMissingFileWithoutQuarantine() throws Exception {
        byte[] healthy = "rebalanced-active-payload".getBytes(StandardCharsets.UTF_8);
        String expectedChecksum = ChecksumUtil.sha256(healthy);

        WriteResult result = storageService.replaceCorrupt(
                "docs/rebalanced.txt", 2L, expectedChecksum, new ByteArrayInputStream(healthy));

        assertEquals(expectedChecksum, result.getChecksumSha256());
        assertArrayEquals(healthy, Files.readAllBytes(storageService.getFilePath("docs/rebalanced.txt", 2L)));
        try (var quarantined = Files.list(storageService.getQuarantineDir())) {
            assertEquals(0L, quarantined.count());
        }
        assertNoTempLeftovers();
    }

    private void assertNoTempLeftovers() throws Exception {
        Path tmpDir = tempDir.resolve("tmp");
        try (var stream = Files.list(tmpDir)) {
            assertEquals(0L, stream.count(), "No partial temp files should remain in tmp/");
        }
    }
}
