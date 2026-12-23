package com.vault.node.security;

import com.vault.common.util.ChecksumUtil;
import com.vault.node.TestEphemeralCredentials;
import com.vault.node.config.ProductionSafetyCheck;
import com.vault.node.service.LocalStorageService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

class EnvelopeEncryptionIntegrationTest {

    @TempDir
    Path tempDir;

    @Test
    void encryptsOnDiskWithZeroPlaintextLeakageAndSupportsRangeFrameSeeksAndChunks() throws Exception {
        String masterKey = TestEphemeralCredentials.freshHex32();
        EnvelopeCipher cipher = new EnvelopeCipher(
                new LocalKeyManagementProvider(true, "ek1", masterKey, ""));
        LocalStorageService storage = initStorage(tempDir, cipher);

        // Multi-frame payload (> 3 x 64 KiB frames) with recognizable plaintext marker
        byte[] payload = new byte[200 * 1024 + 137];
        byte[] marker = "SUPER_SECRET_VAULT_PAYLOAD_MARKER_XYZ".getBytes(StandardCharsets.UTF_8);
        System.arraycopy(marker, 0, payload, 0, marker.length);
        for (int i = marker.length; i < payload.length; i++) {
            payload[i] = (byte) ((i * 17 + 5) & 0xFF);
        }
        String expectedSha = ChecksumUtil.sha256(payload);

        var written = storage.store("sec/multi.bin", 1L, new ByteArrayInputStream(payload));
        assertEquals(expectedSha, written.getChecksumSha256());
        assertEquals(payload.length, written.getSizeBytes());

        Path onDisk = storage.getFilePath("sec/multi.bin", 1L);
        assertTrue(EnvelopeCipher.isEncryptedFile(onDisk), "Stored .dat file must carry VLTENC01 magic header");
        byte[] rawBytes = Files.readAllBytes(onDisk);
        assertFalse(containsSubarray(rawBytes, marker), "Plaintext marker must never appear on disk");

        // computeDigest decrypts & verifies plaintext SHA-256 and size
        var digest = storage.computeDigest("sec/multi.bin", 1L, null);
        assertNotNull(digest);
        assertEquals(expectedSha, digest.sha256());
        assertEquals(payload.length, digest.sizeBytes());

        // Full round-trip
        try (InputStream in = storage.openVerifiedStream("sec/multi.bin", 1L, expectedSha, payload.length)) {
            assertArrayEquals(payload, in.readAllBytes());
        }

        // O(1) seek across multiple 64 KiB AES-GCM frames
        int seekOffset = 130 * 1024 + 19;
        int sliceLen = 5000;
        try (InputStream in = storage.openVerifiedStream("sec/multi.bin", 1L, expectedSha, payload.length)) {
            in.skipNBytes(seekOffset);
            byte[] slice = in.readNBytes(sliceLen);
            assertArrayEquals(Arrays.copyOfRange(payload, seekOffset, seekOffset + sliceLen), slice);
        }

        // Zero-byte encrypted object
        byte[] empty = new byte[0];
        String emptySha = ChecksumUtil.sha256(empty);
        storage.store("sec/empty.bin", 1L, new ByteArrayInputStream(empty));
        assertTrue(EnvelopeCipher.isEncryptedFile(storage.getFilePath("sec/empty.bin", 1L)));
        try (InputStream in = storage.openVerifiedStream("sec/empty.bin", 1L, emptySha, 0L)) {
            assertArrayEquals(empty, in.readAllBytes());
        }

        // Chunked encryption round-trip
        byte[] chunkBytes = "encrypted-chunk-data".getBytes(StandardCharsets.UTF_8);
        String chunkSha = ChecksumUtil.sha256(chunkBytes);
        storage.storeChunk("sec/chunked.bin", 2L, 3, new ByteArrayInputStream(chunkBytes));
        try (InputStream in = storage.openVerifiedChunkStream("sec/chunked.bin", 2L, 3, chunkSha, chunkBytes.length)) {
            assertArrayEquals(chunkBytes, in.readAllBytes());
        }
    }

    @Test
    void detectsTamperingTrailingBytesAndCrossObjectAadReplayAndQuarantines() throws Exception {
        String masterKey = TestEphemeralCredentials.freshHex32();
        EnvelopeCipher cipher = new EnvelopeCipher(
                new LocalKeyManagementProvider(true, "ek1", masterKey, ""));
        LocalStorageService storage = initStorage(tempDir, cipher);

        byte[] payload = "authenticated-payload-for-tamper-test".getBytes(StandardCharsets.UTF_8);
        String sha = ChecksumUtil.sha256(payload);
        storage.store("sec/orig.bin", 1L, new ByteArrayInputStream(payload));
        Path origPath = storage.getFilePath("sec/orig.bin", 1L);

        // 1. Cross-object replay: copy ciphertext to another object key -> AAD mismatch rejects it
        Path replayPath = storage.getFilePath("sec/replay.bin", 1L);
        Files.createDirectories(replayPath.getParent());
        Files.copy(origPath, replayPath);
        assertThrows(LocalStorageService.CorruptReplicaException.class,
                () -> storage.openVerifiedStream("sec/replay.bin", 1L, sha, payload.length));

        // 2. Trailing byte appended after authenticated frames -> rejected
        byte[] backup = Files.readAllBytes(origPath);
        Files.write(origPath, new byte[]{0x42}, StandardOpenOption.APPEND);
        assertThrows(LocalStorageService.CorruptReplicaException.class,
                () -> storage.openVerifiedStream("sec/orig.bin", 1L, sha, payload.length));

        // 3. Flip 1 bit inside ciphertext -> GCM auth tag rejects it, replaceCorrupt quarantines & heals
        backup[backup.length - 1] ^= 0x01;
        Files.write(origPath, backup);
        assertThrows(LocalStorageService.CorruptReplicaException.class,
                () -> storage.computeDigest("sec/orig.bin", 1L, null));

        storage.replaceCorrupt("sec/orig.bin", 1L, sha, new ByteArrayInputStream(payload));
        try (var entries = Files.list(storage.getQuarantineDir())) {
            assertEquals(1L, entries.count(), "Corrupt encrypted file must be quarantined");
        }
        try (InputStream healed = storage.openVerifiedStream("sec/orig.bin", 1L, sha, payload.length)) {
            assertArrayEquals(payload, healed.readAllBytes());
        }
    }

    @Test
    void supportsKeyRotationAndLegacyPlaintextReadsAndProductionSafetyChecks() throws Exception {
        String key1 = TestEphemeralCredentials.freshHex32();
        String key2 = TestEphemeralCredentials.freshHex32();

        // 1. Legacy plaintext file written while encryption disabled
        LocalStorageService plainStorage = initStorage(tempDir, null);
        byte[] legacyBytes = "legacy-plaintext-data".getBytes(StandardCharsets.UTF_8);
        String legacySha = ChecksumUtil.sha256(legacyBytes);
        plainStorage.store("sec/legacy.bin", 1L, new ByteArrayInputStream(legacyBytes));

        // 2. Enable encryption with ek1
        LocalStorageService ek1Storage = initStorage(
                tempDir, new EnvelopeCipher(new LocalKeyManagementProvider(true, "ek1", key1, "")));
        byte[] oldEncBytes = "encrypted-under-ek1".getBytes(StandardCharsets.UTF_8);
        String oldEncSha = ChecksumUtil.sha256(oldEncBytes);
        ek1Storage.store("sec/old-enc.bin", 1L, new ByteArrayInputStream(oldEncBytes));

        // 3. Rotate active key to ek2 while keeping ek1 in verification-keys
        LocalStorageService ek2Storage = initStorage(
                tempDir, new EnvelopeCipher(new LocalKeyManagementProvider(true, "ek2", key2, "ek1=" + key1)));
        try (InputStream legacyIn = ek2Storage.openVerifiedStream("sec/legacy.bin", 1L, legacySha, legacyBytes.length)) {
            assertArrayEquals(legacyBytes, legacyIn.readAllBytes());
        }
        try (InputStream oldIn = ek2Storage.openVerifiedStream("sec/old-enc.bin", 1L, oldEncSha, oldEncBytes.length)) {
            assertArrayEquals(oldEncBytes, oldIn.readAllBytes());
        }
        byte[] newEncBytes = "encrypted-under-ek2".getBytes(StandardCharsets.UTF_8);
        String newEncSha = ChecksumUtil.sha256(newEncBytes);
        ek2Storage.store("sec/new-enc.bin", 1L, new ByteArrayInputStream(newEncBytes));
        try (InputStream newIn = ek2Storage.openVerifiedStream("sec/new-enc.bin", 1L, newEncSha, newEncBytes.length)) {
            assertArrayEquals(newEncBytes, newIn.readAllBytes());
        }

        // 4. ProductionSafetyCheck fails when vault.encryption.enabled=true with blank/short key
        MockEnvironment badEnv = new MockEnvironment()
                .withProperty("vault.encryption.enabled", "true")
                .withProperty("vault.encryption.master-key-id", "ek1")
                .withProperty("vault.encryption.master-key", "too-short");
        ProductionSafetyCheck check = new ProductionSafetyCheck(
                badEnv,
                TestEphemeralCredentials.dbCredential(),
                TestEphemeralCredentials.nodeCredential(),
                "",
                TestEphemeralCredentials.clientKey(),
                true, "v1", TestEphemeralCredentials.metadataHmacKey(), "",
                TestEphemeralCredentials.s3MasterKey(), "s3k1", "");
        assertThrows(IllegalStateException.class, check::afterPropertiesSet);
    }

    private static LocalStorageService initStorage(Path dir, EnvelopeCipher cipher) throws Exception {
        LocalStorageService s = new LocalStorageService();
        ReflectionTestUtils.setField(s, "dataDirStr", dir.toString());
        s.setEnvelopeCipher(cipher);
        s.init();
        return s;
    }

    private static boolean containsSubarray(byte[] haystack, byte[] needle) {
        outer:
        for (int i = 0; i <= haystack.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) continue outer;
            }
            return true;
        }
        return false;
    }
}
