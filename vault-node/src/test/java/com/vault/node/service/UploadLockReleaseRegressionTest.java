package com.vault.node.service;

import com.vault.common.exception.StaleLeaderException;
import com.vault.common.model.DurabilityTier;
import com.vault.node.election.NodeState;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.PushbackInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class UploadLockReleaseRegressionTest {

    @TempDir
    Path dir;

    @Test
    void failedLargeUploadReleasesTheKeyAndItsSpoolFile() throws Exception {
        MetadataService metadata = mock(MetadataService.class);
        when(metadata.claimVersion(anyString(), anyLong(), anyString(), anyLong(), any(DurabilityTier.class),
                any(), any(), any())).thenThrow(new StaleLeaderException("lost lease"));
        ObjectService service = new ObjectService(
                metadata, mock(ReplicationService.class), mock(NodeState.class), mock(GarbageCollector.class));
        Path spool = Files.write(dir.resolve("chunk0"), new byte[] {1, 2, 3});
        UploadSpooler.SpooledChunk first = new UploadSpooler.SpooledChunk(spool, 3L, "sha", true);

        assertThrows(StaleLeaderException.class, () -> service.putMultiChunkFromFirstChunk(
                "video.mp4", first, new PushbackInputStream(new ByteArrayInputStream(new byte[0])), new byte[8],
                MessageDigest.getInstance("SHA-256"), DurabilityTier.STANDARD, null, null));

        assertFalse(Files.exists(spool), "spool file must be removed");
        CompletableFuture.runAsync(() -> service.delete("video.mp4")).get(5, TimeUnit.SECONDS);
    }
}
