package com.vault.node.service;

import com.vault.common.dto.ReplicationResult;
import com.vault.common.dto.WriteResult;
import com.vault.common.exception.InsufficientQuorumException;
import com.vault.common.exception.StaleLeaderException;
import com.vault.common.model.DurabilityTier;
import com.vault.common.util.ChecksumUtil;
import com.vault.node.election.NodeState;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataAccessException;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.InputStream;
import java.io.PushbackInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.function.Supplier;

@Service
@Slf4j
public class ObjectService {

    private final MetadataService metadataService;
    private final ReplicationService replicationService;
    private final NodeState nodeState;
    private final GarbageCollector garbageCollector;
    private final UploadSpooler uploadSpooler;

    @Autowired(required = false)
    private com.vault.node.repository.S3BucketRepository s3BucketRepository;

    public ObjectService(
            MetadataService metadataService,
            ReplicationService replicationService,
            NodeState nodeState,
            GarbageCollector garbageCollector) {
        this(metadataService, replicationService, nodeState, garbageCollector, null);
    }

    @Autowired
    public ObjectService(
            MetadataService metadataService,
            ReplicationService replicationService,
            NodeState nodeState,
            GarbageCollector garbageCollector,
            UploadSpooler uploadSpooler) {
        this.metadataService = metadataService;
        this.replicationService = replicationService;
        this.nodeState = nodeState;
        this.garbageCollector = garbageCollector;
        this.uploadSpooler = uploadSpooler != null
                ? uploadSpooler
                : new UploadSpooler(5368709120L, UploadSpooler.DEFAULT_CHUNK_SIZE_BYTES);
    }

    private final com.google.common.util.concurrent.Striped<java.util.concurrent.locks.Lock> objectLocks = com.google.common.util.concurrent.Striped.lock(256);

    public record S3WriteMetadata(String contentType, String etag, Supplier<String> etagSupplier, String ownerCredentialId) {
        public S3WriteMetadata(String contentType, String etag, Supplier<String> etagSupplier) {
            this(contentType, etag, etagSupplier, null);
        }
    }

    private static final ThreadLocal<S3WriteMetadata> PENDING_WRITE_META = new ThreadLocal<>();

    @FunctionalInterface
    public interface WriteCallable<T> {
        T call() throws Exception;
    }

    public static <T> T withWriteMetadata(String contentType, String etag, WriteCallable<T> action) throws Exception {
        return withWriteContext(contentType, etag, null, null, action);
    }

    public static <T> T withWriteMetadata(
            String contentType, String etag, Supplier<String> etagSupplier, WriteCallable<T> action) throws Exception {
        return withWriteContext(contentType, etag, etagSupplier, null, action);
    }

    public static <T> T withCredential(String ownerCredentialId, WriteCallable<T> action) throws Exception {
        return withWriteContext(null, null, null, ownerCredentialId, action);
    }

    public static <T> T withWriteContext(
            String contentType,
            String etag,
            Supplier<String> etagSupplier,
            String ownerCredentialId,
            WriteCallable<T> action) throws Exception {
        S3WriteMetadata prev = PENDING_WRITE_META.get();
        String effContentType = (contentType != null && !contentType.isBlank())
                ? contentType
                : (prev != null ? prev.contentType() : null);
        String effEtag = (etag != null && !etag.isBlank())
                ? etag
                : (prev != null ? prev.etag() : null);
        Supplier<String> effSupplier = etagSupplier != null
                ? etagSupplier
                : (prev != null ? prev.etagSupplier() : null);
        String effCred = (ownerCredentialId != null && !ownerCredentialId.isBlank())
                ? ownerCredentialId
                : (prev != null ? prev.ownerCredentialId() : null);
        PENDING_WRITE_META.set(new S3WriteMetadata(effContentType, effEtag, effSupplier, effCred));
        try {
            return action.call();
        } finally {
            if (prev != null) {
                PENDING_WRITE_META.set(prev);
            } else {
                PENDING_WRITE_META.remove();
            }
        }
    }

    public WriteResult put(String objectId, Path tempFile, DurabilityTier tier) throws IOException {
        S3WriteMetadata metaCtx = PENDING_WRITE_META.get();
        String resolvedEtag = resolveWriteEtag(
                metaCtx != null ? metaCtx.etag() : null,
                metaCtx != null ? metaCtx.etagSupplier() : null);
        return put(objectId, tempFile, tier,
                metaCtx != null ? metaCtx.contentType() : null,
                resolvedEtag);
    }

    private static String resolveWriteEtag(String explicitEtag, Supplier<String> etagSupplier) {
        if (explicitEtag != null && !explicitEtag.isBlank()) {
            return explicitEtag;
        }
        return etagSupplier != null ? etagSupplier.get() : null;
    }

    public void validateQuotaForKey(String objectId, long incomingBytes) {
        long maxPerKey = uploadSpooler.getMaxPerKeyBytes();
        if (maxPerKey <= 0 || incomingBytes < 0) {
            return;
        }
        // Overwriting an existing ACTIVE object replaces the live version cleanly; only in-flight PENDING
        // bytes (not superseded/live historical versions awaiting GC) count alongside incomingBytes.
        long inflightPending = metadataService.sumPendingBytesForObject(objectId);
        if (inflightPending + incomingBytes > maxPerKey) {
            throw new UploadSpooler.StorageQuotaExceededException(
                    "Per-key storage quota exceeded for '" + objectId + "': inflightPending=" + inflightPending
                            + ", incoming=" + incomingBytes + ", limit=" + maxPerKey + " bytes.");
        }
    }

    public WriteResult put(
            String objectId, Path tempFile, DurabilityTier tier, String contentType, String etag) throws IOException {
        java.util.concurrent.locks.Lock lock = objectLocks.get(objectId);
        lock.lock();
        try {
            String checksum = ChecksumUtil.sha256File(tempFile);
            long term = nodeState.getCurrentTerm();
            long fileSize = Files.size(tempFile);
            assertNotRetentionLocked(objectId);
            uploadSpooler.validateDiskHeadroom(fileSize);
            validateQuotaForKey(objectId, fileSize);
            S3WriteMetadata writeCtx = PENDING_WRITE_META.get();
            String ownerCredentialId = writeCtx != null ? writeCtx.ownerCredentialId() : null;

            // 1. Claim a version number (reserving per-credential quota) with bounded retry on concurrency
            long version = (ownerCredentialId == null || ownerCredentialId.isBlank())
                    ? claimVersionWithRetry(objectId, fileSize, checksum, term, tier)
                    : claimVersionWithRetry(objectId, fileSize, checksum, term, tier, null, null, ownerCredentialId);

            try {
                // 2. Replicate to target nodes
                ReplicationResult result = replicationService.replicate(objectId, version, tier, tempFile, checksum, term);

                if (Thread.currentThread().isInterrupted()) {
                    throw new IllegalStateException("Upload aborted before commit due to lost lease or interruption");
                }

                String effectiveContentType = (contentType != null && !contentType.isBlank())
                        ? contentType
                        : (writeCtx != null ? writeCtx.contentType() : null);
                String explicitOrCtxEtag = (etag != null && !etag.isBlank())
                        ? etag
                        : (writeCtx != null ? writeCtx.etag() : null);
                String effectiveEtag = resolveWriteEtag(
                        explicitOrCtxEtag, writeCtx != null ? writeCtx.etagSupplier() : null);

                // 3. Quorum met -> fenced commit with optional contentType and S3 ETag
                if (effectiveContentType == null && effectiveEtag == null) {
                    metadataService.commitVersion(objectId, version);
                } else {
                    metadataService.commitVersion(objectId, version, effectiveContentType, effectiveEtag);
                }

                return new WriteResult(checksum, fileSize);
            } catch (Exception e) {
                // 3b. Quorum NOT met, lease lost, or replication failed -> rollback PENDING row
                boolean wasInterrupted = Thread.interrupted();
                try {
                    metadataService.rollbackVersion(objectId, version);
                } catch (Exception rollbackEx) {
                    log.warn("Failed to rollback version {} v{}", objectId, version, rollbackEx);
                } finally {
                    if (wasInterrupted) {
                        Thread.currentThread().interrupt();
                    }
                }
                if (e instanceof InsufficientQuorumException iq) {
                    throw iq;
                }
                if (e instanceof StaleLeaderException sl) {
                    throw sl;
                }
                if (e instanceof UploadSpooler.StorageQuotaExceededException sqe) {
                    throw sqe;
                }
                throw new RuntimeException("Replication failed for " + objectId, e);
            }
        } finally {
            lock.unlock();
        }
    }
    
    public void assertNotRetentionLocked(String objectId) {
        com.vault.node.model.ObjectMeta latest = metadataService.findLatestActive(objectId);
        if (latest != null && latest.isRetentionLocked(java.time.OffsetDateTime.now())) {
            throw new RetentionPolicyViolationException(
                    "Object '" + objectId + "' is protected by retention policy or legal hold");
        }
    }

    public void delete(String objectId) {
        java.util.concurrent.locks.Lock lock = objectLocks.get(objectId);
        lock.lock();
        try {
            com.vault.node.model.ObjectMeta latest = metadataService.findLatestActive(objectId);
            if (latest == null) {
                log.debug("Skipping delete for non-existent or already-tombstoned key {}", objectId);
                return;
            }
            if (latest.isRetentionLocked(java.time.OffsetDateTime.now())) {
                throw new RetentionPolicyViolationException(
                        "Object '" + objectId + "' is protected by retention policy or legal hold");
            }

            DurabilityTier tier = latest.getDurabilityTier() != null
                    ? latest.getDurabilityTier()
                    : DurabilityTier.STANDARD;
            long term = nodeState.getCurrentTerm();

            // 1. Claim a version for tombstone
            long version = claimVersionWithRetry(objectId, 0, "TOMBSTONE", term, tier);

            try {
                // 2. Replicate tombstone using object's durability tier
                replicationService.replicateTombstone(objectId, version, tier, term);

                // 3. Quorum met -> fenced commit tombstone
                metadataService.commitTombstone(objectId, version);
            } catch (Exception e) {
                // 3b. Quorum NOT met, lease lost, or replication failed -> rollback PENDING row
                try {
                    metadataService.rollbackVersion(objectId, version);
                } catch (Exception rollbackEx) {
                    log.warn("Failed to rollback tombstone {} v{}", objectId, version, rollbackEx);
                }
                if (e instanceof InsufficientQuorumException iq) {
                    throw iq;
                }
                if (e instanceof StaleLeaderException sl) {
                    throw sl;
                }
                if (e instanceof UploadSpooler.StorageQuotaExceededException sqe) {
                    throw sqe;
                }
                throw new RuntimeException("Tombstone replication failed for " + objectId, e);
            }

            // 4. After tombstone commits: keep prior versions when bucket enables soft-delete Trash;
            // otherwise purge prior versions' replicas and disk payloads immediately (best-effort).
            if (isSoftDeleteEnabled(objectId)) {
                log.info("Retaining prior versions of {} for soft-delete Trash recovery", objectId);
            } else {
                try {
                    garbageCollector.purgePriorVersions(objectId, version);
                } catch (Exception e) {
                    log.warn("Best-effort purgePriorVersions failed after tombstone commit for {} v{}: {}",
                            objectId, version, e.getMessage(), e);
                }
            }
        } finally {
            lock.unlock();
        }
    }

    private boolean isSoftDeleteEnabled(String objectId) {
        if (s3BucketRepository == null || objectId == null) {
            return false;
        }
        int slash = objectId.indexOf('/');
        if (slash <= 0) {
            return false;
        }
        String bucket = objectId.substring(0, slash);
        return s3BucketRepository.findById(bucket)
                .map(b -> b.getSoftDeleteRetentionDays() != null && b.getSoftDeleteRetentionDays() > 0)
                .orElse(false);
    }

    /**
     * Streams an arbitrarily large input stream into fixed chunks (bounded by an 8 KB read buffer
     * plus at most one in-flight chunk temp file), replicating each chunk with quorum under the
     * leader lease fence and committing ACTIVE only once all chunks succeed.
     */
    public WriteResult putStreaming(
            String objectId,
            InputStream rawInput,
            DurabilityTier tier,
            String contentType,
            String etag) throws IOException {
        MessageDigest wholeDigest = newSha256();
        byte[] sharedBuffer = new byte[UploadSpooler.STREAM_BUFFER_BYTES];
        PushbackInputStream pushback = new PushbackInputStream(rawInput, 1);
        UploadSpooler.SpooledChunk firstChunk =
                uploadSpooler.spoolNextChunk(pushback, sharedBuffer, 0L, wholeDigest, "vault-chunk-");
        boolean ownershipTransferred = false;
        try {
            if (!firstChunk.hasMoreBytes()) {
                return put(objectId, firstChunk.file(), tier, contentType, etag);
            }
            ownershipTransferred = true;
            return putMultiChunkFromFirstChunk(
                    objectId, firstChunk, pushback, sharedBuffer, wholeDigest, tier, contentType, etag);
        } finally {
            if (!ownershipTransferred) {
                try {
                    Files.deleteIfExists(firstChunk.file());
                } catch (IOException ignored) {}
            }
        }
    }

    /**
     * Continues a multi-chunk streaming write given the already-spooled {@code firstChunk},
     * owning cleanup of {@code firstChunk.file()} and every subsequent in-flight chunk spool file.
     */
    public WriteResult putMultiChunkFromFirstChunk(
            String objectId,
            UploadSpooler.SpooledChunk firstChunk,
            PushbackInputStream remainingInput,
            byte[] sharedBuffer,
            MessageDigest wholeDigest,
            DurabilityTier tier,
            String contentType,
            String etag) throws IOException {
        java.util.concurrent.locks.Lock lock = objectLocks.get(objectId);
        lock.lock();
        try {
            return putMultiChunkLocked(
                    objectId, firstChunk, remainingInput, sharedBuffer, wholeDigest, tier, contentType, etag);
        } finally {
            lock.unlock();
        }
    }

    private WriteResult putMultiChunkLocked(
            String objectId,
            UploadSpooler.SpooledChunk firstChunk,
            PushbackInputStream remainingInput,
            byte[] sharedBuffer,
            MessageDigest wholeDigest,
            DurabilityTier tier,
            String contentType,
            String etag) throws IOException {
        final long maxPerKey = uploadSpooler.getMaxPerKeyBytes();
        final long term = nodeState.getCurrentTerm();
        final long chunkSize = uploadSpooler.getChunkSizeBytes();
        final long inflightPending;
        final long version;
        try {
            inflightPending = maxPerKey > 0 ? metadataService.sumPendingBytesForObject(objectId) : 0L;
            if (maxPerKey > 0 && inflightPending + firstChunk.sizeBytes() > maxPerKey) {
                throw new UploadSpooler.StorageQuotaExceededException(
                        "Per-key storage quota exceeded for '" + objectId + "' (limit=" + maxPerKey + " bytes).");
            }
            assertNotRetentionLocked(objectId);
            S3WriteMetadata initialMetaCtx = PENDING_WRITE_META.get();
            String ownerCredentialId = initialMetaCtx != null ? initialMetaCtx.ownerCredentialId() : null;
            version = claimVersionWithRetry(
                    objectId, 0L, MetadataService.PENDING_STREAM_CHECKSUM, term, tier, chunkSize, 0, ownerCredentialId);
        } catch (RuntimeException e) {
            Files.deleteIfExists(firstChunk.file());
            throw e;
        }
        UploadSpooler.SpooledChunk currentChunk = firstChunk;
        long totalBytes = firstChunk.sizeBytes();
        try {
            int chunkIndex = 0;
            while (true) {
                if (Thread.currentThread().isInterrupted()) {
                    throw new IllegalStateException("Upload aborted due to lost lease or interruption");
                }
                metadataService.recordChunk(
                        objectId, version, chunkIndex,
                        currentChunk.sizeBytes(), currentChunk.sha256Hex(), term, chunkIndex);
                boolean hasMore = currentChunk.hasMoreBytes();
                Path chunkFile = currentChunk.file();
                String chunkSha = currentChunk.sha256Hex();
                currentChunk = null;
                replicationService.replicateChunkAndCleanup(
                        objectId, version, chunkIndex, tier, chunkFile, chunkSha, term);

                chunkIndex++;
                if (!hasMore) {
                    break;
                }
                currentChunk = uploadSpooler.spoolNextChunk(
                        remainingInput, sharedBuffer, totalBytes, wholeDigest, "vault-chunk-");
                totalBytes += currentChunk.sizeBytes();
                if (maxPerKey > 0 && inflightPending + totalBytes > maxPerKey) {
                    throw new UploadSpooler.StorageQuotaExceededException(
                            "Per-key storage quota exceeded for '" + objectId + "': limit=" + maxPerKey + " bytes.");
                }
            }

            if (Thread.currentThread().isInterrupted()) {
                throw new IllegalStateException("Upload aborted before commit due to lost lease or interruption");
            }

            S3WriteMetadata metaCtx = PENDING_WRITE_META.get();
            String effectiveEtag = resolveWriteEtag(etag, metaCtx != null ? metaCtx.etagSupplier() : null);
            String effectiveContentType = (contentType != null && !contentType.isBlank())
                    ? contentType
                    : (metaCtx != null ? metaCtx.contentType() : null);

            String wholeSha256 = toHex(wholeDigest.digest());
            metadataService.commitChunkedVersion(
                    objectId, version, totalBytes, wholeSha256, chunkSize, chunkIndex, effectiveContentType, effectiveEtag);
            return new WriteResult(wholeSha256, totalBytes);
        } catch (Exception e) {
            boolean wasInterrupted = Thread.interrupted();
            try {
                metadataService.rollbackVersion(objectId, version);
            } catch (Exception rollbackEx) {
                log.warn("Failed to rollback chunked version {} v{}", objectId, version, rollbackEx);
            } finally {
                if (wasInterrupted) {
                    Thread.currentThread().interrupt();
                }
            }
            if (e instanceof InsufficientQuorumException iq) {
                throw iq;
            }
            if (e instanceof StaleLeaderException sl) {
                throw sl;
            }
            if (e instanceof UploadSpooler.PayloadTooLargeException ptl) {
                throw ptl;
            }
            if (e instanceof UploadSpooler.StorageQuotaExceededException sqe) {
                throw sqe;
            }
            if (e instanceof RuntimeException re) {
                throw re;
            }
            throw new RuntimeException("Chunked replication failed for " + objectId, e);
        } finally {
            if (currentChunk != null) {
                try {
                    Files.deleteIfExists(currentChunk.file());
                } catch (IOException ignored) {}
            }
        }
    }

    private long claimVersionWithRetry(
            String objectId, long size, String checksum, long term, DurabilityTier tier,
            Long chunkSize, Integer chunkCount, String ownerCredentialId) {
        int maxAttempts = 8;
        for (int attempt = 1; attempt <= maxAttempts; attempt++) {
            try {
                return metadataService.claimVersion(
                        objectId, size, checksum, term, tier, chunkSize, chunkCount, ownerCredentialId);
            } catch (StaleLeaderException sl) {
                throw sl;
            } catch (DataAccessException e) {
                if (attempt == maxAttempts) {
                    throw e;
                }
                log.warn("Version claim collision/serialization retry ({}/{}) for {}", attempt, maxAttempts, objectId);
                try {
                    Thread.sleep(java.util.concurrent.ThreadLocalRandom.current().nextInt(2, 10));
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    throw e;
                }
            }
        }
        throw new IllegalStateException("Unreachable");
    }

    private long claimVersionWithRetry(
            String objectId, long size, String checksum, long term, DurabilityTier tier,
            Long chunkSize, Integer chunkCount) {
        return claimVersionWithRetry(objectId, size, checksum, term, tier, chunkSize, chunkCount, null);
    }

    private static MessageDigest newSha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static String toHex(byte[] digest) {
        StringBuilder sb = new StringBuilder(digest.length * 2);
        for (byte b : digest) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    private long claimVersionWithRetry(String objectId, long size, String checksum, long term, DurabilityTier tier) {
        int maxAttempts = 8;
        for (int attempt = 1; attempt <= maxAttempts; attempt++) {
            try {
                return metadataService.claimVersion(objectId, size, checksum, term, tier);
            } catch (StaleLeaderException sl) {
                throw sl;
            } catch (DataAccessException e) {
                if (attempt == maxAttempts) {
                    throw e;
                }
                log.warn("Version claim collision/serialization retry ({}/{}) for {}", attempt, maxAttempts, objectId);
                try {
                    Thread.sleep(java.util.concurrent.ThreadLocalRandom.current().nextInt(2, 10));
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    throw e;
                }
            }
        }
        throw new IllegalStateException("Unreachable");
    }
}
