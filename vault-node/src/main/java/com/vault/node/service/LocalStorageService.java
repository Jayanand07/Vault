package com.vault.node.service;

import com.vault.common.dto.WriteResult;
import com.vault.common.util.ChecksumUtil;
import com.vault.common.util.ObjectKey;
import com.vault.node.security.EnvelopeCipher;
import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.file.*;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.UUID;

@Service
@Slf4j
public class LocalStorageService {

    private final com.google.common.util.concurrent.Striped<java.util.concurrent.locks.Lock> publishLocks =
            com.google.common.util.concurrent.Striped.lock(256);

    @Value("${vault.node.data-dir}")
    private String dataDirStr;

    private Path objectsDir;
    private Path tmpDir;
    private Path tombstonesDir;
    private Path quarantineDir;

    @Autowired(required = false)
    private EnvelopeCipher envelopeCipher;

    @Autowired(required = false)
    private com.vault.node.repository.S3BucketRepository s3BucketRepository;

    @Autowired(required = false)
    private com.vault.node.repository.TenantRepository tenantRepository;

    public void setEnvelopeCipher(EnvelopeCipher envelopeCipher) {
        this.envelopeCipher = envelopeCipher;
    }

    public String resolveTenantKekId(String objectId) {
        if (s3BucketRepository == null || tenantRepository == null || objectId == null) {
            return null;
        }
        int slash = objectId.indexOf('/');
        if (slash <= 0) {
            return null;
        }
        return s3BucketRepository.findById(objectId.substring(0, slash))
                .map(com.vault.node.model.S3Bucket::getTenantId)
                .flatMap(tenantRepository::findById)
                .map(com.vault.node.model.Tenant::getKmsKeyAlias)
                .filter(alias -> alias != null && !alias.isBlank())
                .map(String::trim)
                .orElse(null);
    }

    @PostConstruct
    public void init() throws IOException {
        Path baseDir = Paths.get(dataDirStr);
        objectsDir = baseDir.resolve("objects");
        tmpDir = baseDir.resolve("tmp");
        tombstonesDir = baseDir.resolve("tombstones");
        quarantineDir = baseDir.resolve("quarantine");

        Files.createDirectories(objectsDir);
        Files.createDirectories(tmpDir);
        Files.createDirectories(tombstonesDir);
        Files.createDirectories(quarantineDir);

        cleanTmpDir();
    }

    public Path getQuarantineDir() {
        return quarantineDir;
    }

    public void cleanTmpDir() {
        try (java.util.stream.Stream<Path> entries = Files.list(tmpDir)) {
            entries.forEach(path -> {
                try {
                    Files.deleteIfExists(path);
                } catch (IOException e) {
                    log.warn("Failed to delete stale tmp file: {}", path);
                }
            });
            log.info("Cleaned temporary directory on startup.");
        } catch (IOException e) {
            log.error("Failed to clean tmp directory", e);
        }
    }

    private record StagedWrite(Path tempPath, String checksum, long sizeBytes) {}

    public WriteResult store(String objectId, long version, InputStream data) throws IOException, NoSuchAlgorithmException {
        return storeInternal(objectId, version, null, getFilePath(objectId, version), data);
    }

    public WriteResult storeChunk(String objectId, long version, int chunkIndex, InputStream data)
            throws IOException, NoSuchAlgorithmException {
        return storeInternal(objectId, version, chunkIndex, getChunkFilePath(objectId, version, chunkIndex), data);
    }

    private WriteResult storeInternal(
            String objectId, long version, Integer chunkIndex, Path finalPath, InputStream data)
            throws IOException, NoSuchAlgorithmException {
        String label = formatLabel(objectId, version, chunkIndex);
        StagedWrite staged = writeToTempAndHash(objectId, version, chunkIndex, data);
        Files.createDirectories(finalPath.getParent());

        java.util.concurrent.locks.Lock lock = publishLocks.get(finalPath.toString());
        lock.lock();
        try {
            return publishImmutableLocked(objectId, chunkIndex, staged, finalPath, label, version);
        } finally {
            lock.unlock();
            cleanupTempQuietly(staged.tempPath());
        }
    }

    /**
     * Self-healing replacement path for corrupt or missing local replicas.
     * Verifies the incoming stream SHA-256 against {@code expectedChecksum}, moves any corrupt
     * existing {@code .dat} file into {@code <data-dir>/quarantine/}, and installs the replacement
     * via the non-overwriting immutable publish path.
     */
    public WriteResult replaceCorrupt(String objectId, long version, String expectedChecksum, InputStream data)
            throws IOException, NoSuchAlgorithmException {
        return replaceCorruptInternal(
                objectId, version, null, getFilePath(objectId, version), expectedChecksum, data);
    }

    public WriteResult replaceCorruptChunk(
            String objectId, long version, int chunkIndex, String expectedChecksum, InputStream data)
            throws IOException, NoSuchAlgorithmException {
        return replaceCorruptInternal(
                objectId, version, chunkIndex, getChunkFilePath(objectId, version, chunkIndex), expectedChecksum, data);
    }

    private WriteResult replaceCorruptInternal(
            String objectId,
            long version,
            Integer chunkIndex,
            Path finalPath,
            String expectedChecksum,
            InputStream data) throws IOException, NoSuchAlgorithmException {
        if (expectedChecksum == null || expectedChecksum.isBlank()) {
            throw new IllegalArgumentException("expectedChecksum must be provided for replaceCorrupt");
        }
        String label = formatLabel(objectId, version, chunkIndex);

        StagedWrite staged = writeToTempAndHash(objectId, version, chunkIndex, data);
        if (!expectedChecksum.equals(staged.checksum())) {
            cleanupTempQuietly(staged.tempPath());
            log.error("Refusing replaceCorrupt for {}: stream sha256={} != expected={}",
                    label, staged.checksum(), expectedChecksum);
            throw new CorruptReplicaException(
                    "Replacement stream checksum mismatch for " + label);
        }

        Files.createDirectories(finalPath.getParent());
        Files.createDirectories(quarantineDir);

        java.util.concurrent.locks.Lock lock = publishLocks.get(finalPath.toString());
        lock.lock();
        try {
            if (Files.exists(finalPath)) {
                String existingChecksum;
                try {
                    existingChecksum = computePlaintextDigestForPath(objectId, version, chunkIndex, finalPath).sha256();
                } catch (CorruptReplicaException cre) {
                    existingChecksum = "CORRUPT_AEAD";
                }
                if (expectedChecksum.equals(existingChecksum)) {
                    long existingSize = computePlaintextDigestForPath(objectId, version, chunkIndex, finalPath).sizeBytes();
                    log.debug("Local replica {} is already healthy ({}); skipping quarantine/replace",
                            label, expectedChecksum);
                    return new WriteResult(existingChecksum, existingSize);
                }

                String keyHash = ObjectKey.keyHash(objectId);
                String chunkSuffix = chunkIndex != null ? ".c" + chunkIndex : "";
                Path quarantinedPath = quarantineDir.resolve(
                        keyHash + ".v" + version + chunkSuffix + "." + UUID.randomUUID() + ".corrupt");
                try {
                    Files.move(finalPath, quarantinedPath, StandardCopyOption.ATOMIC_MOVE);
                } catch (AtomicMoveNotSupportedException e) {
                    Files.move(finalPath, quarantinedPath);
                }
                log.warn("Quarantined corrupt local replica for {}: bad sha256={}, expected={}, quarantine={}",
                        label, existingChecksum, expectedChecksum, quarantinedPath.getFileName());
            }

            return publishImmutableLocked(objectId, chunkIndex, staged, finalPath, label, version);
        } finally {
            lock.unlock();
            cleanupTempQuietly(staged.tempPath());
        }
    }

    private static String formatLabel(String objectId, long version, Integer chunkIndex) {
        return chunkIndex == null ? (objectId + " v" + version) : (objectId + " v" + version + " c" + chunkIndex);
    }

    private StagedWrite writeToTempAndHash(String objectId, long version, Integer chunkIndex, InputStream data)
            throws IOException, NoSuchAlgorithmException {
        String keyHash = ObjectKey.keyHash(objectId);
        Path tempPath = tmpDir.resolve(keyHash + ".v" + version + "." + UUID.randomUUID() + ".partial");

        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        long sizeBytes = 0;

        try {
            try (DigestInputStream dis = new DigestInputStream(data, digest);
                 FileChannel channel = FileChannel.open(tempPath,
                         StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {

                if (envelopeCipher != null && envelopeCipher.isEnabled()) {
                    sizeBytes = envelopeCipher.encryptToChannel(
                            objectId, version, chunkIndex, dis, channel, resolveTenantKekId(objectId));
                } else {
                    byte[] buffer = new byte[8192];
                    int bytesRead;
                    while ((bytesRead = dis.read(buffer)) != -1) {
                        ByteBuffer bb = ByteBuffer.wrap(buffer, 0, bytesRead);
                        while (bb.hasRemaining()) {
                            channel.write(bb);
                        }
                        sizeBytes += bytesRead;
                    }
                }
                channel.force(true);
            }
        } catch (Exception e) {
            cleanupTempQuietly(tempPath);
            throw e;
        }

        byte[] hashBytes = digest.digest();
        StringBuilder sb = new StringBuilder();
        for (byte b : hashBytes) {
            sb.append(String.format("%02x", b));
        }
        return new StagedWrite(tempPath, sb.toString(), sizeBytes);
    }

    private WriteResult publishImmutableLocked(
            String objectId, Integer chunkIndex, StagedWrite staged, Path finalPath, String label, long version)
            throws IOException, NoSuchAlgorithmException {
        boolean alreadyExists = Files.exists(finalPath);
        if (!alreadyExists) {
            try {
                Files.createLink(finalPath, staged.tempPath());
            } catch (FileAlreadyExistsException e) {
                alreadyExists = true;
            } catch (UnsupportedOperationException | SecurityException | IOException linkFallback) {
                if (Files.exists(finalPath)) {
                    alreadyExists = true;
                } else {
                    try {
                        Files.move(staged.tempPath(), finalPath);
                    } catch (FileAlreadyExistsException fe) {
                        alreadyExists = true;
                    }
                }
            }
        }

        if (alreadyExists) {
            DigestResult existing = computePlaintextDigestForPath(objectId, version, chunkIndex, finalPath);
            if (staged.checksum().equals(existing.sha256())) {
                log.info("Immutable version {} (v{}) already exists with matching checksum {}; skipping overwrite",
                        label, version, staged.checksum());
                return new WriteResult(staged.checksum(), existing.sizeBytes());
            }
            log.error("Immutable version conflict for {} (v{}): existing sha256={}, incoming sha256={}",
                    label, version, existing.sha256(), staged.checksum());
            throw new FileAlreadyExistsException(
                    finalPath.toString(),
                    null,
                    "Immutable version " + label + " v" + version + " already exists with different content");
        }

        log.info("Stored file locally: {} (v{}), path: {}, size: {} bytes, sha256: {}",
                label, version, finalPath.getFileName(), staged.sizeBytes(), staged.checksum());
        return new WriteResult(staged.checksum(), staged.sizeBytes());
    }

    private void cleanupTempQuietly(Path tempPath) {
        try {
            Files.deleteIfExists(tempPath);
        } catch (IOException ignored) {}
    }

    public Path getFilePath(String objectId, long version) {
        String keyHash = ObjectKey.keyHash(objectId);
        return objectsDir.resolve(keyHash.substring(0, 2))
                .resolve(keyHash.substring(2, 4))
                .resolve(keyHash + ".v" + version + ".dat");
    }

    public Path getChunkFilePath(String objectId, long version, int chunkIndex) {
        String keyHash = ObjectKey.keyHash(objectId);
        return objectsDir.resolve(keyHash.substring(0, 2))
                .resolve(keyHash.substring(2, 4))
                .resolve(ObjectKey.chunkFileName(objectId, version, chunkIndex));
    }

    public Path getFilePath(String objectId, long version, String checksum) {
        return getFilePath(objectId, version);
    }

    public String getRelativePath(String objectId, long version) {
        return ObjectKey.relativeStoragePath(objectId, version);
    }

    public InputStream read(String objectId, long version, String checksum) throws IOException {
        Path path = getFilePath(objectId, version, checksum);
        if (!Files.exists(path)) {
            return null;
        }
        return Files.newInputStream(path);
    }

    public InputStream readChunk(String objectId, long version, int chunkIndex) throws IOException {
        Path path = getChunkFilePath(objectId, version, chunkIndex);
        if (!Files.exists(path)) {
            return null;
        }
        return Files.newInputStream(path);
    }
    
    public byte[] readFullyVerified(String objectId, long version, String expectedChecksum) throws IOException, NoSuchAlgorithmException {
        Path path = getFilePath(objectId, version, expectedChecksum);
        if (!Files.exists(path)) {
            return null;
        }
        
        byte[] data = Files.readAllBytes(path);
        String actualChecksum = com.vault.common.util.ChecksumUtil.sha256(data);
        
        if (!actualChecksum.equals(expectedChecksum)) {
            log.error("CORRUPTION DETECTED on read! Object {} v{}. Expected: {}, Actual: {}", objectId, version, expectedChecksum, actualChecksum);
            throw new RuntimeException("CORRUPT_FILE");
        }
        
        return data;
    }
    
    /**
     * Opens a verified stream for the replica: validates existence, expected size (when >= 0),
     * and full-file SHA-256 checksum BEFORE returning any bytes, then rewinds the pinned channel.
     *
     * @return verified {@link InputStream} backed by a pinned channel at offset 0, or {@code null} if missing
     * @throws CorruptReplicaException if size or SHA-256 mismatches
     */
    public InputStream openVerifiedStream(
            String objectId,
            long version,
            String expectedChecksum,
            long expectedSizeBytes) throws IOException, NoSuchAlgorithmException {
        return openVerifiedPath(
                objectId,
                version,
                null,
                formatLabel(objectId, version, null),
                getFilePath(objectId, version),
                expectedChecksum,
                expectedSizeBytes);
    }

    public InputStream openVerifiedChunkStream(
            String objectId,
            long version,
            int chunkIndex,
            String expectedChecksum,
            long expectedSizeBytes) throws IOException, NoSuchAlgorithmException {
        return openVerifiedPath(
                objectId,
                version,
                chunkIndex,
                formatLabel(objectId, version, chunkIndex),
                getChunkFilePath(objectId, version, chunkIndex),
                expectedChecksum,
                expectedSizeBytes);
    }

    private InputStream openVerifiedPath(
            String objectId,
            long version,
            Integer chunkIndex,
            String label,
            Path path,
            String expectedChecksum,
            long expectedSizeBytes) throws IOException, NoSuchAlgorithmException {
        if (!Files.exists(path)) {
            return null;
        }
        if (EnvelopeCipher.isEncryptedFile(path)) {
            if (envelopeCipher == null) {
                throw new CorruptReplicaException("Encrypted replica encountered without EnvelopeCipher: " + label);
            }
            return envelopeCipher.openVerifiedDecryptedStream(
                    objectId, version, chunkIndex, path, expectedChecksum, expectedSizeBytes);
        }

        FileChannel channel = FileChannel.open(path, StandardOpenOption.READ);
        try {
            long actualSize = channel.size();
            if (expectedSizeBytes >= 0 && actualSize != expectedSizeBytes) {
                log.error("SIZE MISMATCH on read! {}. Expected: {}, Actual: {}",
                        label, expectedSizeBytes, actualSize);
                throw new CorruptReplicaException("CORRUPT_FILE");
            }

            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            ByteBuffer buffer = ByteBuffer.allocate(8192);
            while (channel.read(buffer) != -1) {
                buffer.flip();
                digest.update(buffer);
                buffer.clear();
            }

            StringBuilder sb = new StringBuilder(64);
            for (byte b : digest.digest()) {
                sb.append(String.format("%02x", b));
            }
            String actualChecksum = sb.toString();

            if (!actualChecksum.equals(expectedChecksum)) {
                log.error("CORRUPTION DETECTED before serving! {}. Expected: {}, Actual: {}",
                        label, expectedChecksum, actualChecksum);
                throw new CorruptReplicaException("CORRUPT_FILE");
            }

            channel.position(0);
            return new SeekableChannelInputStream(channel);
        } catch (Throwable t) {
            try {
                channel.close();
            } catch (IOException ignored) {}
            throw t;
        }
    }

    public record DigestResult(String sha256, long sizeBytes) {}

    /**
     * Computes SHA-256 and byte length of a stored local replica or chunk without loading it into memory.
     *
     * @return digest and size, or {@code null} if the file does not exist locally
     */
    public DigestResult computeDigest(String objectId, long version, Integer chunkIndex)
            throws IOException, NoSuchAlgorithmException {
        Path path = chunkIndex != null
                ? getChunkFilePath(objectId, version, chunkIndex)
                : getFilePath(objectId, version);
        if (!Files.exists(path)) {
            return null;
        }
        return computePlaintextDigestForPath(objectId, version, chunkIndex, path);
    }

    private DigestResult computePlaintextDigestForPath(
            String objectId, long version, Integer chunkIndex, Path path)
            throws IOException, NoSuchAlgorithmException {
        if (EnvelopeCipher.isEncryptedFile(path)) {
            if (envelopeCipher == null) {
                throw new CorruptReplicaException("Encrypted replica encountered without EnvelopeCipher");
            }
            return envelopeCipher.computePlaintextDigest(objectId, version, chunkIndex, path);
        }
        try (FileChannel channel = FileChannel.open(path, StandardOpenOption.READ)) {
            long size = channel.size();
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            ByteBuffer buffer = ByteBuffer.allocate(8192);
            while (channel.read(buffer) != -1) {
                buffer.flip();
                digest.update(buffer);
                buffer.clear();
            }
            StringBuilder sb = new StringBuilder(64);
            for (byte b : digest.digest()) {
                sb.append(String.format("%02x", b));
            }
            return new DigestResult(sb.toString(), size);
        }
    }

    /**
     * Pre-verifies full SHA-256 before writing any bytes to the destination stream.
     */
    public void streamVerified(String objectId, long version, String expectedChecksum, java.io.OutputStream out) throws IOException, NoSuchAlgorithmException {
        try (InputStream verified = openVerifiedStream(objectId, version, expectedChecksum, -1L)) {
            if (verified == null) {
                throw new java.io.FileNotFoundException("File not found: " + getFilePath(objectId, version));
            }
            verified.transferTo(out);
        }
    }

    public static class CorruptReplicaException extends RuntimeException {
        public CorruptReplicaException(String message) {
            super(message);
        }
    }
    
    public long getFileSize(String objectId, long version, String checksum) {
        Path path = getFilePath(objectId, version, checksum);
        try {
            return Files.exists(path) ? Files.size(path) : -1;
        } catch (IOException e) {
            return -1;
        }
    }

    public boolean isDataFileMissing(String objectId, long version, Integer chunkIndex) {
        return !Files.exists(chunkIndex == null
                ? getFilePath(objectId, version)
                : getChunkFilePath(objectId, version, chunkIndex));
    }

    public java.util.List<Path> listAllDataFiles() {
        try (java.util.stream.Stream<Path> stream = Files.walk(objectsDir)) {
            return stream.filter(Files::isRegularFile)
                         .filter(p -> p.toString().endsWith(".dat"))
                         .toList();
        } catch (IOException e) {
            log.error("Failed to list data files", e);
            return java.util.Collections.emptyList();
        }
    }
    
    /**
     * Deletes both the version payload (.dat) and any tombstone marker for {@code (objectId, version)}.
     * Propagates any I/O failure so callers never drop replica rows before physical cleanup succeeds.
     */
    public void deleteVersionFiles(String objectId, long version) {
        try {
            Path singleFile = getFilePath(objectId, version);
            Files.deleteIfExists(singleFile);
            Path shardDir = singleFile.getParent();
            String chunkPrefix = ObjectKey.keyHash(objectId) + ".v" + version + ".c";
            if (shardDir != null && Files.isDirectory(shardDir)) {
                try (java.util.stream.Stream<Path> files = Files.list(shardDir)) {
                    for (Path p : files.filter(Files::isRegularFile).toList()) {
                        String name = p.getFileName().toString();
                        if (name.startsWith(chunkPrefix) && name.endsWith(".dat")) {
                            Files.deleteIfExists(p);
                        }
                    }
                }
            }
            Files.deleteIfExists(tombstonesDir.resolve(ObjectKey.tombstoneFileName(objectId, version)));
            log.info("Deleted local version files for {} (v{})", objectId, version);
        } catch (IOException e) {
            log.error("Failed to delete local version files for {} v{}", objectId, version, e);
            throw new java.io.UncheckedIOException(
                    "Failed to delete local version files for " + objectId + " v" + version, e);
        }
    }

    public void deleteChunkFile(String objectId, long version, int chunkIndex) {
        try {
            Files.deleteIfExists(getChunkFilePath(objectId, version, chunkIndex));
        } catch (IOException e) {
            log.error("Failed to delete local chunk file for {} v{} c{}", objectId, version, chunkIndex, e);
            throw new java.io.UncheckedIOException(
                    "Failed to delete local chunk file for " + objectId + " v" + version + " c" + chunkIndex, e);
        }
    }

    /**
     * Writes the local tombstone marker for {@code (objectId, version)} without removing prior version files.
     */
    public void writeTombstoneMarker(String objectId, long version) {
        try {
            Path marker = tombstonesDir.resolve(ObjectKey.tombstoneFileName(objectId, version));
            Files.writeString(marker, "TOMBSTONE");
            log.info("Wrote tombstone marker for {} (v{})", objectId, version);
        } catch (IOException e) {
            log.error("Failed to write tombstone marker for {} v{}", objectId, version, e);
            throw new java.io.UncheckedIOException(
                    "Failed to write tombstone marker for " + objectId + " v" + version, e);
        }
    }

    public void delete(String objectId, long version) {
        deleteVersionFiles(objectId, version);
        writeTombstoneMarker(objectId, version);
    }
}
