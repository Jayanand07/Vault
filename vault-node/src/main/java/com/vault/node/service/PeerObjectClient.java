package com.vault.node.service;

import com.vault.node.model.Node;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.core.io.buffer.DataBufferUtils;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.util.UriComponentsBuilder;
import reactor.core.publisher.Flux;

import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;

/**
 * Shared streaming peer object fetcher that bypasses WebClient's 256 KB
 * in-memory buffer limit by streaming chunks directly into a staged temp file
 * and validating SHA-256 and expected size before exposing the bytes.
 */
@Component
@Slf4j
public class PeerObjectClient {

    public enum FetchStatus {
        VERIFIED,
        CORRUPT,
        UNREACHABLE_OR_ERROR
    }

    public record FetchResult(FetchStatus status, Path tempFile, long byteCount) {}

    private final WebClient internalWebClient;
    private final String nodeSecret;
    private final long maxObjectSizeBytes;
    private final Path tmpDir;

    public PeerObjectClient(
            WebClient internalWebClient,
            @Value("${vault.cluster.node-secret}") String nodeSecret,
            @Value("${vault.storage.max-object-size-bytes:5368709120}") long maxObjectSizeBytes) {
        this(internalWebClient, nodeSecret, maxObjectSizeBytes, "");
    }

    @org.springframework.beans.factory.annotation.Autowired
    public PeerObjectClient(
            WebClient internalWebClient,
            @Value("${vault.cluster.node-secret}") String nodeSecret,
            @Value("${vault.storage.max-object-size-bytes:5368709120}") long maxObjectSizeBytes,
            @Value("${vault.node.data-dir:}") String dataDir) {
        this.internalWebClient = internalWebClient;
        this.nodeSecret = nodeSecret;
        this.maxObjectSizeBytes = maxObjectSizeBytes;
        this.tmpDir = (dataDir != null && !dataDir.isBlank())
                ? Path.of(dataDir, "tmp")
                : Path.of(System.getProperty("java.io.tmpdir"));
    }

    /**
     * Streams an object replica from {@code sourceNode} into a temp file and verifies SHA-256 and size.
     * Caller owns deleting {@code result.tempFile()} when {@code status == VERIFIED} (e.g., via
     * {@link #openDeleteOnCloseStream(Path)}). On non-verified outcomes, no temp file is left behind.
     */
    public FetchResult fetchVerifiedToTempFile(
            Node sourceNode,
            String objectId,
            long version,
            String expectedChecksum,
            long expectedSizeBytes) {
        return fetchAndVerify(sourceNode, objectId, version, null, expectedChecksum, expectedSizeBytes, true);
    }

    public FetchResult fetchVerifiedChunkToTempFile(
            Node sourceNode,
            String objectId,
            long version,
            int chunkIndex,
            String expectedChecksum,
            long expectedSizeBytes) {
        return fetchAndVerify(sourceNode, objectId, version, chunkIndex, expectedChecksum, expectedSizeBytes, true);
    }

    /**
     * Verifies a peer's copy checksum via lightweight {@code /internal/verify-digest} without transferring
     * payload bytes over the network (falling back to streaming verify on 404/405 for rolling upgrades).
     */
    public FetchStatus verifyRemoteChecksum(
            Node sourceNode,
            String objectId,
            long version,
            String expectedChecksum,
            long expectedSizeBytes) {
        return verifyRemoteDigest(sourceNode, objectId, version, null, expectedChecksum, expectedSizeBytes);
    }

    public FetchStatus verifyRemoteChunkChecksum(
            Node sourceNode,
            String objectId,
            long version,
            int chunkIndex,
            String expectedChecksum,
            long expectedSizeBytes) {
        return verifyRemoteDigest(sourceNode, objectId, version, chunkIndex, expectedChecksum, expectedSizeBytes);
    }

    private FetchStatus verifyRemoteDigest(
            Node sourceNode,
            String objectId,
            long version,
            Integer chunkIndex,
            String expectedChecksum,
            long expectedSizeBytes) {
        if (sourceNode == null || sourceNode.getAddress() == null || sourceNode.getAddress().isBlank()) {
            return FetchStatus.UNREACHABLE_OR_ERROR;
        }
        UriComponentsBuilder uriBuilder = UriComponentsBuilder
                .fromHttpUrl("http://" + sourceNode.getAddress() + "/internal/verify-digest")
                .queryParam("key", objectId)
                .queryParam("version", version);
        if (chunkIndex != null) {
            uriBuilder.queryParam("chunkIndex", chunkIndex);
        }
        if (expectedChecksum != null && !expectedChecksum.isBlank()) {
            uriBuilder.queryParam("expectedChecksum", expectedChecksum);
        }
        if (expectedSizeBytes >= 0) {
            uriBuilder.queryParam("expectedSizeBytes", expectedSizeBytes);
        }
        URI uri = uriBuilder.build().encode().toUri();
        try {
            java.util.Map<String, Object> resp = internalWebClient.get()
                    .uri(uri)
                    .header("X-Vault-Node-Secret", nodeSecret)
                    .retrieve()
                    .bodyToMono(new org.springframework.core.ParameterizedTypeReference<java.util.Map<String, Object>>() {})
                    .block();
            if (resp == null || resp.get("status") == null) {
                return FetchStatus.UNREACHABLE_OR_ERROR;
            }
            return switch (String.valueOf(resp.get("status"))) {
                case "VERIFIED" -> FetchStatus.VERIFIED;
                case "CORRUPT" -> FetchStatus.CORRUPT;
                default -> FetchStatus.UNREACHABLE_OR_ERROR;
            };
        } catch (org.springframework.web.reactive.function.client.WebClientResponseException e) {
            int code = e.getStatusCode().value();
            if (code == 404 || code == 405) {
                // Rolling-upgrade compatibility with peers that predate /internal/verify-digest
                return fetchAndVerify(
                        sourceNode, objectId, version, chunkIndex, expectedChecksum, expectedSizeBytes, false).status();
            }
            log.warn("Digest verification failed on peer {} for {} v{}: HTTP {}",
                    sourceNode.getAddress(), objectId, version, code);
            return FetchStatus.UNREACHABLE_OR_ERROR;
        } catch (Exception e) {
            log.warn("Digest verification failed on peer {} for {} v{}: {}",
                    sourceNode.getAddress(), objectId, version, e.getMessage());
            return FetchStatus.UNREACHABLE_OR_ERROR;
        }
    }

    private FetchResult fetchAndVerify(
            Node sourceNode,
            String objectId,
            long version,
            Integer chunkIndex,
            String expectedChecksum,
            long expectedSizeBytes,
            boolean keepTempFile) {
        if (sourceNode == null || sourceNode.getAddress() == null || sourceNode.getAddress().isBlank()) {
            return new FetchResult(FetchStatus.UNREACHABLE_OR_ERROR, null, -1L);
        }

        UriComponentsBuilder uriBuilder = UriComponentsBuilder
                .fromHttpUrl("http://" + sourceNode.getAddress() + "/internal/objects")
                .queryParam("key", objectId)
                .queryParam("version", version);
        if (chunkIndex != null) {
            uriBuilder.queryParam("chunkIndex", chunkIndex);
        }
        URI uri = uriBuilder.build().encode().toUri();

        Path stagedFile = null;
        try {
            if (keepTempFile) {
                Files.createDirectories(tmpDir);
                stagedFile = Files.createTempFile(tmpDir, "vault-peer-fetch-", ".tmp");
            }

            MessageDigest md = MessageDigest.getInstance("SHA-256");
            long totalBytes = 0L;

            Flux<DataBuffer> bodyFlux = internalWebClient.get()
                    .uri(uri)
                    .header("X-Vault-Node-Secret", nodeSecret)
                    .exchangeToFlux(response -> {
                        if (!response.statusCode().is2xxSuccessful()) {
                            return response.releaseBody()
                                    .thenMany(Flux.error(new IllegalStateException(
                                            "Peer returned HTTP " + response.statusCode())));
                        }
                        return response.bodyToFlux(DataBuffer.class);
                    });

            try (FileChannel channel = keepTempFile
                    ? FileChannel.open(stagedFile, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)
                    : null) {
                for (DataBuffer buffer : bodyFlux.toIterable(1)) {
                    try {
                        int count = buffer.readableByteCount();
                        if (count > 0) {
                            totalBytes += count;
                            if (totalBytes > maxObjectSizeBytes) {
                                throw new IllegalStateException(
                                        "Peer response exceeds max object size limit (" + maxObjectSizeBytes + " bytes)");
                            }
                            byte[] chunk = new byte[count];
                            buffer.read(chunk);
                            md.update(chunk);
                            if (channel != null) {
                                ByteBuffer bb = ByteBuffer.wrap(chunk);
                                while (bb.hasRemaining()) {
                                    channel.write(bb);
                                }
                            }
                        }
                    } finally {
                        DataBufferUtils.release(buffer);
                    }
                }
                if (channel != null) {
                    channel.force(true);
                }
            }

            if (expectedSizeBytes >= 0 && totalBytes != expectedSizeBytes) {
                log.error("Peer {} size mismatch for {} v{}: expected {}, got {}",
                        sourceNode.getAddress(), objectId, version, expectedSizeBytes, totalBytes);
                deleteQuietly(stagedFile);
                return new FetchResult(FetchStatus.CORRUPT, null, totalBytes);
            }

            StringBuilder sb = new StringBuilder(64);
            for (byte b : md.digest()) {
                sb.append(String.format("%02x", b));
            }
            String actualChecksum = sb.toString();

            if (!actualChecksum.equals(expectedChecksum)) {
                log.error("Peer {} checksum mismatch for {} v{}: expected {}, got {}",
                        sourceNode.getAddress(), objectId, version, expectedChecksum, actualChecksum);
                deleteQuietly(stagedFile);
                return new FetchResult(FetchStatus.CORRUPT, null, totalBytes);
            }

            return new FetchResult(FetchStatus.VERIFIED, stagedFile, totalBytes);
        } catch (Exception e) {
            deleteQuietly(stagedFile);
            log.warn("Failed streaming verified payload from peer {} for {} v{}: {}",
                    sourceNode.getAddress(), objectId, version, e.getMessage());
            return new FetchResult(FetchStatus.UNREACHABLE_OR_ERROR, null, -1L);
        }
    }

    /**
     * Opens a seekable InputStream on {@code tempFile} that deletes {@code tempFile} when closed.
     */
    public InputStream openDeleteOnCloseStream(Path tempFile) throws IOException {
        FileChannel channel = FileChannel.open(tempFile, StandardOpenOption.READ);
        return new SeekableChannelInputStream(channel, () -> deleteQuietly(tempFile));
    }

    public static void deleteQuietly(Path path) {
        if (path != null) {
            try {
                Files.deleteIfExists(path);
            } catch (IOException ignored) {}
        }
    }

    /**
     * Wraps a staged file as a Spring {@link org.springframework.core.io.Resource}, falling back
     * to an empty {@link org.springframework.core.io.ByteArrayResource} when the file is 0 bytes
     * so Reactor Netty does not emit a zero-length {@code DefaultFileRegion}.
     */
    public static org.springframework.core.io.Resource resourceForFile(Path path) {
        try {
            if (Files.size(path) == 0L) {
                return new org.springframework.core.io.ByteArrayResource(new byte[0]);
            }
        } catch (IOException ignored) {
            // Fall through to FileSystemResource so downstream transfer surfaces any I/O failure.
        }
        return new org.springframework.core.io.FileSystemResource(path);
    }
}
