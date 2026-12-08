package com.vault.node.service;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PushbackInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Locale;

/**
 * Validates raw upload contracts and spools bounded request bodies or individual chunks to disk
 * using an 8 KB read buffer without buffering whole objects in heap memory.
 */
@Component
public class UploadSpooler {

    public static final int STREAM_BUFFER_BYTES = 8192;
    public static final long DEFAULT_CHUNK_SIZE_BYTES = 64L * 1024L * 1024L;

    public record SpooledChunk(
            Path file,
            long sizeBytes,
            String sha256Hex,
            boolean hasMoreBytes) {}

    private final long maxObjectSizeBytes;
    private final long chunkSizeBytes;

    public UploadSpooler(long maxObjectSizeBytes) {
        this(maxObjectSizeBytes, DEFAULT_CHUNK_SIZE_BYTES);
    }

    @Autowired
    public UploadSpooler(
            @Value("${vault.storage.max-object-size-bytes:5368709120}") long maxObjectSizeBytes,
            @Value("${vault.storage.chunk-size-bytes:67108864}") long chunkSizeBytes) {
        this.maxObjectSizeBytes = maxObjectSizeBytes;
        this.chunkSizeBytes = chunkSizeBytes > 0 ? chunkSizeBytes : DEFAULT_CHUNK_SIZE_BYTES;
    }

    public long getMaxObjectSizeBytes() {
        return maxObjectSizeBytes;
    }

    public long getChunkSizeBytes() {
        return chunkSizeBytes;
    }

    /**
     * Rejects form-encoded or multipart wrappers so callers send raw binary payloads.
     */
    public void validateRawUploadHeaders(HttpServletRequest request, boolean rejectFormUrlEncoded) {
        String contentType = request.getContentType();
        if (contentType != null) {
            String normalized = contentType.toLowerCase(Locale.ROOT);
            if (normalized.startsWith("multipart/")) {
                throw new UnsupportedUploadMediaTypeException(
                        "Multipart uploads are not supported; send raw binary bytes (e.g. curl --data-binary).");
            }
            if (rejectFormUrlEncoded && normalized.startsWith("application/x-www-form-urlencoded")) {
                throw new UnsupportedUploadMediaTypeException(
                        "Form-urlencoded uploads are not supported; send raw binary bytes with Content-Type: application/octet-stream.");
            }
        }
        long declaredLength = request.getContentLengthLong();
        if (declaredLength > maxObjectSizeBytes) {
            throw new PayloadTooLargeException(
                    "Declared Content-Length (" + declaredLength + ") exceeds limit of " + maxObjectSizeBytes + " bytes.");
        }
    }

    /**
     * Copies the request body to a newly created temp file while enforcing {@link #maxObjectSizeBytes}.
     * Caller owns deletion of the returned temp file when this method returns cleanly.
     */
    public Path spoolBounded(HttpServletRequest request, String tempPrefix, boolean rejectFormUrlEncoded) throws IOException {
        validateRawUploadHeaders(request, rejectFormUrlEncoded);
        return spoolStreamBounded(request.getInputStream(), tempPrefix);
    }

    /**
     * Spools a raw {@link InputStream} up to {@link #maxObjectSizeBytes} bytes, cleaning up on failure.
     */
    public Path spoolStreamBounded(InputStream input, String tempPrefix) throws IOException {
        Path tempFile = Files.createTempFile(tempPrefix, ".tmp");
        try {
            long total = 0L;
            byte[] buffer = new byte[STREAM_BUFFER_BYTES];
            try (InputStream is = input;
                 OutputStream os = Files.newOutputStream(tempFile, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
                int read;
                while ((read = is.read(buffer)) != -1) {
                    total += read;
                    if (total > maxObjectSizeBytes) {
                        throw new PayloadTooLargeException(
                                "Upload stream exceeds maximum allowed object size of " + maxObjectSizeBytes + " bytes.");
                    }
                    os.write(buffer, 0, read);
                }
                os.flush();
            }
            return tempFile;
        } catch (Throwable t) {
            Files.deleteIfExists(tempFile);
            if (t instanceof IOException io) {
                throw io;
            }
            if (t instanceof RuntimeException re) {
                throw re;
            }
            throw new RuntimeException(t);
        }
    }

    /**
     * Reads at most {@link #chunkSizeBytes} from {@code input} into ONE chunk temp file using the
     * caller-provided 8 KB {@code buffer}, updating optional {@code wholeDigest} on the fly and
     * enforcing {@link #maxObjectSizeBytes} cumulatively from {@code bytesSoFar}.
     */
    public SpooledChunk spoolNextChunk(
            PushbackInputStream input,
            byte[] buffer,
            long bytesSoFar,
            MessageDigest wholeDigest,
            String tempPrefix) throws IOException {
        Path chunkFile = Files.createTempFile(tempPrefix, ".chunk.tmp");
        try {
            MessageDigest chunkDigest = MessageDigest.getInstance("SHA-256");
            long chunkBytes = 0L;
            try (OutputStream os = Files.newOutputStream(
                    chunkFile, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
                while (chunkBytes < chunkSizeBytes) {
                    int maxToRead = (int) Math.min(buffer.length, chunkSizeBytes - chunkBytes);
                    int read = input.read(buffer, 0, maxToRead);
                    if (read == -1) {
                        break;
                    }
                    long newTotal = bytesSoFar + chunkBytes + read;
                    if (newTotal > maxObjectSizeBytes) {
                        throw new PayloadTooLargeException(
                                "Upload stream exceeds maximum allowed object size of " + maxObjectSizeBytes + " bytes.");
                    }
                    chunkDigest.update(buffer, 0, read);
                    if (wholeDigest != null) {
                        wholeDigest.update(buffer, 0, read);
                    }
                    os.write(buffer, 0, read);
                    chunkBytes += read;
                }
                os.flush();
            }

            boolean hasMore = false;
            if (chunkBytes >= chunkSizeBytes) {
                int peek = input.read();
                if (peek != -1) {
                    if (bytesSoFar + chunkBytes + 1 > maxObjectSizeBytes) {
                        throw new PayloadTooLargeException(
                                "Upload stream exceeds maximum allowed object size of " + maxObjectSizeBytes + " bytes.");
                    }
                    input.unread(peek);
                    hasMore = true;
                }
            }

            return new SpooledChunk(chunkFile, chunkBytes, toHex(chunkDigest.digest()), hasMore);
        } catch (NoSuchAlgorithmException e) {
            Files.deleteIfExists(chunkFile);
            throw new IllegalStateException("SHA-256 unavailable", e);
        } catch (Throwable t) {
            Files.deleteIfExists(chunkFile);
            if (t instanceof IOException io) {
                throw io;
            }
            if (t instanceof RuntimeException re) {
                throw re;
            }
            throw new RuntimeException(t);
        }
    }

    private static String toHex(byte[] digest) {
        StringBuilder sb = new StringBuilder(digest.length * 2);
        for (byte b : digest) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    public static class UnsupportedUploadMediaTypeException extends RuntimeException {
        public UnsupportedUploadMediaTypeException(String message) {
            super(message);
        }
    }

    public static class PayloadTooLargeException extends RuntimeException {
        public PayloadTooLargeException(String message) {
            super(message);
        }
    }
}
