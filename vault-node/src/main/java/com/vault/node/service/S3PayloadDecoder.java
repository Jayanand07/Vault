package com.vault.node.service;

import com.vault.common.util.ChecksumUtil;
import com.vault.node.security.AwsSigV4Verifier;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.zip.CRC32;
import java.util.zip.CRC32C;

/**
 * Decodes S3 request payloads into a bounded temp file using a fixed 64 KiB heap buffer.
 * Supports single payloads (hex SHA-256 or UNSIGNED-PAYLOAD) and aws-chunked streaming payloads
 * (STREAMING-AWS4-HMAC-SHA256-PAYLOAD, STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER,
 * STREAMING-UNSIGNED-PAYLOAD-TRAILER), verifying chunk signatures, Content-MD5, and
 * x-amz-checksum-{crc32,crc32c,sha256,crc64nvme} headers/trailers while computing MD5 for S3 ETag.
 */
@Component
public class S3PayloadDecoder {

    private static final int BUFFER_SIZE = UploadSpooler.STREAM_BUFFER_BYTES;
    private static final int MAX_LINE_BYTES = 4096;
    private static final int MAX_TRAILER_HEADERS = 32;
    private static final String EMPTY_SHA256 =
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    private static final String MODE_STREAMING_SIGNED = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD";
    private static final String MODE_STREAMING_SIGNED_TRAILER = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER";
    private static final String MODE_STREAMING_UNSIGNED_TRAILER = "STREAMING-UNSIGNED-PAYLOAD-TRAILER";

    // Reflected polynomial for CRC64-NVME (normal 0xad93d23594c935a9)
    private static final long CRC64_NVME_POLY = 0x9a6c9329ac4bc9b5L;
    private static final long[] CRC64_TABLE = buildCrc64Table();

    public record SpooledS3Payload(
            Path file,
            long decodedSize,
            String sha256Hex,
            String md5Hex,
            Map<String, String> verifiedChecksums) {}

    public static final class S3PayloadException extends RuntimeException {
        private final HttpStatus status;
        private final String s3Code;

        public S3PayloadException(HttpStatus status, String s3Code, String message) {
            super(message);
            this.status = status;
            this.s3Code = s3Code;
        }

        public HttpStatus status() {
            return status;
        }

        public String s3Code() {
            return s3Code;
        }
    }

    private final UploadSpooler uploadSpooler;

    public S3PayloadDecoder(UploadSpooler uploadSpooler) {
        this.uploadSpooler = uploadSpooler;
    }

    public UploadSpooler getUploadSpooler() {
        return uploadSpooler;
    }

    public SpooledS3Payload spoolAndVerify(HttpServletRequest request, String tempPrefix) throws IOException {
        Path tempFile = uploadSpooler.createTempFile(tempPrefix, ".tmp");
        try (DecodedS3Stream decoded = openDecodedStream(request);
             OutputStream out = Files.newOutputStream(
                     tempFile, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
            byte[] buf = new byte[BUFFER_SIZE];
            int read;
            while ((read = decoded.read(buf)) != -1) {
                out.write(buf, 0, read);
            }
            out.flush();
            return new SpooledS3Payload(
                    tempFile,
                    decoded.decodedSize(),
                    decoded.sha256Hex(),
                    decoded.md5Hex(),
                    decoded.verifiedChecksums());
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
     * Opens a streaming S3 payload decoder backed by a single 8 KB buffer (never writes a full-object spool file).
     * Decodes plain or {@code aws-chunked} payloads on the fly, verifies chunk signatures, trailers,
     * {@code Content-MD5}, {@code x-amz-content-sha256}, and checksums before reporting EOF ({@code -1}).
     */
    public DecodedS3Stream openDecodedStream(HttpServletRequest request) throws IOException {
        long maxBytes = uploadSpooler.getMaxObjectSizeBytes();
        String contentShaHeader = trimOrNull(request.getHeader("x-amz-content-sha256"));
        boolean isSignedChunked = MODE_STREAMING_SIGNED.equals(contentShaHeader)
                || MODE_STREAMING_SIGNED_TRAILER.equals(contentShaHeader);
        boolean isChunked = isSignedChunked
                || MODE_STREAMING_UNSIGNED_TRAILER.equals(contentShaHeader)
                || hasAwsChunkedContentEncoding(request);

        long declaredLen = -1L;
        if (isChunked) {
            String decodedLenRaw = trimOrNull(request.getHeader("x-amz-decoded-content-length"));
            if (decodedLenRaw != null) {
                try {
                    declaredLen = Long.parseLong(decodedLenRaw);
                } catch (NumberFormatException e) {
                    throw new S3PayloadException(HttpStatus.BAD_REQUEST, "InvalidArgument",
                            "Invalid x-amz-decoded-content-length");
                }
                if (declaredLen < 0) {
                    throw new S3PayloadException(HttpStatus.BAD_REQUEST, "InvalidArgument",
                            "Negative x-amz-decoded-content-length");
                }
                if (declaredLen > maxBytes) {
                    throw new UploadSpooler.PayloadTooLargeException(
                            "Declared x-amz-decoded-content-length (" + declaredLen
                                    + ") exceeds limit of " + maxBytes + " bytes.");
                }
            }
        } else {
            declaredLen = request.getContentLengthLong();
            if (declaredLen > maxBytes) {
                throw new UploadSpooler.PayloadTooLargeException(
                        "Declared Content-Length (" + declaredLen + ") exceeds limit of " + maxBytes + " bytes.");
            }
        }

        AwsSigV4Verifier.SigV4Context sigCtx = (AwsSigV4Verifier.SigV4Context)
                request.getAttribute(AwsSigV4Verifier.REQUEST_SIGV4_CONTEXT_ATTR);
        if (isSignedChunked && (sigCtx == null || sigCtx.signingKey() == null)) {
            throw new AwsSigV4Verifier.SigV4Exception(
                    HttpStatus.FORBIDDEN, "SignatureDoesNotMatch",
                    "Missing SigV4 signing context for signed chunked upload");
        }
        uploadSpooler.validateDiskHeadroom(declaredLen > 0 ? declaredLen : 0L);

        return new DecodedS3Stream(
                request, request.getInputStream(), maxBytes, declaredLen, contentShaHeader, isChunked, isSignedChunked, sigCtx);
    }

    public static final class DecodedS3Stream extends InputStream {
        private final HttpServletRequest request;
        private final InputStream rawIn;
        private final BufferedReaderStream reader;
        private final long maxBytes;
        private final long declaredLength;
        private final String contentShaHeader;
        private final boolean isChunked;
        private final boolean signedChunks;
        private final AwsSigV4Verifier.SigV4Context sigCtx;
        private final DigestTracker tracker = new DigestTracker();
        private final MessageDigest chunkSha;

        private String prevSignature;
        private long chunkRemaining = 0L;
        private boolean inChunkBlock = false;
        private boolean eofVerified = false;
        private Map<String, String> verifiedChecksums = Map.of();

        private DecodedS3Stream(
                HttpServletRequest request,
                InputStream rawIn,
                long maxBytes,
                long declaredLength,
                String contentShaHeader,
                boolean isChunked,
                boolean signedChunks,
                AwsSigV4Verifier.SigV4Context sigCtx) {
            this.request = request;
            this.rawIn = rawIn;
            this.reader = isChunked ? new BufferedReaderStream(rawIn, BUFFER_SIZE) : null;
            this.maxBytes = maxBytes;
            this.declaredLength = declaredLength;
            this.contentShaHeader = contentShaHeader;
            this.isChunked = isChunked;
            this.signedChunks = signedChunks;
            this.sigCtx = sigCtx;
            this.prevSignature = sigCtx != null ? sigCtx.seedSignatureHex() : null;
            this.chunkSha = signedChunks ? newDigest("SHA-256") : null;
        }

        public long declaredLength() {
            return declaredLength;
        }

        public long decodedSize() {
            return tracker.totalBytes();
        }

        public String sha256Hex() {
            return tracker.sha256Hex();
        }

        public String md5Hex() {
            return tracker.md5Hex();
        }

        public Map<String, String> verifiedChecksums() {
            return verifiedChecksums;
        }

        @Override
        public int read() throws IOException {
            byte[] one = new byte[1];
            int n = read(one, 0, 1);
            return n == -1 ? -1 : (one[0] & 0xFF);
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            if (len == 0) {
                return 0;
            }
            if (eofVerified) {
                return -1;
            }
            if (!isChunked) {
                int n = rawIn.read(b, off, len);
                if (n == -1) {
                    verifyAtEnd(Map.of());
                    eofVerified = true;
                    return -1;
                }
                tracker.checkAndUpdateLimit(n, maxBytes);
                tracker.update(b, off, n);
                return n;
            }

            while (true) {
                if (!inChunkBlock) {
                    Map<String, String> trailers = beginNextAwsChunk();
                    if (trailers != null) {
                        verifyAtEnd(trailers);
                        eofVerified = true;
                        return -1;
                    }
                }
                int toRead = (int) Math.min(len, chunkRemaining);
                int n = reader.readExactUpTo(b, off, toRead);
                if (n == -1) {
                    throw new S3PayloadException(HttpStatus.BAD_REQUEST, "IncompleteBody",
                            "Unexpected EOF inside aws-chunked data block");
                }
                tracker.checkAndUpdateLimit(n, maxBytes);
                tracker.update(b, off, n);
                if (signedChunks) {
                    chunkSha.update(b, off, n);
                }
                chunkRemaining -= n;
                if (chunkRemaining == 0) {
                    finishCurrentAwsChunk();
                }
                return n;
            }
        }

        private Map<String, String> beginNextAwsChunk() throws IOException {
            String headerLine = reader.readLineCrlf(MAX_LINE_BYTES);
            if (headerLine == null) {
                throw new S3PayloadException(HttpStatus.BAD_REQUEST, "IncompleteBody",
                        "Unexpected EOF while reading aws-chunked header");
            }
            if (headerLine.isEmpty()) {
                throw new S3PayloadException(HttpStatus.BAD_REQUEST, "InvalidArgument",
                        "Unexpected empty line before aws-chunked size header");
            }

            int semi = headerLine.indexOf(';');
            String sizeHex = (semi >= 0 ? headerLine.substring(0, semi) : headerLine).trim();
            long chunkSize;
            try {
                chunkSize = Long.parseLong(sizeHex, 16);
            } catch (NumberFormatException e) {
                throw new S3PayloadException(HttpStatus.BAD_REQUEST, "InvalidArgument",
                        "Invalid aws-chunked chunk size: " + sizeHex);
            }
            if (chunkSize < 0) {
                throw new S3PayloadException(HttpStatus.BAD_REQUEST, "InvalidArgument",
                        "Negative aws-chunked chunk size");
            }

            String providedSigHex = null;
            if (signedChunks) {
                providedSigHex = extractChunkSignature(semi >= 0 ? headerLine.substring(semi + 1) : "");
                chunkSha.reset();
            }

            if (chunkSize == 0) {
                if (signedChunks) {
                    verifyBlockSignature(providedSigHex);
                }
                Map<String, String> trailers = readTrailers(reader);
                String trailerSig = trailers.get("x-amz-trailer-signature");
                if (trailerSig != null) {
                    verifyTrailerSignature(sigCtx, prevSignature, trailers, trailerSig);
                }
                return trailers;
            }

            this.prevChunkExpectedSig = providedSigHex;
            this.chunkRemaining = chunkSize;
            this.inChunkBlock = true;
            return null;
        }

        private String prevChunkExpectedSig;

        private void finishCurrentAwsChunk() throws IOException {
            if (signedChunks) {
                verifyBlockSignature(prevChunkExpectedSig);
            }
            reader.expectCrlf();
            this.inChunkBlock = false;
            this.prevChunkExpectedSig = null;
        }

        private void verifyBlockSignature(String providedSigHex) {
            String chunkHashHex = HexFormat.of().formatHex(chunkSha.digest());
            String chunkSts = "AWS4-HMAC-SHA256-PAYLOAD\n"
                    + sigCtx.amzDate() + "\n"
                    + sigCtx.credentialScope() + "\n"
                    + prevSignature + "\n"
                    + EMPTY_SHA256 + "\n"
                    + chunkHashHex;
            byte[] expectedSig = AwsSigV4Verifier.hmacSha256(
                    sigCtx.signingKey(), chunkSts.getBytes(StandardCharsets.UTF_8));
            byte[] providedSig = HexFormat.of().parseHex(providedSigHex);
            if (!MessageDigest.isEqual(expectedSig, providedSig)) {
                throw new AwsSigV4Verifier.SigV4Exception(
                        HttpStatus.FORBIDDEN,
                        "SignatureDoesNotMatch",
                        "Chunk signature does not match calculated signature.");
            }
            prevSignature = providedSigHex;
        }

        private void verifyAtEnd(Map<String, String> trailers) {
            String sha256Hex = tracker.sha256Hex();
            if (!isChunked && contentShaHeader != null && !"UNSIGNED-PAYLOAD".equals(contentShaHeader)) {
                if (!sha256Hex.equalsIgnoreCase(contentShaHeader)) {
                    throw new S3PayloadException(
                            HttpStatus.BAD_REQUEST,
                            "XAmzContentSHA256Mismatch",
                            "The provided 'x-amz-content-sha256' header does not match what was computed.");
                }
            }

            String contentMd5 = trimOrNull(request.getHeader("Content-MD5"));
            if (contentMd5 != null) {
                String actualMd5B64 = tracker.md5Base64();
                if (!MessageDigest.isEqual(
                        contentMd5.getBytes(StandardCharsets.UTF_8),
                        actualMd5B64.getBytes(StandardCharsets.UTF_8))) {
                    throw new S3PayloadException(
                            HttpStatus.BAD_REQUEST,
                            "BadDigest",
                            "The Content-MD5 you specified did not match what we received.");
                }
            }

            this.verifiedChecksums = verifyChecksums(request, trailers, tracker);
        }

        @Override
        public void close() throws IOException {
            rawIn.close();
        }
    }

    private static String extractChunkSignature(String extPart) {
        for (String param : extPart.split(";")) {
            String trimmed = param.trim();
            if (trimmed.startsWith("chunk-signature=")) {
                String hex = trimmed.substring("chunk-signature=".length()).trim().toLowerCase(Locale.ROOT);
                if (hex.length() == 64 && isAllHex(hex)) {
                    return hex;
                }
            }
        }
        throw new AwsSigV4Verifier.SigV4Exception(
                HttpStatus.FORBIDDEN, "SignatureDoesNotMatch", "Missing or malformed chunk-signature");
    }

    private static Map<String, String> readTrailers(BufferedReaderStream reader) throws IOException {
        Map<String, String> trailers = new LinkedHashMap<>();
        for (int i = 0; i < MAX_TRAILER_HEADERS; i++) {
            String line = reader.readLineCrlf(MAX_LINE_BYTES);
            if (line == null || line.isEmpty()) {
                return trailers;
            }
            int colon = line.indexOf(':');
            if (colon <= 0) {
                throw new S3PayloadException(HttpStatus.BAD_REQUEST, "InvalidArgument",
                        "Malformed aws-chunked trailer header");
            }
            String key = line.substring(0, colon).trim().toLowerCase(Locale.ROOT);
            String val = line.substring(colon + 1).trim();
            trailers.put(key, val);
        }
        throw new S3PayloadException(HttpStatus.BAD_REQUEST, "InvalidArgument",
                "Too many aws-chunked trailer headers");
    }

    private static void verifyTrailerSignature(
            AwsSigV4Verifier.SigV4Context sigCtx,
            String prevSignature,
            Map<String, String> trailers,
            String trailerSigHex) {
        if (sigCtx == null || sigCtx.signingKey() == null) {
            throw new AwsSigV4Verifier.SigV4Exception(
                    HttpStatus.FORBIDDEN, "SignatureDoesNotMatch", "Missing SigV4 context for trailer signature");
        }
        String normalizedHex = trailerSigHex.trim().toLowerCase(Locale.ROOT);
        if (normalizedHex.length() != 64 || !isAllHex(normalizedHex)) {
            throw new AwsSigV4Verifier.SigV4Exception(
                    HttpStatus.FORBIDDEN, "SignatureDoesNotMatch", "Malformed x-amz-trailer-signature");
        }
        TreeMap<String, String> sorted = new TreeMap<>();
        for (Map.Entry<String, String> e : trailers.entrySet()) {
            if (!"x-amz-trailer-signature".equals(e.getKey())) {
                sorted.put(e.getKey(), e.getValue());
            }
        }
        StringBuilder canonicalTrailers = new StringBuilder();
        for (Map.Entry<String, String> e : sorted.entrySet()) {
            canonicalTrailers.append(e.getKey()).append(':').append(e.getValue()).append('\n');
        }
        String trailerSts = "AWS4-HMAC-SHA256-TRAILER\n"
                + sigCtx.amzDate() + "\n"
                + sigCtx.credentialScope() + "\n"
                + prevSignature + "\n"
                + ChecksumUtil.sha256(canonicalTrailers.toString().getBytes(StandardCharsets.UTF_8));
        byte[] expected = AwsSigV4Verifier.hmacSha256(
                sigCtx.signingKey(), trailerSts.getBytes(StandardCharsets.UTF_8));
        byte[] provided = HexFormat.of().parseHex(normalizedHex);
        if (!MessageDigest.isEqual(expected, provided)) {
            throw new AwsSigV4Verifier.SigV4Exception(
                    HttpStatus.FORBIDDEN, "SignatureDoesNotMatch", "Trailer signature mismatch");
        }
    }

    private static Map<String, String> verifyChecksums(
            HttpServletRequest request,
            Map<String, String> trailers,
            DigestTracker tracker) {
        Map<String, String> verified = new LinkedHashMap<>();

        // Validate any checksum headers explicitly listed in x-amz-trailer were actually sent
        Enumeration<String> trailerDecls = request.getHeaders("x-amz-trailer");
        if (trailerDecls != null) {
            while (trailerDecls.hasMoreElements()) {
                String decl = trailerDecls.nextElement();
                if (decl == null) {
                    continue;
                }
                for (String token : decl.split(",")) {
                    String name = token.trim().toLowerCase(Locale.ROOT);
                    if (!name.isEmpty() && !trailers.containsKey(name)) {
                        throw new S3PayloadException(HttpStatus.BAD_REQUEST, "InvalidRequest",
                                "Missing declared trailer checksum: " + name);
                    }
                }
            }
        }

        verifyOneChecksum("x-amz-checksum-crc32", request, trailers, tracker.crc32Base64(), verified);
        verifyOneChecksum("x-amz-checksum-crc32c", request, trailers, tracker.crc32cBase64(), verified);
        verifyOneChecksum("x-amz-checksum-sha256", request, trailers, tracker.sha256Base64(), verified);
        verifyOneChecksum("x-amz-checksum-crc64nvme", request, trailers, tracker.crc64NvmeBase64(), verified);

        String requestedAlg = trimOrNull(request.getHeader("x-amz-sdk-checksum-algorithm"));
        if (requestedAlg != null) {
            String lower = requestedAlg.toLowerCase(Locale.ROOT);
            switch (lower) {
                case "crc32" -> verified.putIfAbsent("x-amz-checksum-crc32", tracker.crc32Base64());
                case "crc32c" -> verified.putIfAbsent("x-amz-checksum-crc32c", tracker.crc32cBase64());
                case "sha256" -> verified.putIfAbsent("x-amz-checksum-sha256", tracker.sha256Base64());
                case "crc64nvme" -> verified.putIfAbsent("x-amz-checksum-crc64nvme", tracker.crc64NvmeBase64());
                default -> { /* ignore unknown SDK hint when no checksum header supplied */ }
            }
        }

        return Collections.unmodifiableMap(verified);
    }

    private static void verifyOneChecksum(
            String headerName,
            HttpServletRequest request,
            Map<String, String> trailers,
            String computedBase64,
            Map<String, String> verifiedOut) {
        String expected = trailers.containsKey(headerName)
                ? trimOrNull(trailers.get(headerName))
                : trimOrNull(request.getHeader(headerName));
        if (expected == null) {
            return;
        }
        if (!MessageDigest.isEqual(
                expected.getBytes(StandardCharsets.UTF_8),
                computedBase64.getBytes(StandardCharsets.UTF_8))) {
            throw new S3PayloadException(
                    HttpStatus.BAD_REQUEST,
                    "BadDigest",
                    "The " + headerName + " value you specified did not match the calculated checksum.");
        }
        verifiedOut.put(headerName, computedBase64);
    }

    private static boolean hasAwsChunkedContentEncoding(HttpServletRequest request) {
        Enumeration<String> encodings = request.getHeaders("Content-Encoding");
        if (encodings == null) {
            return false;
        }
        while (encodings.hasMoreElements()) {
            String val = encodings.nextElement();
            if (val != null) {
                for (String token : val.split(",")) {
                    if ("aws-chunked".equalsIgnoreCase(token.trim())) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    private static String trimOrNull(String value) {
        if (value == null) {
            return null;
        }
        String t = value.trim();
        return t.isEmpty() ? null : t;
    }

    private static boolean isAllHex(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
                return false;
            }
        }
        return true;
    }

    private static MessageDigest newDigest(String algorithm) {
        try {
            return MessageDigest.getInstance(algorithm);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(algorithm + " unavailable", e);
        }
    }

    private static long[] buildCrc64Table() {
        long[] table = new long[256];
        for (int i = 0; i < 256; i++) {
            long crc = i;
            for (int j = 0; j < 8; j++) {
                if ((crc & 1L) == 1L) {
                    crc = (crc >>> 1) ^ CRC64_NVME_POLY;
                } else {
                    crc >>>= 1;
                }
            }
            table[i] = crc;
        }
        return table;
    }

    private static final class DigestTracker {
        private final MessageDigest sha256 = newDigest("SHA-256");
        private final MessageDigest md5 = newDigest("MD5");
        private final CRC32 crc32 = new CRC32();
        private final CRC32C crc32c = new CRC32C();
        private long crc64 = ~0L;
        private long totalBytes = 0L;

        private byte[] cachedSha256;
        private byte[] cachedMd5;

        void checkAndUpdateLimit(int incoming, long maxBytes) {
            if (totalBytes + incoming > maxBytes) {
                throw new UploadSpooler.PayloadTooLargeException(
                        "Upload stream exceeds maximum allowed object size of " + maxBytes + " bytes.");
            }
        }

        void update(byte[] buf, int off, int len) {
            totalBytes += len;
            sha256.update(buf, off, len);
            md5.update(buf, off, len);
            crc32.update(buf, off, len);
            crc32c.update(buf, off, len);
            for (int i = off; i < off + len; i++) {
                crc64 = (crc64 >>> 8) ^ CRC64_TABLE[(int) ((crc64 ^ buf[i]) & 0xFFL)];
            }
        }

        long totalBytes() {
            return totalBytes;
        }

        private byte[] sha256Bytes() {
            if (cachedSha256 == null) {
                cachedSha256 = sha256.digest();
            }
            return cachedSha256;
        }

        private byte[] md5Bytes() {
            if (cachedMd5 == null) {
                cachedMd5 = md5.digest();
            }
            return cachedMd5;
        }

        String sha256Hex() {
            return HexFormat.of().formatHex(sha256Bytes());
        }

        String md5Hex() {
            return HexFormat.of().formatHex(md5Bytes());
        }

        String md5Base64() {
            return Base64.getEncoder().encodeToString(md5Bytes());
        }

        String sha256Base64() {
            return Base64.getEncoder().encodeToString(sha256Bytes());
        }

        String crc32Base64() {
            return Base64.getEncoder().encodeToString(
                    ByteBuffer.allocate(4).putInt((int) crc32.getValue()).array());
        }

        String crc32cBase64() {
            return Base64.getEncoder().encodeToString(
                    ByteBuffer.allocate(4).putInt((int) crc32c.getValue()).array());
        }

        String crc64NvmeBase64() {
            return Base64.getEncoder().encodeToString(
                    ByteBuffer.allocate(8).putLong(~crc64).array());
        }
    }

    private static final class BufferedReaderStream {
        private final InputStream in;
        private final byte[] buf;
        private int pos = 0;
        private int limit = 0;

        BufferedReaderStream(InputStream in, int size) {
            this.in = in;
            this.buf = new byte[size];
        }

        private int readByte() throws IOException {
            if (pos >= limit) {
                pos = 0;
                limit = in.read(buf);
                if (limit == -1) {
                    limit = 0;
                    return -1;
                }
            }
            return buf[pos++] & 0xFF;
        }

        String readLineCrlf(int maxLineBytes) throws IOException {
            byte[] lineBuf = new byte[Math.min(256, maxLineBytes)];
            int len = 0;
            while (true) {
                int b = readByte();
                if (b == -1) {
                    return len == 0 ? null : new String(lineBuf, 0, len, StandardCharsets.US_ASCII);
                }
                if (b == '\r') {
                    int next = readByte();
                    if (next != '\n') {
                        throw new S3PayloadException(HttpStatus.BAD_REQUEST, "InvalidArgument",
                                "Expected LF after CR in aws-chunked framing");
                    }
                    return new String(lineBuf, 0, len, StandardCharsets.US_ASCII);
                }
                if (b == '\n') {
                    return new String(lineBuf, 0, len, StandardCharsets.US_ASCII);
                }
                if (len >= maxLineBytes) {
                    throw new S3PayloadException(HttpStatus.BAD_REQUEST, "InvalidArgument",
                            "aws-chunked line exceeded maximum length of " + maxLineBytes + " bytes");
                }
                if (len == lineBuf.length) {
                    byte[] grown = new byte[Math.min(maxLineBytes, lineBuf.length * 2)];
                    System.arraycopy(lineBuf, 0, grown, 0, len);
                    lineBuf = grown;
                }
                lineBuf[len++] = (byte) b;
            }
        }

        void expectCrlf() throws IOException {
            int first = readByte();
            if (first == '\r') {
                int second = readByte();
                if (second == '\n') {
                    return;
                }
            } else if (first == '\n') {
                return;
            }
            throw new S3PayloadException(HttpStatus.BAD_REQUEST, "InvalidArgument",
                    "Missing CRLF delimiter after aws-chunked block");
        }

        int readExactUpTo(byte[] dest, int destOff, int maxToRead) throws IOException {
            if (pos < limit) {
                int avail = limit - pos;
                int n = Math.min(avail, maxToRead);
                System.arraycopy(buf, pos, dest, destOff, n);
                pos += n;
                return n;
            }
            return in.read(dest, destOff, maxToRead);
        }
    }
}
