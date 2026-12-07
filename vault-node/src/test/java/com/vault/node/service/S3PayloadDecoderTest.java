package com.vault.node.service;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.io.SequenceInputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.zip.CRC32;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests verifying bounded-memory aws-chunked streaming into UploadSpooler
 * and trailer checksum validation (CRC32, CRC32C, SHA256).
 */
class S3PayloadDecoderTest {

    @Test
    void decodesMultiMegabyteAwsChunkedStreamWithBoundedMemoryAndValidatesTrailer() throws Exception {
        // Stream 10 MiB across 160 chunks without holding 10 MiB in a single request buffer
        long maxBytes = 12L * 1024 * 1024;
        S3PayloadDecoder decoder = new S3PayloadDecoder(new UploadSpooler(maxBytes));

        byte[] chunkData = new byte[64 * 1024];
        for (int i = 0; i < chunkData.length; i++) {
            chunkData[i] = (byte) ('A' + (i % 26));
        }
        int numChunks = 160; // 10 MiB total

        CRC32 crc32 = new CRC32();
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        List<InputStream> parts = new ArrayList<>();
        byte[] chunkHeader = (Integer.toHexString(chunkData.length) + "\r\n").getBytes(StandardCharsets.US_ASCII);
        byte[] crlf = "\r\n".getBytes(StandardCharsets.US_ASCII);
        for (int i = 0; i < numChunks; i++) {
            parts.add(new ByteArrayInputStream(chunkHeader));
            parts.add(new ByteArrayInputStream(chunkData));
            parts.add(new ByteArrayInputStream(crlf));
            crc32.update(chunkData);
            sha256.update(chunkData);
        }
        String crc32B64 = Base64.getEncoder().encodeToString(
                ByteBuffer.allocate(4).putInt((int) crc32.getValue()).array());
        String sha256B64 = Base64.getEncoder().encodeToString(sha256.digest());
        String endBlock = "0\r\n"
                + "x-amz-checksum-crc32:" + crc32B64 + "\r\n"
                + "x-amz-checksum-sha256:" + sha256B64 + "\r\n\r\n";
        parts.add(new ByteArrayInputStream(endBlock.getBytes(StandardCharsets.US_ASCII)));

        MockHttpServletRequest req = new MockHttpServletRequest("PUT", "/s3/b/large.bin") {
            private final SequenceInputStream seq = new SequenceInputStream(Collections.enumeration(parts));

            @Override
            public jakarta.servlet.ServletInputStream getInputStream() {
                return new jakarta.servlet.ServletInputStream() {
                    @Override public boolean isFinished() { return false; }
                    @Override public boolean isReady() { return true; }
                    @Override public void setReadListener(jakarta.servlet.ReadListener readListener) {}
                    @Override public int read() throws java.io.IOException { return seq.read(); }
                    @Override public int read(byte[] b, int off, int len) throws java.io.IOException { return seq.read(b, off, len); }
                };
            }
        };
        req.addHeader("Content-Encoding", "aws-chunked");
        req.addHeader("x-amz-content-sha256", "STREAMING-UNSIGNED-PAYLOAD-TRAILER");
        req.addHeader("x-amz-trailer", "x-amz-checksum-crc32, x-amz-checksum-sha256");

        S3PayloadDecoder.SpooledS3Payload result = decoder.spoolAndVerify(req, "vault-test-chunked-");
        try {
            assertEquals(10L * 1024 * 1024, result.decodedSize());
            assertEquals(10L * 1024 * 1024, Files.size(result.file()));
            assertEquals(crc32B64, result.verifiedChecksums().get("x-amz-checksum-crc32"));
            assertEquals(sha256B64, result.verifiedChecksums().get("x-amz-checksum-sha256"));
        } finally {
            Files.deleteIfExists(result.file());
        }
    }

    @Test
    void abortsChunkedUploadImmediatelyWhenDecodedBytesExceedMaxObjectSize() {
        S3PayloadDecoder decoder = new S3PayloadDecoder(new UploadSpooler(1024));
        byte[] payload = ("200\r\n" + "a".repeat(512) + "\r\n201\r\n" + "b".repeat(513) + "\r\n0\r\n\r\n")
                .getBytes(StandardCharsets.US_ASCII);

        MockHttpServletRequest req = new MockHttpServletRequest("PUT", "/s3/b/too-big.bin");
        req.addHeader("Content-Encoding", "aws-chunked");
        req.setContent(payload);

        assertThrows(UploadSpooler.PayloadTooLargeException.class,
                () -> decoder.spoolAndVerify(req, "vault-test-too-big-"));
    }
}
