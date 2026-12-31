package com.vault.node.security;

import com.vault.node.service.LocalStorageService;
import org.springframework.stereotype.Component;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Objects;

/**
 * Framed AES-256-GCM envelope encryption for local {@code .dat} replica and chunk files.
 * <p>
 * Binary layout ({@code VLTENC01}):
 * {@code [8B magic][1B version=1][2B kekIdLen][kekId][4B wrappedDekLen][wrappedDek][4B frameSize][8B plaintextSize]}
 * followed by {@code ceil(plaintextSize / frameSize)} frames:
 * {@code [4B ctLen][12B frameIv][ciphertext + 16B GCM tag]}.
 * Each DEK and frame binds {@code (objectId, version, chunkIndex[, frameIndex])} in GCM AAD to prevent
 * cross-object replay, reordering, truncation, or silent bit-rot.
 */
@Component
public class EnvelopeCipher {

    public static final byte[] MAGIC = "VLTENC01".getBytes(StandardCharsets.US_ASCII);
    private static final byte FORMAT_VERSION = 1;
    private static final int DEFAULT_FRAME_SIZE = 64 * 1024;
    private static final int DEK_BYTES = 32;
    private static final int IV_BYTES = 12;
    private static final int TAG_BYTES = 16;
    private static final int TAG_BITS = 128;
    private static final int MAX_KEK_ID_LEN = 128;
    private static final int MAX_WRAPPED_DEK_LEN = 4096;
    private static final SecureRandom RNG = new SecureRandom();

    private final KeyManagementProvider kmsProvider;

    public EnvelopeCipher(KeyManagementProvider kmsProvider) {
        this.kmsProvider = kmsProvider;
    }

    public boolean isEnabled() {
        return kmsProvider != null && kmsProvider.isEnabled();
    }

    public String activeKeyId() {
        return kmsProvider != null ? kmsProvider.activeKeyId() : "";
    }

    public static String readKekId(Path path) throws IOException {
        try (FileChannel ch = FileChannel.open(path, StandardOpenOption.READ)) {
            return readAndValidateHeader(ch).kekId();
        }
    }

    public static boolean isEncryptedFile(Path path) throws IOException {
        if (path == null || !Files.isRegularFile(path) || Files.size(path) < MAGIC.length) {
            return false;
        }
        try (FileChannel ch = FileChannel.open(path, StandardOpenOption.READ)) {
            ByteBuffer magic = ByteBuffer.allocate(MAGIC.length);
            int read = ch.read(magic);
            return read == MAGIC.length && Arrays.equals(magic.array(), MAGIC);
        }
    }

    private record ParsedHeader(
            String kekId,
            byte[] wrappedDek,
            int frameSize,
            long plaintextSize,
            long headerLength) {
        long fullFrameStride() {
            return 4L + IV_BYTES + frameSize + TAG_BYTES;
        }
    }

    /**
     * Encrypts {@code plaintextStream} directly into {@code outChannel} in 64 KiB AES-256-GCM frames.
     *
     * @return total plaintext byte count written
     */
    public long encryptToChannel(
            String objectId,
            long version,
            Integer chunkIndex,
            InputStream plaintextStream,
            FileChannel outChannel) throws IOException {
        return encryptToChannel(objectId, version, chunkIndex, plaintextStream, outChannel, null);
    }

    /**
     * Encrypts {@code plaintextStream} directly into {@code outChannel} in 64 KiB AES-256-GCM frames,
     * optionally using a tenant-specific {@code kekIdOverride} (falling back to {@code activeKeyId()}).
     *
     * @return total plaintext byte count written
     */
    public long encryptToChannel(
            String objectId,
            long version,
            Integer chunkIndex,
            InputStream plaintextStream,
            FileChannel outChannel,
            String kekIdOverride) throws IOException {
        if (!isEnabled()) {
            throw new IllegalStateException("EnvelopeCipher called while encryption is disabled");
        }
        String kekId = (kekIdOverride != null && !kekIdOverride.isBlank())
                ? kekIdOverride.trim()
                : kmsProvider.activeKeyId();
        byte[] kekIdBytes = kekId.getBytes(StandardCharsets.UTF_8);
        if (kekIdBytes.length == 0 || kekIdBytes.length > MAX_KEK_ID_LEN) {
            throw new IllegalStateException("Invalid KEK id length: " + kekIdBytes.length);
        }

        byte[] dek = new byte[DEK_BYTES];
        RNG.nextBytes(dek);
        byte[] dekAad = buildDekAad(objectId, version, chunkIndex, kekId);
        byte[] wrappedDek = kmsProvider.wrapDek(kekId, dek, dekAad);
        SecretKeySpec dekSpec = new SecretKeySpec(dek, "AES");

        int frameSize = DEFAULT_FRAME_SIZE;
        long headerLength = MAGIC.length + 1L + 2L + kekIdBytes.length + 4L + wrappedDek.length + 4L + 8L;
        writeHeader(outChannel, kekIdBytes, wrappedDek, frameSize, 0L);

        byte[] plainBuf = new byte[frameSize];
        long totalPlain = 0L;
        long frameIndex = 0L;

        try {
            while (true) {
                int filled = readUpTo(plaintextStream, plainBuf);
                if (filled == 0) {
                    break;
                }
                byte[] iv = new byte[IV_BYTES];
                RNG.nextBytes(iv);
                byte[] ct = encryptFrame(dekSpec, iv, plainBuf, filled,
                        buildFrameAad(objectId, version, chunkIndex, frameIndex));

                ByteBuffer frameHeader = ByteBuffer.allocate(4 + IV_BYTES);
                frameHeader.putInt(ct.length);
                frameHeader.put(iv);
                frameHeader.flip();
                writeFully(outChannel, frameHeader);
                writeFully(outChannel, ByteBuffer.wrap(ct));

                totalPlain += filled;
                frameIndex++;
            }

            // Backpatch plaintextSize in header (last 8 bytes of header)
            outChannel.position(headerLength - 8L);
            ByteBuffer sizeBuf = ByteBuffer.allocate(8);
            sizeBuf.putLong(totalPlain);
            sizeBuf.flip();
            writeFully(outChannel, sizeBuf);
            outChannel.position(outChannel.size());
            return totalPlain;
        } finally {
            Arrays.fill(dek, (byte) 0);
            Arrays.fill(plainBuf, (byte) 0);
        }
    }

    /**
     * Authenticates every GCM frame, verifies plaintext SHA-256 and size, and returns a seekable
     * decrypted stream positioned at plaintext offset 0.
     */
    public InputStream openVerifiedDecryptedStream(
            String objectId,
            long version,
            Integer chunkIndex,
            Path path,
            String expectedChecksum,
            long expectedSizeBytes) throws IOException, NoSuchAlgorithmException {
        FileChannel channel = FileChannel.open(path, StandardOpenOption.READ);
        try {
            ParsedHeader header = readAndValidateHeader(channel);
            SecretKeySpec dekSpec = unwrapDekSpec(objectId, version, chunkIndex, header);

            if (expectedSizeBytes >= 0 && header.plaintextSize() != expectedSizeBytes) {
                throw new LocalStorageService.CorruptReplicaException("CORRUPT_FILE");
            }

            String actualSha = verifyAndHashAllFrames(channel, header, dekSpec, objectId, version, chunkIndex);
            if (!actualSha.equals(expectedChecksum)) {
                throw new LocalStorageService.CorruptReplicaException("CORRUPT_FILE");
            }

            return new EncryptedFrameInputStream(channel, header, dekSpec, objectId, version, chunkIndex);
        } catch (Throwable t) {
            try {
                channel.close();
            } catch (IOException ignored) {}
            throw t;
        }
    }

    /**
     * Decrypts, authenticates all GCM frames, and computes the plaintext SHA-256 and byte length.
     */
    public LocalStorageService.DigestResult computePlaintextDigest(
            String objectId,
            long version,
            Integer chunkIndex,
            Path path) throws IOException, NoSuchAlgorithmException {
        try (FileChannel channel = FileChannel.open(path, StandardOpenOption.READ)) {
            ParsedHeader header = readAndValidateHeader(channel);
            SecretKeySpec dekSpec = unwrapDekSpec(objectId, version, chunkIndex, header);
            String sha = verifyAndHashAllFrames(channel, header, dekSpec, objectId, version, chunkIndex);
            return new LocalStorageService.DigestResult(sha, header.plaintextSize());
        }
    }

    private SecretKeySpec unwrapDekSpec(
            String objectId, long version, Integer chunkIndex, ParsedHeader header) {
        if (kmsProvider == null || !kmsProvider.isEnabled()) {
            throw new LocalStorageService.CorruptReplicaException(
                    "Encrypted replica encountered but vault.encryption.enabled=false");
        }
        try {
            byte[] dekAad = buildDekAad(objectId, version, chunkIndex, header.kekId());
            byte[] dek = kmsProvider.unwrapDek(header.kekId(), header.wrappedDek(), dekAad);
            if (dek.length != DEK_BYTES) {
                throw new LocalStorageService.CorruptReplicaException("Invalid unwrapped DEK length");
            }
            return new SecretKeySpec(dek, "AES");
        } catch (RuntimeException e) {
            throw new LocalStorageService.CorruptReplicaException(
                    "Failed unwrapping DEK for " + objectId + " v" + version + ": " + e.getMessage());
        }
    }

    private static String verifyAndHashAllFrames(
            FileChannel channel,
            ParsedHeader header,
            SecretKeySpec dekSpec,
            String objectId,
            long version,
            Integer chunkIndex) throws IOException, NoSuchAlgorithmException {
        channel.position(header.headerLength());
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        long remaining = header.plaintextSize();
        long frameIndex = 0L;
        long fileSize = channel.size();

        while (remaining > 0) {
            byte[] plain = readAndDecryptFrame(channel, fileSize, header.frameSize(), dekSpec,
                    objectId, version, chunkIndex, frameIndex);
            if (plain.length > remaining) {
                throw new LocalStorageService.CorruptReplicaException("CORRUPT_FILE");
            }
            digest.update(plain);
            remaining -= plain.length;
            frameIndex++;
        }
        if (channel.position() != fileSize) {
            // Trailing unexpected bytes appended after authenticated plaintext frames
            throw new LocalStorageService.CorruptReplicaException("CORRUPT_FILE");
        }

        StringBuilder sb = new StringBuilder(64);
        for (byte b : digest.digest()) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    private static byte[] readAndDecryptFrame(
            FileChannel channel,
            long fileSize,
            int frameSize,
            SecretKeySpec dekSpec,
            String objectId,
            long version,
            Integer chunkIndex,
            long frameIndex) throws IOException {
        ByteBuffer fh = ByteBuffer.allocate(4 + IV_BYTES);
        if (!readFully(channel, fh)) {
            throw new LocalStorageService.CorruptReplicaException("CORRUPT_FILE");
        }
        fh.flip();
        int ctLen = fh.getInt();
        if (ctLen <= TAG_BYTES || ctLen > frameSize + TAG_BYTES || channel.position() + ctLen > fileSize) {
            throw new LocalStorageService.CorruptReplicaException("CORRUPT_FILE");
        }
        byte[] iv = new byte[IV_BYTES];
        fh.get(iv);
        ByteBuffer ctBuf = ByteBuffer.allocate(ctLen);
        if (!readFully(channel, ctBuf)) {
            throw new LocalStorageService.CorruptReplicaException("CORRUPT_FILE");
        }
        return decryptFrame(dekSpec, iv, ctBuf.array(),
                buildFrameAad(objectId, version, chunkIndex, frameIndex));
    }

    private static void writeHeader(
            FileChannel channel,
            byte[] kekIdBytes,
            byte[] wrappedDek,
            int frameSize,
            long plaintextSize) throws IOException {
        ByteBuffer hdr = ByteBuffer.allocate(
                MAGIC.length + 1 + 2 + kekIdBytes.length + 4 + wrappedDek.length + 4 + 8);
        hdr.put(MAGIC);
        hdr.put(FORMAT_VERSION);
        hdr.putShort((short) kekIdBytes.length);
        hdr.put(kekIdBytes);
        hdr.putInt(wrappedDek.length);
        hdr.put(wrappedDek);
        hdr.putInt(frameSize);
        hdr.putLong(plaintextSize);
        hdr.flip();
        writeFully(channel, hdr);
    }

    private static ParsedHeader readAndValidateHeader(FileChannel channel) throws IOException {
        channel.position(0);
        ByteBuffer prefix = ByteBuffer.allocate(MAGIC.length + 1 + 2);
        if (!readFully(channel, prefix)) {
            throw new LocalStorageService.CorruptReplicaException("CORRUPT_FILE");
        }
        prefix.flip();
        byte[] magic = new byte[MAGIC.length];
        prefix.get(magic);
        if (!Arrays.equals(magic, MAGIC) || prefix.get() != FORMAT_VERSION) {
            throw new LocalStorageService.CorruptReplicaException("CORRUPT_FILE");
        }
        int kekIdLen = Short.toUnsignedInt(prefix.getShort());
        if (kekIdLen == 0 || kekIdLen > MAX_KEK_ID_LEN) {
            throw new LocalStorageService.CorruptReplicaException("CORRUPT_FILE");
        }
        ByteBuffer kekBuf = ByteBuffer.allocate(kekIdLen + 4);
        if (!readFully(channel, kekBuf)) {
            throw new LocalStorageService.CorruptReplicaException("CORRUPT_FILE");
        }
        kekBuf.flip();
        byte[] kekIdBytes = new byte[kekIdLen];
        kekBuf.get(kekIdBytes);
        int wrappedLen = kekBuf.getInt();
        if (wrappedLen <= 0 || wrappedLen > MAX_WRAPPED_DEK_LEN) {
            throw new LocalStorageService.CorruptReplicaException("CORRUPT_FILE");
        }
        ByteBuffer rest = ByteBuffer.allocate(wrappedLen + 4 + 8);
        if (!readFully(channel, rest)) {
            throw new LocalStorageService.CorruptReplicaException("CORRUPT_FILE");
        }
        rest.flip();
        byte[] wrappedDek = new byte[wrappedLen];
        rest.get(wrappedDek);
        int frameSize = rest.getInt();
        long plaintextSize = rest.getLong();
        if (frameSize <= 0 || frameSize > 16 * 1024 * 1024 || plaintextSize < 0) {
            throw new LocalStorageService.CorruptReplicaException("CORRUPT_FILE");
        }
        long headerLength = MAGIC.length + 1L + 2L + kekIdLen + 4L + wrappedLen + 4L + 8L;
        return new ParsedHeader(
                new String(kekIdBytes, StandardCharsets.UTF_8),
                wrappedDek,
                frameSize,
                plaintextSize,
                headerLength);
    }

    private static byte[] encryptFrame(
            SecretKeySpec dek, byte[] iv, byte[] plain, int plainLen, byte[] aad) {
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, dek, new GCMParameterSpec(TAG_BITS, iv));
            cipher.updateAAD(aad);
            return cipher.doFinal(plain, 0, plainLen);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed encrypting storage frame", e);
        }
    }

    private static byte[] decryptFrame(
            SecretKeySpec dek, byte[] iv, byte[] ct, byte[] aad) {
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, dek, new GCMParameterSpec(TAG_BITS, iv));
            cipher.updateAAD(aad);
            return cipher.doFinal(ct);
        } catch (GeneralSecurityException e) {
            throw new LocalStorageService.CorruptReplicaException("CORRUPT_FILE");
        }
    }

    private static byte[] buildDekAad(String objectId, long version, Integer chunkIndex, String kekId) {
        String c = chunkIndex == null ? "full" : String.valueOf(chunkIndex);
        return ("VLTENC01-DEK|" + objectId + "|" + version + "|" + c + "|" + kekId).getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] buildFrameAad(String objectId, long version, Integer chunkIndex, long frameIndex) {
        String c = chunkIndex == null ? "full" : String.valueOf(chunkIndex);
        return ("VLTENC01-FRM|" + objectId + "|" + version + "|" + c + "|" + frameIndex).getBytes(StandardCharsets.UTF_8);
    }

    private static int readUpTo(InputStream in, byte[] buf) throws IOException {
        int off = 0;
        while (off < buf.length) {
            int n = in.read(buf, off, buf.length - off);
            if (n == -1) break;
            off += n;
        }
        return off;
    }

    private static boolean readFully(FileChannel channel, ByteBuffer buf) throws IOException {
        while (buf.hasRemaining()) {
            int n = channel.read(buf);
            if (n == -1) return false;
        }
        return true;
    }

    private static void writeFully(FileChannel channel, ByteBuffer buf) throws IOException {
        while (buf.hasRemaining()) {
            channel.write(buf);
        }
    }

    /**
     * Seekable decrypted {@link InputStream} supporting O(1) {@code skip(long)} straight to the
     * target 64 KiB AES-256-GCM frame via {@code FileChannel.position(...)}.
     */
    private static final class EncryptedFrameInputStream extends InputStream {
        private final FileChannel channel;
        private final ParsedHeader header;
        private final SecretKeySpec dekSpec;
        private final String objectId;
        private final long version;
        private final Integer chunkIndex;
        private final long fileSize;

        private long plaintextPos = 0L;
        private long loadedFrameIndex = -1L;
        private byte[] currentFramePlain = null;
        private int currentFrameOffset = 0;
        private boolean closed = false;

        EncryptedFrameInputStream(
                FileChannel channel,
                ParsedHeader header,
                SecretKeySpec dekSpec,
                String objectId,
                long version,
                Integer chunkIndex) throws IOException {
            this.channel = channel;
            this.header = header;
            this.dekSpec = dekSpec;
            this.objectId = objectId;
            this.version = version;
            this.chunkIndex = chunkIndex;
            this.fileSize = channel.size();
        }

        @Override
        public int read() throws IOException {
            byte[] one = new byte[1];
            int n = read(one, 0, 1);
            return n == -1 ? -1 : (one[0] & 0xFF);
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            Objects.checkFromIndexSize(off, len, b.length);
            if (closed) throw new IOException("Stream closed");
            if (len == 0) return 0;
            if (plaintextPos >= header.plaintextSize()) return -1;

            long targetFrame = plaintextPos / header.frameSize();
            int offsetInFrame = (int) (plaintextPos % header.frameSize());
            if (loadedFrameIndex != targetFrame || currentFramePlain == null) {
                channel.position(header.headerLength() + targetFrame * header.fullFrameStride());
                currentFramePlain = readAndDecryptFrame(
                        channel, fileSize, header.frameSize(), dekSpec,
                        objectId, version, chunkIndex, targetFrame);
                loadedFrameIndex = targetFrame;
                currentFrameOffset = offsetInFrame;
            }
            int avail = currentFramePlain.length - currentFrameOffset;
            if (avail <= 0) {
                return -1;
            }
            int copy = Math.min(len, avail);
            System.arraycopy(currentFramePlain, currentFrameOffset, b, off, copy);
            currentFrameOffset += copy;
            plaintextPos += copy;
            return copy;
        }

        @Override
        public long skip(long n) throws IOException {
            if (closed) throw new IOException("Stream closed");
            if (n <= 0 || plaintextPos >= header.plaintextSize()) return 0L;
            long toSkip = Math.min(n, header.plaintextSize() - plaintextPos);
            plaintextPos += toSkip;
            long newFrame = plaintextPos / header.frameSize();
            if (newFrame == loadedFrameIndex && currentFramePlain != null) {
                currentFrameOffset = (int) (plaintextPos % header.frameSize());
            } else {
                loadedFrameIndex = -1L;
                currentFramePlain = null;
                currentFrameOffset = 0;
            }
            return toSkip;
        }

        @Override
        public void close() throws IOException {
            if (closed) return;
            closed = true;
            currentFramePlain = null;
            channel.close();
        }
    }
}
