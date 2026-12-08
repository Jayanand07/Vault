package com.vault.node.service;

import com.vault.node.model.ObjectChunk;

import java.io.IOException;
import java.io.InputStream;
import java.util.List;
import java.util.Objects;

/**
 * Sequential {@link InputStream} over an ordered list of verified chunk slices covering a full
 * read or byte range. Holds at most ONE chunk stream (local channel or peer-fallback temp file)
 * open at any time and skips/caps reads directly across chunk boundaries.
 */
public final class ChunkedObjectInputStream extends InputStream {

    public record ChunkSlice(ObjectChunk chunk, long skipBytes, long bytesToRead) {}

    @FunctionalInterface
    public interface ChunkStreamOpener {
        InputStream openVerifiedChunk(ObjectChunk chunk) throws Exception;
    }

    private final List<ChunkSlice> slices;
    private final ChunkStreamOpener opener;

    private int sliceIndex = 0;
    private InputStream currentStream;
    private long remainingInCurrentSlice = 0L;
    private boolean closed = false;

    public ChunkedObjectInputStream(
            List<ChunkSlice> slices,
            ChunkStreamOpener opener,
            InputStream preOpenedFirstStream) throws IOException {
        this.slices = Objects.requireNonNull(slices, "slices");
        this.opener = Objects.requireNonNull(opener, "opener");
        if (!slices.isEmpty() && preOpenedFirstStream != null) {
            ChunkSlice first = slices.get(0);
            prepareOpenedSlice(first, preOpenedFirstStream);
        }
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
        if (closed) {
            throw new IOException("Stream closed");
        }
        if (len == 0) {
            return 0;
        }
        while (true) {
            if (currentStream == null || remainingInCurrentSlice <= 0) {
                closeCurrentStream();
                if (sliceIndex >= slices.size()) {
                    return -1;
                }
                ChunkSlice slice = slices.get(sliceIndex);
                InputStream opened;
                try {
                    opened = opener.openVerifiedChunk(slice.chunk());
                } catch (RuntimeException re) {
                    throw re;
                } catch (IOException io) {
                    throw io;
                } catch (Exception e) {
                    throw new IOException("Failed opening chunk " + slice.chunk().getChunkIndex(), e);
                }
                prepareOpenedSlice(slice, opened);
            }

            int maxRead = (int) Math.min(len, remainingInCurrentSlice);
            int n = currentStream.read(b, off, maxRead);
            if (n == -1) {
                throw new IOException("Unexpected EOF inside verified chunk " + slices.get(sliceIndex - 1).chunk().getChunkIndex());
            }
            remainingInCurrentSlice -= n;
            return n;
        }
    }

    private void prepareOpenedSlice(ChunkSlice slice, InputStream opened) throws IOException {
        try {
            if (slice.skipBytes() > 0) {
                opened.skipNBytes(slice.skipBytes());
            }
            this.currentStream = opened;
            this.remainingInCurrentSlice = slice.bytesToRead();
            this.sliceIndex++;
        } catch (Throwable t) {
            try {
                opened.close();
            } catch (IOException ignored) {}
            throw t;
        }
    }

    private void closeCurrentStream() throws IOException {
        if (currentStream != null) {
            try {
                currentStream.close();
            } finally {
                currentStream = null;
                remainingInCurrentSlice = 0L;
            }
        }
    }

    @Override
    public void close() throws IOException {
        closed = true;
        closeCurrentStream();
    }
}
