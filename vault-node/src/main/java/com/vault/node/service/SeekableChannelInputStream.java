package com.vault.node.service;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.util.Objects;

/**
 * {@link InputStream} backed by a {@link FileChannel} that translates {@link #skip(long)}
 * into an O(1) {@code channel.position(...)} seek instead of reading and discarding bytes.
 */
public final class SeekableChannelInputStream extends InputStream {

    private final FileChannel channel;
    private final Runnable onClose;
    private boolean closed = false;

    public SeekableChannelInputStream(FileChannel channel) {
        this(channel, null);
    }

    public SeekableChannelInputStream(FileChannel channel, Runnable onClose) {
        this.channel = Objects.requireNonNull(channel, "channel");
        this.onClose = onClose;
    }

    @Override
    public int read() throws IOException {
        ensureOpen();
        ByteBuffer one = ByteBuffer.allocate(1);
        int n = channel.read(one);
        return n <= 0 ? -1 : (one.get(0) & 0xFF);
    }

    @Override
    public int read(byte[] b, int off, int len) throws IOException {
        Objects.checkFromIndexSize(off, len, b.length);
        ensureOpen();
        if (len == 0) {
            return 0;
        }
        return channel.read(ByteBuffer.wrap(b, off, len));
    }

    @Override
    public long skip(long n) throws IOException {
        ensureOpen();
        if (n <= 0) {
            return 0L;
        }
        long pos = channel.position();
        long size = channel.size();
        if (pos >= size) {
            return 0L;
        }
        long toSkip = Math.min(n, size - pos);
        channel.position(pos + toSkip);
        return toSkip;
    }

    @Override
    public int available() throws IOException {
        ensureOpen();
        long remaining = Math.max(0L, channel.size() - channel.position());
        return (int) Math.min(Integer.MAX_VALUE, remaining);
    }

    private void ensureOpen() throws IOException {
        if (closed) {
            throw new IOException("Stream closed");
        }
    }

    @Override
    public void close() throws IOException {
        if (closed) {
            return;
        }
        closed = true;
        try {
            channel.close();
        } finally {
            if (onClose != null) {
                onClose.run();
            }
        }
    }
}
