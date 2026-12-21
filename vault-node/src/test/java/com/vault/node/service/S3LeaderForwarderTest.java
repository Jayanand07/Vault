package com.vault.node.service;

import com.sun.net.httpserver.HttpServer;
import com.vault.node.election.NodeState;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.reactive.function.client.WebClient;

import java.io.ByteArrayInputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Verifies S3LeaderForwarder rewrites /internal/s3-* requests onto vault.internal.port
 * rather than hitting public port (which InternalPortIsolationFilter rejects with 404).
 */
class S3LeaderForwarderTest {

    @Test
    void streamingForwardUsesInternalPortInsteadOfPublicPort() throws Exception {
        AtomicBoolean hitInternalPut = new AtomicBoolean(false);
        AtomicReference<String> receivedBody = new AtomicReference<>();
        AtomicReference<String> receivedCredId = new AtomicReference<>();

        HttpServer internalServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        internalServer.createContext("/internal/s3-put", ex -> {
            hitInternalPut.set(true);
            receivedCredId.set(ex.getRequestHeaders().getFirst("X-Vault-Credential-Id"));
            receivedBody.set(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] ok = "{\"status\":\"ok\"}".getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, ok.length);
            ex.getResponseBody().write(ok);
            ex.close();
        });
        internalServer.start();
        try {
            int internalPort = internalServer.getAddress().getPort();
            NodeState nodeState = mock(NodeState.class);
            when(nodeState.isLeader()).thenReturn(false);
            // Public port intentionally unreachable/wrong (9); internalPort override must route to internalServer
            when(nodeState.getLeaderAddress()).thenReturn("127.0.0.1:9");

            S3LeaderForwarder forwarder = new S3LeaderForwarder(nodeState, WebClient.builder().build());
            ReflectionTestUtils.setField(forwarder, "nodeSecret", "test-secret-0123456789");
            ReflectionTestUtils.setField(forwarder, "internalPort", internalPort);

            MockHttpServletRequest req = new MockHttpServletRequest("PUT", "/s3/bucket/obj.txt");
            req.setAttribute(com.vault.node.security.ApiKeyFilter.REQUEST_API_KEY_ID_ATTR, "s3:AKIA_TEST_CRED");
            byte[] payload = "follower-forwarded-payload".getBytes(StandardCharsets.UTF_8);

            ResponseEntity<?> resp = forwarder.forwardStreamingPut(
                    req, "bucket/obj.txt", new ByteArrayInputStream(payload), "text/plain", null);

            assertEquals(HttpStatus.OK, resp.getStatusCode());
            assertTrue(hitInternalPut.get(), "Forwarder must target vault.internal.port (" + internalPort + ")");
            assertEquals("follower-forwarded-payload", receivedBody.get());
            assertEquals("s3:AKIA_TEST_CRED", receivedCredId.get());
        } finally {
            internalServer.stop(0);
        }
    }

    @Test
    void streamingForwardAbortsWithoutCleanEofOnMidStreamVerificationFailure() throws Exception {
        AtomicBoolean serverSawCleanEof = new AtomicBoolean(false);
        AtomicBoolean serverSawIoError = new AtomicBoolean(false);
        java.util.concurrent.CountDownLatch serverFinished = new java.util.concurrent.CountDownLatch(1);

        HttpServer internalServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        internalServer.createContext("/internal/s3-put", ex -> {
            try {
                ex.getRequestBody().readAllBytes();
                serverSawCleanEof.set(true);
                ex.sendResponseHeaders(200, -1);
            } catch (java.io.IOException ioEx) {
                serverSawIoError.set(true);
            } finally {
                ex.close();
                serverFinished.countDown();
            }
        });
        internalServer.start();
        try {
            NodeState nodeState = mock(NodeState.class);
            when(nodeState.isLeader()).thenReturn(false);
            when(nodeState.getLeaderAddress()).thenReturn("127.0.0.1:" + internalServer.getAddress().getPort());

            S3LeaderForwarder forwarder = new S3LeaderForwarder(nodeState, WebClient.builder().build());
            ReflectionTestUtils.setField(forwarder, "nodeSecret", "test-secret-0123456789");
            ReflectionTestUtils.setField(forwarder, "internalPort", internalServer.getAddress().getPort());

            // Stream emits more than one chunk buffer, then throws S3PayloadException (simulating EOF BadDigest)
            java.io.InputStream failingStream = new java.io.InputStream() {
                private int reads = 0;

                @Override
                public int read() {
                    throw new S3PayloadDecoder.S3PayloadException(HttpStatus.BAD_REQUEST, "BadDigest", "checksum mismatch");
                }

                @Override
                public int read(byte[] b, int off, int len) {
                    if (reads++ == 0) {
                        java.util.Arrays.fill(b, off, off + Math.min(len, 1024), (byte) 'x');
                        return Math.min(len, 1024);
                    }
                    throw new S3PayloadDecoder.S3PayloadException(HttpStatus.BAD_REQUEST, "BadDigest", "checksum mismatch");
                }
            };

            assertThrows(S3PayloadDecoder.S3PayloadException.class, () ->
                    forwarder.forwardStreamingPut(null, "bucket/bad.txt", failingStream, "application/octet-stream", null));
            assertTrue(serverFinished.await(3, java.util.concurrent.TimeUnit.SECONDS));
            assertFalse(serverSawCleanEof.get(),
                    "Aborted stream must never deliver a terminating 0-length chunk that lets the leader commit");
            assertTrue(serverSawIoError.get(), "Leader must observe an aborted/incomplete stream");
        } finally {
            internalServer.stop(0);
        }
    }

    @Test
    void streamingMultipartPartForwardRethrowsQuotaExceededAndAppliesReadTimeout() throws Exception {
        HttpServer hungServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        java.util.concurrent.CountDownLatch releaseHung = new java.util.concurrent.CountDownLatch(1);
        hungServer.setExecutor(java.util.concurrent.Executors.newCachedThreadPool());
        hungServer.createContext("/internal/s3-multipart/part", ex -> {
            try {
                ex.getRequestBody().readAllBytes();
                releaseHung.await(5, java.util.concurrent.TimeUnit.SECONDS);
            } catch (Exception ignored) {
            } finally {
                ex.close();
            }
        });
        hungServer.start();
        try {
            NodeState nodeState = mock(NodeState.class);
            when(nodeState.isLeader()).thenReturn(false);
            when(nodeState.getLeaderAddress()).thenReturn("127.0.0.1:" + hungServer.getAddress().getPort());

            S3LeaderForwarder forwarder = new S3LeaderForwarder(nodeState, WebClient.builder().build());
            ReflectionTestUtils.setField(forwarder, "nodeSecret", "test-secret-0123456789");
            ReflectionTestUtils.setField(forwarder, "internalPort", hungServer.getAddress().getPort());
            ReflectionTestUtils.setField(forwarder, "readTimeoutMs", 200);

            java.io.InputStream quotaFailStream = new java.io.InputStream() {
                @Override
                public int read() {
                    throw new UploadSpooler.StorageQuotaExceededException("quota exceeded");
                }
            };
            assertThrows(UploadSpooler.StorageQuotaExceededException.class, () ->
                    forwarder.forwardStreamingMultipartPart("b/k", "up1", 1, quotaFailStream));

            long start = System.currentTimeMillis();
            S3MultipartService.MultipartException timeoutEx = assertThrows(
                    S3MultipartService.MultipartException.class,
                    () -> forwarder.forwardStreamingMultipartPart(
                            "b/k", "up1", 1, new ByteArrayInputStream("part".getBytes(StandardCharsets.UTF_8))));
            long elapsed = System.currentTimeMillis() - start;
            assertEquals(HttpStatus.SERVICE_UNAVAILABLE, timeoutEx.status());
            assertTrue(elapsed < 2000L, "Read timeout must abort hung leader promptly (took " + elapsed + "ms)");
        } finally {
            releaseHung.countDown();
            hungServer.stop(0);
        }
    }
}
