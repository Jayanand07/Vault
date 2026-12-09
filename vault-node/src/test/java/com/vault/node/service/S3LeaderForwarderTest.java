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
}
