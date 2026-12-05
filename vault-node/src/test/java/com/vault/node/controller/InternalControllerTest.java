package com.vault.node.controller;

import com.vault.common.model.ObjectStatus;
import com.vault.common.util.ChecksumUtil;
import com.vault.node.election.ElectionService;
import com.vault.node.election.NodeState;
import com.vault.node.model.ObjectMeta;
import com.vault.node.model.ObjectMetaId;
import com.vault.node.repository.ObjectMetaRepository;
import com.vault.node.repository.ReplicaRepository;
import com.vault.node.security.ObjectIdValidator;
import com.vault.node.service.LocalStorageService;
import com.vault.node.service.NodeRegistryService;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class InternalControllerTest {

    @Mock
    private LocalStorageService localStorageService;
    
    @Mock
    private ReplicaRepository replicaRepository;

    @Mock
    private ObjectMetaRepository objectMetaRepository;

    @Mock
    private NodeRegistryService nodeRegistryService;
    
    @Mock
    private ElectionService electionService;
    
    @Mock
    private NodeState nodeState;

    @Mock
    private ObjectIdValidator objectIdValidator;
    
    @Mock
    private HttpServletRequest request;

    @InjectMocks
    private InternalController controller;

    private static final String RUNTIME_NODE_CRED = UUID.randomUUID().toString();

    @BeforeEach
    void setUp() {
        ReflectionTestUtils.setField(controller, "nodeSecret", RUNTIME_NODE_CRED);
    }

    @Test
    void testReplicateComputesCorrectChecksum() throws Exception {
        byte[] data = "test stream data".getBytes();
        String expectedChecksum = ChecksumUtil.sha256(data);
        
        when(nodeState.getCurrentTerm()).thenReturn(1L);
        lenient().when(objectMetaRepository.findById(new ObjectMetaId("obj-1", 1L)))
                .thenReturn(Optional.of(meta("obj-1", 1L, expectedChecksum, 1L, ObjectStatus.PENDING)));
        
        ServletInputStream servletInputStream = new ServletInputStream() {
            private final ByteArrayInputStream bais = new ByteArrayInputStream(data);
            
            @Override
            public boolean isFinished() { return bais.available() == 0; }
            @Override
            public boolean isReady() { return true; }
            @Override
            public void setReadListener(ReadListener readListener) {}
            @Override
            public int read() throws IOException { return bais.read(); }
            @Override
            public int read(byte[] b, int off, int len) throws IOException { return bais.read(b, off, len); }
        };
        
        when(request.getInputStream()).thenReturn(servletInputStream);
        when(nodeRegistryService.getSelfNodeId()).thenReturn(java.util.UUID.randomUUID());

        ResponseEntity<?> response = controller.replicate(
                RUNTIME_NODE_CRED, expectedChecksum, 1L, 1L, "obj-1", request);
                
        assertEquals(HttpStatus.OK, response.getStatusCode());
        
        // If checksum was wrong, it would return HttpStatus.BAD_REQUEST
        verify(localStorageService, times(1)).store(eq("obj-1"), eq(1L), any());
        verify(replicaRepository, times(1)).save(any());
    }

    @Test
    void testReplicateRejectsMismatchedChecksum() throws Exception {
        byte[] data = "test stream data".getBytes();
        String mismatchedChecksum = "wronghash123";
        
        when(nodeState.getCurrentTerm()).thenReturn(1L);
        lenient().when(objectMetaRepository.findById(new ObjectMetaId("obj-2", 1L)))
                .thenReturn(Optional.of(meta("obj-2", 1L, mismatchedChecksum, 1L, ObjectStatus.PENDING)));
        
        ServletInputStream servletInputStream = new ServletInputStream() {
            private final ByteArrayInputStream bais = new ByteArrayInputStream(data);
            
            @Override
            public boolean isFinished() { return bais.available() == 0; }
            @Override
            public boolean isReady() { return true; }
            @Override
            public void setReadListener(ReadListener readListener) {}
            @Override
            public int read() throws IOException { return bais.read(); }
            @Override
            public int read(byte[] b, int off, int len) throws IOException { return bais.read(b, off, len); }
        };
        
        when(request.getInputStream()).thenReturn(servletInputStream);
        
        // nodeRegistryService.getSelfNodeId() is only called on SUCCESS path in InternalController
        // so we don't need to mock it here, because it will return early.

        ResponseEntity<?> response = controller.replicate(
                RUNTIME_NODE_CRED, mismatchedChecksum, 1L, 1L, "obj-2", request);
                
        assertEquals(HttpStatus.BAD_REQUEST, response.getStatusCode());
        
        // Verify we didn't save anything
        verify(localStorageService, never()).store(anyString(), anyLong(), any());
        verify(replicaRepository, never()).save(any());
    }

    @Test
    void testReplicateRejectsMissingMetadataRow() throws Exception {
        byte[] data = "orphan payload".getBytes();
        String checksum = ChecksumUtil.sha256(data);

        when(nodeState.getCurrentTerm()).thenReturn(1L);
        lenient().when(objectMetaRepository.findById(new ObjectMetaId("obj-missing", 1L))).thenReturn(Optional.empty());
        lenient().when(request.getInputStream()).thenReturn(streamOf(data));
        lenient().when(nodeRegistryService.getSelfNodeId()).thenReturn(UUID.randomUUID());

        ResponseEntity<?> response = controller.replicate(
                RUNTIME_NODE_CRED, checksum, 1L, 1L, "obj-missing", request);

        assertEquals(HttpStatus.CONFLICT, response.getStatusCode());
        verify(localStorageService, never()).store(anyString(), anyLong(), any());
        verify(replicaRepository, never()).save(any());
    }

    @Test
    void testReplicateRejectsNonPendingMetadataRow() throws Exception {
        byte[] data = "already committed payload".getBytes();
        String checksum = ChecksumUtil.sha256(data);

        when(nodeState.getCurrentTerm()).thenReturn(1L);
        lenient().when(objectMetaRepository.findById(new ObjectMetaId("obj-active", 1L)))
                .thenReturn(Optional.of(meta("obj-active", 1L, checksum, 1L, ObjectStatus.ACTIVE)));
        lenient().when(request.getInputStream()).thenReturn(streamOf(data));
        lenient().when(nodeRegistryService.getSelfNodeId()).thenReturn(UUID.randomUUID());

        ResponseEntity<?> response = controller.replicate(
                RUNTIME_NODE_CRED, checksum, 1L, 1L, "obj-active", request);

        assertEquals(HttpStatus.CONFLICT, response.getStatusCode());
        verify(localStorageService, never()).store(anyString(), anyLong(), any());
        verify(replicaRepository, never()).save(any());
    }

    @Test
    void testReplicateRejectsMetadataChecksumMismatch() throws Exception {
        byte[] data = "payload".getBytes();
        String headerChecksum = ChecksumUtil.sha256(data);
        String dbChecksum = ChecksumUtil.sha256("different".getBytes());

        when(nodeState.getCurrentTerm()).thenReturn(1L);
        lenient().when(objectMetaRepository.findById(new ObjectMetaId("obj-chk", 1L)))
                .thenReturn(Optional.of(meta("obj-chk", 1L, dbChecksum, 1L, ObjectStatus.PENDING)));
        lenient().when(request.getInputStream()).thenReturn(streamOf(data));
        lenient().when(nodeRegistryService.getSelfNodeId()).thenReturn(UUID.randomUUID());

        ResponseEntity<?> response = controller.replicate(
                RUNTIME_NODE_CRED, headerChecksum, 1L, 1L, "obj-chk", request);

        assertEquals(HttpStatus.CONFLICT, response.getStatusCode());
        verify(localStorageService, never()).store(anyString(), anyLong(), any());
        verify(replicaRepository, never()).save(any());
    }

    @Test
    void testReplicateRejectsMetadataTermMismatch() throws Exception {
        byte[] data = "payload".getBytes();
        String checksum = ChecksumUtil.sha256(data);

        when(nodeState.getCurrentTerm()).thenReturn(2L);
        lenient().when(objectMetaRepository.findById(new ObjectMetaId("obj-term", 1L)))
                .thenReturn(Optional.of(meta("obj-term", 1L, checksum, 1L, ObjectStatus.PENDING)));
        lenient().when(request.getInputStream()).thenReturn(streamOf(data));
        lenient().when(nodeRegistryService.getSelfNodeId()).thenReturn(UUID.randomUUID());

        ResponseEntity<?> response = controller.replicate(
                RUNTIME_NODE_CRED, checksum, 1L, 2L, "obj-term", request);

        assertEquals(HttpStatus.CONFLICT, response.getStatusCode());
        verify(localStorageService, never()).store(anyString(), anyLong(), any());
        verify(replicaRepository, never()).save(any());
    }

    @Test
    void testRepairPushAcceptsActiveObjectMatchingChecksumAndCallsReplaceCorrupt() throws Exception {
        byte[] data = "active rebalance payload".getBytes();
        String checksum = ChecksumUtil.sha256(data);

        when(nodeState.getCurrentTerm()).thenReturn(3L);
        lenient().when(objectMetaRepository.findById(new ObjectMetaId("obj-rebalance", 1L)))
                .thenReturn(Optional.of(meta("obj-rebalance", 1L, checksum, 1L, ObjectStatus.ACTIVE)));
        when(request.getInputStream()).thenReturn(streamOf(data));
        when(nodeRegistryService.getSelfNodeId()).thenReturn(UUID.randomUUID());

        ResponseEntity<?> response = controller.repairPush(
                RUNTIME_NODE_CRED, checksum, 1L, 3L, "obj-rebalance", request);

        assertEquals(HttpStatus.OK, response.getStatusCode());
        verify(localStorageService, times(1))
                .replaceCorrupt(eq("obj-rebalance"), eq(1L), eq(checksum), any());
        verify(localStorageService, never()).store(anyString(), anyLong(), any());
        verify(replicaRepository, times(1)).save(any());
    }

    @Test
    void testRepairPushRejectsNonActiveObjectStatus() throws Exception {
        byte[] data = "not active".getBytes();
        String checksum = ChecksumUtil.sha256(data);

        when(nodeState.getCurrentTerm()).thenReturn(2L);
        lenient().when(objectMetaRepository.findById(new ObjectMetaId("obj-pending", 1L)))
                .thenReturn(Optional.of(meta("obj-pending", 1L, checksum, 2L, ObjectStatus.PENDING)));
        lenient().when(objectMetaRepository.findById(new ObjectMetaId("obj-tomb", 1L)))
                .thenReturn(Optional.of(meta("obj-tomb", 1L, checksum, 2L, ObjectStatus.TOMBSTONED)));
        lenient().when(request.getInputStream()).thenReturn(streamOf(data));

        ResponseEntity<?> pendingResp = controller.repairPush(
                RUNTIME_NODE_CRED, checksum, 1L, 2L, "obj-pending", request);
        ResponseEntity<?> tombResp = controller.repairPush(
                RUNTIME_NODE_CRED, checksum, 1L, 2L, "obj-tomb", request);

        assertEquals(HttpStatus.CONFLICT, pendingResp.getStatusCode());
        assertEquals(HttpStatus.CONFLICT, tombResp.getStatusCode());
        verify(localStorageService, never()).replaceCorrupt(anyString(), anyLong(), anyString(), any());
        verify(replicaRepository, never()).save(any());
    }

    @Test
    void testRepairPushRejectsMetadataChecksumMismatch() throws Exception {
        byte[] data = "payload".getBytes();
        String headerChecksum = ChecksumUtil.sha256(data);
        String dbChecksum = ChecksumUtil.sha256("different".getBytes());

        when(nodeState.getCurrentTerm()).thenReturn(2L);
        lenient().when(objectMetaRepository.findById(new ObjectMetaId("obj-bad-chk", 1L)))
                .thenReturn(Optional.of(meta("obj-bad-chk", 1L, dbChecksum, 1L, ObjectStatus.ACTIVE)));
        lenient().when(request.getInputStream()).thenReturn(streamOf(data));

        ResponseEntity<?> response = controller.repairPush(
                RUNTIME_NODE_CRED, headerChecksum, 1L, 2L, "obj-bad-chk", request);

        assertEquals(HttpStatus.CONFLICT, response.getStatusCode());
        verify(localStorageService, never()).replaceCorrupt(anyString(), anyLong(), anyString(), any());
        verify(replicaRepository, never()).save(any());
    }

    @Test
    void testRepairPushRejectsStaleTermAndUnauthorized() throws Exception {
        byte[] data = "payload".getBytes();
        String checksum = ChecksumUtil.sha256(data);

        ResponseEntity<?> unauthorized = controller.repairPush(
                "wrong-secret", checksum, 1L, 2L, "obj-1", request);
        assertEquals(HttpStatus.UNAUTHORIZED, unauthorized.getStatusCode());

        when(nodeState.getCurrentTerm()).thenReturn(5L);
        ResponseEntity<?> stale = controller.repairPush(
                RUNTIME_NODE_CRED, checksum, 1L, 4L, "obj-1", request);
        assertEquals(HttpStatus.CONFLICT, stale.getStatusCode());
        verify(localStorageService, never()).replaceCorrupt(anyString(), anyLong(), anyString(), any());
    }

    @Test
    void testInternalAuthAcceptsCurrentAndPreviousSecretsAndRejectsOthers() {
        String previousSecret = UUID.randomUUID().toString();
        ReflectionTestUtils.setField(controller, "previousNodeSecretsString", previousSecret + ",second-prev-secret");

        ResponseEntity<?> currentOk = controller.receiveHeartbeat(1L, UUID.randomUUID(), RUNTIME_NODE_CRED);
        assertEquals(HttpStatus.OK, currentOk.getStatusCode());

        ResponseEntity<?> prevOk = controller.receiveHeartbeat(1L, UUID.randomUUID(), previousSecret);
        assertEquals(HttpStatus.OK, prevOk.getStatusCode(),
                "Previous node secret must be accepted during zero-downtime secret rotation");

        ResponseEntity<?> secondPrevOk = controller.receiveHeartbeat(1L, UUID.randomUUID(), "second-prev-secret");
        assertEquals(HttpStatus.OK, secondPrevOk.getStatusCode());

        ResponseEntity<?> wrongResp = controller.receiveHeartbeat(1L, UUID.randomUUID(), "unknown-secret");
        assertEquals(HttpStatus.UNAUTHORIZED, wrongResp.getStatusCode());

        ResponseEntity<?> blankResp = controller.receiveHeartbeat(1L, UUID.randomUUID(), "");
        assertEquals(HttpStatus.UNAUTHORIZED, blankResp.getStatusCode());
    }

    private static ObjectMeta meta(String objectId, long version, String checksum, long term, ObjectStatus status) {
        ObjectMeta meta = new ObjectMeta();
        meta.setObjectId(objectId);
        meta.setVersion(version);
        meta.setSizeBytes(10L);
        meta.setChecksumSha256(checksum);
        meta.setTerm(term);
        meta.setStatus(status);
        return meta;
    }

    private static ServletInputStream streamOf(byte[] data) {
        return new ServletInputStream() {
            private final ByteArrayInputStream bais = new ByteArrayInputStream(data);
            @Override public boolean isFinished() { return bais.available() == 0; }
            @Override public boolean isReady() { return true; }
            @Override public void setReadListener(ReadListener readListener) {}
            @Override public int read() { return bais.read(); }
            @Override public int read(byte[] b, int off, int len) { return bais.read(b, off, len); }
        };
    }
}
