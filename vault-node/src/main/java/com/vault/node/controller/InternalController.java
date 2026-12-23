package com.vault.node.controller;

import com.vault.common.model.ObjectStatus;
import com.vault.common.model.ReplicaStatus;
import com.vault.common.util.ChecksumUtil;
import com.vault.node.election.ElectionService;
import com.vault.node.model.ObjectChunk;
import com.vault.node.model.ObjectChunkId;
import com.vault.node.model.ObjectChunkReplica;
import com.vault.node.model.ObjectChunkReplicaId;
import com.vault.node.model.ObjectMeta;
import com.vault.node.model.ObjectMetaId;
import com.vault.node.model.Replica;
import com.vault.node.model.ReplicaId;
import com.vault.node.repository.ObjectChunkReplicaRepository;
import com.vault.node.repository.ObjectChunkRepository;
import com.vault.node.repository.ObjectMetaRepository;
import com.vault.node.repository.ReplicaRepository;
import com.vault.node.security.ObjectIdValidator;
import com.vault.node.service.LocalStorageService;
import com.vault.node.service.NodeRegistryService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.InputStreamResource;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import jakarta.servlet.http.HttpServletRequest;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping("/internal")
@Slf4j
public class InternalController {

    private final LocalStorageService localStorageService;
    private final ReplicaRepository replicaRepository;
    private final ObjectMetaRepository objectMetaRepository;
    private final NodeRegistryService nodeRegistryService;
    private final ElectionService electionService;
    private final com.vault.node.election.NodeState nodeState;
    private final ObjectIdValidator objectIdValidator;
    private final ObjectChunkRepository objectChunkRepository;
    private final ObjectChunkReplicaRepository objectChunkReplicaRepository;

    @Value("${vault.cluster.node-secret}")
    private String nodeSecret;

    @Value("${vault.cluster.previous-node-secrets:}")
    private String previousNodeSecretsString = "";

    @Value("${vault.storage.max-object-size-bytes:5368709120}")
    private long maxObjectSizeBytes = 5368709120L;

    @Value("${vault.storage.min-free-disk-bytes:268435456}")
    private long minFreeDiskBytes = 268435456L;

    @Value("${vault.node.data-dir:/tmp/vault-data}")
    private String dataDirStr = "/tmp/vault-data";

    public InternalController(
            LocalStorageService localStorageService,
            ReplicaRepository replicaRepository,
            ObjectMetaRepository objectMetaRepository,
            NodeRegistryService nodeRegistryService,
            ElectionService electionService,
            com.vault.node.election.NodeState nodeState,
            ObjectIdValidator objectIdValidator) {
        this.localStorageService = localStorageService;
        this.replicaRepository = replicaRepository;
        this.objectMetaRepository = objectMetaRepository;
        this.nodeRegistryService = nodeRegistryService;
        this.electionService = electionService;
        this.nodeState = nodeState;
        this.objectIdValidator = objectIdValidator;
        this.objectChunkRepository = null;
        this.objectChunkReplicaRepository = null;
    }

    public InternalController(
            LocalStorageService localStorageService,
            ReplicaRepository replicaRepository,
            ObjectMetaRepository objectMetaRepository,
            NodeRegistryService nodeRegistryService,
            ElectionService electionService,
            com.vault.node.election.NodeState nodeState,
            ObjectIdValidator objectIdValidator,
            ObjectChunkRepository objectChunkRepository,
            ObjectChunkReplicaRepository objectChunkReplicaRepository) {
        this.localStorageService = localStorageService;
        this.replicaRepository = replicaRepository;
        this.objectMetaRepository = objectMetaRepository;
        this.nodeRegistryService = nodeRegistryService;
        this.electionService = electionService;
        this.nodeState = nodeState;
        this.objectIdValidator = objectIdValidator;
        this.objectChunkRepository = objectChunkRepository;
        this.objectChunkReplicaRepository = objectChunkReplicaRepository;
    }

    @Autowired
    public InternalController(
            LocalStorageService localStorageService,
            ReplicaRepository replicaRepository,
            ObjectMetaRepository objectMetaRepository,
            NodeRegistryService nodeRegistryService,
            ElectionService electionService,
            com.vault.node.election.NodeState nodeState,
            ObjectIdValidator objectIdValidator,
            ObjectProvider<ObjectChunkRepository> objectChunkRepositoryProvider,
            ObjectProvider<ObjectChunkReplicaRepository> objectChunkReplicaRepositoryProvider) {
        this.localStorageService = localStorageService;
        this.replicaRepository = replicaRepository;
        this.objectMetaRepository = objectMetaRepository;
        this.nodeRegistryService = nodeRegistryService;
        this.electionService = electionService;
        this.nodeState = nodeState;
        this.objectIdValidator = objectIdValidator;
        this.objectChunkRepository = objectChunkRepositoryProvider != null
                ? objectChunkRepositoryProvider.getIfAvailable() : null;
        this.objectChunkReplicaRepository = objectChunkReplicaRepositoryProvider != null
                ? objectChunkReplicaRepositoryProvider.getIfAvailable() : null;
    }

    private boolean isAuthorized(String secret) {
        if (secret == null || secret.isEmpty()) return false;
        byte[] incomingBytes = secret.getBytes(StandardCharsets.UTF_8);
        if (nodeSecret != null && !nodeSecret.isEmpty() && MessageDigest.isEqual(
                nodeSecret.getBytes(StandardCharsets.UTF_8),
                incomingBytes)) {
            return true;
        }
        if (previousNodeSecretsString != null && !previousNodeSecretsString.isBlank()) {
            for (String candidate : previousNodeSecretsString.split(",")) {
                String trimmed = candidate.trim();
                if (!trimmed.isEmpty() && MessageDigest.isEqual(
                        trimmed.getBytes(StandardCharsets.UTF_8),
                        incomingBytes)) {
                    return true;
                }
            }
        }
        return false;
    }

    @PostMapping("/heartbeat")
    public ResponseEntity<?> receiveHeartbeat(
            @RequestParam long term,
            @RequestParam java.util.UUID leaderId,
            @RequestHeader("X-Vault-Node-Secret") String secret) {

        if (!isAuthorized(secret)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }

        electionService.recordHeartbeat(term, leaderId);
        return ResponseEntity.ok().build();
    }

    @PostMapping("/replicate")
    public ResponseEntity<?> replicate(
            @RequestHeader("X-Vault-Node-Secret") String secret,
            @RequestHeader("X-Vault-Checksum") String expectedChecksum,
            @RequestHeader("X-Vault-Version") long version,
            @RequestHeader("X-Vault-Term") long term,
            @RequestHeader("X-Vault-Object-Id") String objectId,
            HttpServletRequest request) {
        return handleReplicaWrite(secret, expectedChecksum, version, term, objectId, extractChunkIndex(request), request, false);
    }

    /**
     * Authenticated endpoint for ReadRepair and Rebalance pushes of already-committed ACTIVE versions.
     * Enforces {@code ObjectStatus.ACTIVE} and metadata checksum matching without requiring PENDING status,
     * and quarantines any corrupt existing local {@code .dat} file via {@link LocalStorageService#replaceCorrupt}.
     */
    @PostMapping("/repair-push")
    public ResponseEntity<?> repairPush(
            @RequestHeader("X-Vault-Node-Secret") String secret,
            @RequestHeader("X-Vault-Checksum") String expectedChecksum,
            @RequestHeader("X-Vault-Version") long version,
            @RequestHeader("X-Vault-Term") long term,
            @RequestHeader("X-Vault-Object-Id") String objectId,
            HttpServletRequest request) {
        return handleReplicaWrite(secret, expectedChecksum, version, term, objectId, extractChunkIndex(request), request, true);
    }

    private static Integer extractChunkIndex(HttpServletRequest request) {
        if (request == null) {
            return null;
        }
        String raw = request.getHeader("X-Vault-Chunk-Index");
        if (raw == null || raw.isBlank()) {
            raw = request.getParameter("chunkIndex");
        }
        if (raw == null || raw.isBlank()) {
            return null;
        }
        try {
            return Integer.parseInt(raw.trim());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid chunkIndex: " + raw);
        }
    }

    private ResponseEntity<?> handleReplicaWrite(
            String secret,
            String expectedChecksum,
            long version,
            long term,
            String objectId,
            Integer chunkIndex,
            HttpServletRequest request,
            boolean repairPushMode) {

        if (!isAuthorized(secret)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }

        try {
            objectIdValidator.validateOrThrow(objectId);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(e.getMessage());
        }

        // Fencing: Reject writes from old leaders
        if (term < nodeState.getCurrentTerm()) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body("Stale term");
        }

        ResponseEntity<?> preCheckRejection = validateReplicaMetadata(
                objectId, version, chunkIndex, expectedChecksum, term, repairPushMode);
        if (preCheckRejection != null) {
            return preCheckRejection;
        }

        long declaredLength = request.getContentLengthLong();
        if (declaredLength > maxObjectSizeBytes) {
            return ResponseEntity.status(HttpStatus.PAYLOAD_TOO_LARGE).body("Payload exceeds size limit");
        }
        if (minFreeDiskBytes > 0 && !repairPushMode) {
            try {
                String effectiveDir = (dataDirStr != null && !dataDirStr.isBlank())
                        ? dataDirStr
                        : System.getProperty("java.io.tmpdir");
                if (effectiveDir != null && !effectiveDir.isBlank()) {
                    Path root = java.nio.file.Paths.get(effectiveDir).toAbsolutePath();
                    while (root != null && !Files.exists(root)) {
                        root = root.getParent();
                    }
                    if (root != null && Files.exists(root)) {
                        long usable = Files.getFileStore(root).getUsableSpace();
                        long incoming = declaredLength > 0 ? declaredLength : 0L;
                        if (usable < minFreeDiskBytes || (usable - incoming) < minFreeDiskBytes) {
                            return ResponseEntity.status(HttpStatus.INSUFFICIENT_STORAGE)
                                    .body("Insufficient disk headroom on replica node");
                        }
                    }
                }
            } catch (Exception ignored) {}
        }

        Path tempFile = null;
        try {
            Path tmpRoot = (dataDirStr != null && !dataDirStr.isBlank())
                    ? java.nio.file.Paths.get(dataDirStr, "tmp")
                    : java.nio.file.Paths.get(System.getProperty("java.io.tmpdir"));
            Files.createDirectories(tmpRoot);
            tempFile = Files.createTempFile(
                    tmpRoot,
                    repairPushMode ? "vault-internal-repair-" : "vault-internal-replicate-", ".tmp");
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            long totalBytes = 0L;
            byte[] buffer = new byte[8192];
            try (InputStream is = request.getInputStream();
                 java.security.DigestInputStream dis = new java.security.DigestInputStream(is, md);
                 var os = Files.newOutputStream(tempFile, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
                int read;
                while ((read = dis.read(buffer)) != -1) {
                    totalBytes += read;
                    if (totalBytes > maxObjectSizeBytes) {
                        return ResponseEntity.status(HttpStatus.PAYLOAD_TOO_LARGE).body("Payload exceeds size limit");
                    }
                    os.write(buffer, 0, read);
                }
                os.flush();
            }

            // Verify checksum
            byte[] digest = md.digest();
            String actualChecksum = com.google.common.io.BaseEncoding.base16().lowerCase().encode(digest);
            if (!actualChecksum.equals(expectedChecksum)) {
                log.error("Checksum mismatch for {}. Expected: {}, Actual: {}", objectId, expectedChecksum, actualChecksum);
                return ResponseEntity.status(HttpStatus.BAD_REQUEST).body("Checksum mismatch");
            }

            ResponseEntity<?> postStreamRejection = validateReplicaMetadata(
                    objectId, version, chunkIndex, expectedChecksum, term, repairPushMode);
            if (postStreamRejection != null) {
                return postStreamRejection;
            }

            UUID selfNodeId = nodeRegistryService.getSelfNodeId();
            try (InputStream fileIs = Files.newInputStream(tempFile)) {
                if (chunkIndex != null) {
                    if (repairPushMode) {
                        localStorageService.replaceCorruptChunk(objectId, version, chunkIndex, expectedChecksum, fileIs);
                    } else {
                        localStorageService.storeChunk(objectId, version, chunkIndex, fileIs);
                    }
                } else {
                    if (repairPushMode) {
                        localStorageService.replaceCorrupt(objectId, version, expectedChecksum, fileIs);
                    } else {
                        localStorageService.store(objectId, version, fileIs);
                    }
                }
            }

            if (chunkIndex != null) {
                saveChunkReplicaRow(objectId, version, chunkIndex, selfNodeId, actualChecksum, repairPushMode);
            } else {
                saveWholeReplicaRow(objectId, version, selfNodeId, actualChecksum, repairPushMode);
            }

            return ResponseEntity.ok().build();

        } catch (java.nio.file.FileAlreadyExistsException | LocalStorageService.CorruptReplicaException e) {
            log.warn("Replica write rejected for {} v{}: {}", objectId, version, e.getMessage());
            return ResponseEntity.status(HttpStatus.CONFLICT).body("Immutable version conflict");
        } catch (Exception e) {
            log.error("Internal replica write failed for {}", objectId, e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).build();
        } finally {
            if (tempFile != null) {
                try {
                    Files.deleteIfExists(tempFile);
                } catch (Exception ignore) {}
            }
        }
    }

    private void saveWholeReplicaRow(
            String objectId, long version, UUID selfNodeId, String actualChecksum, boolean repairPushMode) {
        if (repairPushMode) {
            Replica replica = replicaRepository.findById(new ReplicaId(objectId, version, selfNodeId))
                    .orElseGet(() -> {
                        Replica r = new Replica();
                        r.setObjectId(objectId);
                        r.setVersion(version);
                        r.setNodeId(selfNodeId);
                        return r;
                    });
            replica.setChecksumSha256(actualChecksum);
            replica.setStatus(ReplicaStatus.HEALTHY);
            replica.setVerifiedAt(OffsetDateTime.now());
            replicaRepository.save(replica);
        } else {
            Replica replica = new Replica();
            replica.setObjectId(objectId);
            replica.setVersion(version);
            replica.setNodeId(selfNodeId);
            replica.setChecksumSha256(actualChecksum);
            replicaRepository.save(replica);
        }
    }

    private void saveChunkReplicaRow(
            String objectId, long version, int chunkIndex, UUID selfNodeId, String actualChecksum, boolean repairPushMode) {
        if (objectChunkReplicaRepository == null) {
            return;
        }
        ObjectChunkReplica replica = repairPushMode
                ? objectChunkReplicaRepository
                        .findById(new ObjectChunkReplicaId(objectId, version, chunkIndex, selfNodeId))
                        .orElseGet(() -> {
                            ObjectChunkReplica r = new ObjectChunkReplica();
                            r.setObjectId(objectId);
                            r.setVersion(version);
                            r.setChunkIndex(chunkIndex);
                            r.setNodeId(selfNodeId);
                            return r;
                        })
                : new ObjectChunkReplica();
        replica.setObjectId(objectId);
        replica.setVersion(version);
        replica.setChunkIndex(chunkIndex);
        replica.setNodeId(selfNodeId);
        replica.setChecksumSha256(actualChecksum);
        replica.setStatus(ReplicaStatus.HEALTHY);
        replica.setVerifiedAt(OffsetDateTime.now());
        objectChunkReplicaRepository.save(replica);

        // If repair/rebalance completed all chunks on this node for an ACTIVE object, mark summary replica HEALTHY
        if (repairPushMode && objectChunkRepository != null) {
            objectMetaRepository.findById(new ObjectMetaId(objectId, version)).ifPresent(meta -> {
                if (meta.getStatus() == ObjectStatus.ACTIVE) {
                    List<ObjectChunk> expectedChunks = objectChunkRepository.findOrderedChunks(objectId, version);
                    List<ObjectChunkReplica> healthyOnSelf =
                            objectChunkReplicaRepository.findByObjectIdAndVersionAndNodeId(objectId, version, selfNodeId);
                    long healthyCount = healthyOnSelf.stream()
                            .filter(cr -> cr.getStatus() == ReplicaStatus.HEALTHY)
                            .count();
                    if (!expectedChunks.isEmpty() && healthyCount >= expectedChunks.size()) {
                        saveWholeReplicaRow(objectId, version, selfNodeId, meta.getChecksumSha256(), true);
                    }
                }
            });
        }
    }

    private ResponseEntity<?> validateReplicaMetadata(
            String objectId, long version, Integer chunkIndex, String expectedChecksum, long term, boolean repairPushMode) {
        ObjectMeta meta = objectMetaRepository.findById(new ObjectMetaId(objectId, version)).orElse(null);
        if (meta == null) {
            return ResponseEntity.status(HttpStatus.CONFLICT)
                    .body("No objects metadata row for " + objectId + " v" + version);
        }
        ObjectStatus requiredStatus = repairPushMode ? ObjectStatus.ACTIVE : ObjectStatus.PENDING;
        if (meta.getStatus() != requiredStatus) {
            return ResponseEntity.status(HttpStatus.CONFLICT)
                    .body("Object version " + objectId + " v" + version + " is not " + requiredStatus + " (" + meta.getStatus() + ")");
        }
        if (chunkIndex != null) {
            if (objectChunkRepository == null) {
                return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                        .body("Chunk repository not available");
            }
            ObjectChunk chunk = objectChunkRepository.findById(new ObjectChunkId(objectId, version, chunkIndex)).orElse(null);
            if (chunk == null) {
                return ResponseEntity.status(HttpStatus.CONFLICT)
                        .body("No object_chunks row for " + objectId + " v" + version + " c" + chunkIndex);
            }
            if (expectedChecksum == null || !expectedChecksum.equals(chunk.getSha256())) {
                return ResponseEntity.status(HttpStatus.CONFLICT)
                        .body("Chunk replication checksum does not match chunk metadata");
            }
        } else if (expectedChecksum == null || !expectedChecksum.equals(meta.getChecksumSha256())) {
            return ResponseEntity.status(HttpStatus.CONFLICT)
                    .body("Replication checksum does not match " + requiredStatus + " metadata");
        }
        if (repairPushMode) {
            if (meta.getTerm() != null && term < meta.getTerm()) {
                return ResponseEntity.status(HttpStatus.CONFLICT)
                        .body("Repair term " + term + " precedes metadata term " + meta.getTerm());
            }
        } else {
            if (meta.getTerm() == null || meta.getTerm() != term) {
                return ResponseEntity.status(HttpStatus.CONFLICT)
                        .body("Replication term " + term + " does not match PENDING metadata term " + meta.getTerm());
            }
        }
        return null;
    }

    public ResponseEntity<InputStreamResource> getInternalObject(
            String objectId, long version, String secret) {
        return getInternalObject(objectId, version, null, secret);
    }

    @GetMapping("/verify-digest")
    public ResponseEntity<java.util.Map<String, Object>> verifyDigest(
            @RequestParam("key") String objectId,
            @RequestParam long version,
            @RequestParam(value = "chunkIndex", required = false) Integer chunkIndex,
            @RequestParam(value = "expectedChecksum", required = false) String expectedChecksum,
            @RequestParam(value = "expectedSizeBytes", defaultValue = "-1") long expectedSizeBytes,
            @RequestHeader("X-Vault-Node-Secret") String secret) {

        if (!isAuthorized(secret)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        try {
            objectIdValidator.validateOrThrow(objectId);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().build();
        }

        try {
            String rowChecksum;
            if (chunkIndex != null) {
                if (objectChunkReplicaRepository == null) {
                    return ResponseEntity.ok(java.util.Map.of("status", "MISSING"));
                }
                rowChecksum = objectChunkReplicaRepository
                        .findById(new ObjectChunkReplicaId(
                                objectId, version, chunkIndex, nodeRegistryService.getSelfNodeId()))
                        .map(ObjectChunkReplica::getChecksumSha256)
                        .orElse(null);
            } else {
                rowChecksum = replicaRepository
                        .findById(new com.vault.node.model.ReplicaId(
                                objectId, version, nodeRegistryService.getSelfNodeId()))
                        .map(com.vault.node.model.Replica::getChecksumSha256)
                        .orElse(null);
            }
            if (rowChecksum == null) {
                return ResponseEntity.ok(java.util.Map.of("status", "MISSING"));
            }

            LocalStorageService.DigestResult digest =
                    localStorageService.computeDigest(objectId, version, chunkIndex);
            if (digest == null) {
                return ResponseEntity.ok(java.util.Map.of("status", "MISSING"));
            }

            boolean sizeOk = expectedSizeBytes < 0 || digest.sizeBytes() == expectedSizeBytes;
            boolean rowHashOk = digest.sha256().equalsIgnoreCase(rowChecksum);
            boolean expectedHashOk = expectedChecksum == null || expectedChecksum.isBlank()
                    || digest.sha256().equalsIgnoreCase(expectedChecksum);
            String status = (sizeOk && rowHashOk && expectedHashOk) ? "VERIFIED" : "CORRUPT";
            return ResponseEntity.ok(java.util.Map.of(
                    "status", status,
                    "actualChecksum", digest.sha256(),
                    "actualSizeBytes", digest.sizeBytes()));
        } catch (Exception e) {
            log.error("Failed verifying local digest for {} v{} c{}", objectId, version, chunkIndex, e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).build();
        }
    }

    @GetMapping("/objects")
    public ResponseEntity<InputStreamResource> getInternalObject(
            @RequestParam("key") String objectId,
            @RequestParam long version,
            @RequestParam(value = "chunkIndex", required = false) Integer chunkIndex,
            @RequestHeader("X-Vault-Node-Secret") String secret) {

        if (!isAuthorized(secret)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }

        try {
            objectIdValidator.validateOrThrow(objectId);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().build();
        }

        try {
            if (chunkIndex != null) {
                if (objectChunkReplicaRepository == null) {
                    return ResponseEntity.notFound().build();
                }
                return objectChunkReplicaRepository
                        .findById(new ObjectChunkReplicaId(objectId, version, chunkIndex, nodeRegistryService.getSelfNodeId()))
                        .map(chunkRep -> {
                            try {
                                InputStream verified = localStorageService.openVerifiedChunkStream(
                                        objectId, version, chunkIndex, chunkRep.getChecksumSha256(), -1L);
                                if (verified == null) {
                                    return ResponseEntity.notFound().<InputStreamResource>build();
                                }
                                return ResponseEntity.ok(new InputStreamResource(verified));
                            } catch (LocalStorageService.CorruptReplicaException e) {
                                log.error("Refusing to serve corrupt internal chunk {} v{} c{}", objectId, version, chunkIndex);
                                return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).<InputStreamResource>build();
                            } catch (Exception e) {
                                log.error("Failed to verify internal chunk {} v{} c{}", objectId, version, chunkIndex, e);
                                return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).<InputStreamResource>build();
                            }
                        })
                        .orElseGet(() -> ResponseEntity.notFound().build());
            }

            return replicaRepository.findById(new com.vault.node.model.ReplicaId(objectId, version, nodeRegistryService.getSelfNodeId()))
                    .map(replica -> {
                        try {
                            InputStream verified = localStorageService.openVerifiedStream(
                                    objectId, version, replica.getChecksumSha256(), -1L);
                            if (verified == null) {
                                return ResponseEntity.notFound().<InputStreamResource>build();
                            }
                            return ResponseEntity.ok(new InputStreamResource(verified));
                        } catch (LocalStorageService.CorruptReplicaException e) {
                            log.error("Refusing to serve corrupt internal replica {} v{}", objectId, version);
                            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).<InputStreamResource>build();
                        } catch (Exception e) {
                            log.error("Failed to verify internal object {} v{}", objectId, version, e);
                            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).<InputStreamResource>build();
                        }
                    })
                    .orElseGet(() -> ResponseEntity.notFound().build());
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).build();
        }
    }

    @DeleteMapping("/replicate")
    public ResponseEntity<?> replicateTombstone(
            @RequestParam("key") String objectId,
            @RequestParam long version,
            @RequestParam long term,
            @RequestHeader("X-Vault-Node-Secret") String secret) {

        if (!isAuthorized(secret)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }

        try {
            objectIdValidator.validateOrThrow(objectId);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(e.getMessage());
        }

        // Fencing: Reject writes from old leaders
        if (term < nodeState.getCurrentTerm()) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body("Stale term");
        }

        // Validate authoritative PENDING ObjectMeta and matching term before writing any tombstone marker/row
        ObjectMeta meta = objectMetaRepository.findById(new ObjectMetaId(objectId, version)).orElse(null);
        if (meta == null) {
            return ResponseEntity.status(HttpStatus.CONFLICT)
                    .body("No objects metadata row for " + objectId + " v" + version);
        }
        if (meta.getStatus() != ObjectStatus.PENDING) {
            return ResponseEntity.status(HttpStatus.CONFLICT)
                    .body("Object version " + objectId + " v" + version + " is not PENDING (" + meta.getStatus() + ")");
        }
        if (meta.getTerm() == null || meta.getTerm() != term) {
            return ResponseEntity.status(HttpStatus.CONFLICT)
                    .body("Tombstone term " + term + " does not match PENDING metadata term " + meta.getTerm());
        }

        try {
            localStorageService.writeTombstoneMarker(objectId, version);

            // Record tombstone replica
            Replica replica = new Replica();
            replica.setObjectId(objectId);
            replica.setVersion(version);
            replica.setNodeId(nodeRegistryService.getSelfNodeId());
            replica.setChecksumSha256("TOMBSTONE");
            replicaRepository.save(replica);

            return ResponseEntity.ok().build();
        } catch (Exception e) {
            log.error("Internal tombstone replication failed for {}", objectId, e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).build();
        }
    }

    @org.springframework.transaction.annotation.Transactional
    public ResponseEntity<?> garbageCollectReplica(String objectId, long version, String secret) {
        return garbageCollectReplica(objectId, version, null, secret);
    }

    @DeleteMapping("/gc")
    @org.springframework.transaction.annotation.Transactional
    public ResponseEntity<?> garbageCollectReplica(
            @RequestParam("key") String objectId,
            @RequestParam long version,
            @RequestParam(value = "chunkIndex", required = false) Integer chunkIndex,
            @RequestHeader("X-Vault-Node-Secret") String secret) {

        if (!isAuthorized(secret)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }

        try {
            objectIdValidator.validateOrThrow(objectId);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(e.getMessage());
        }

        try {
            UUID selfId = nodeRegistryService.getSelfNodeId();
            if (chunkIndex != null) {
                if (objectChunkReplicaRepository != null) {
                    objectChunkReplicaRepository.deleteById(new ObjectChunkReplicaId(objectId, version, chunkIndex, selfId));
                }
                localStorageService.deleteChunkFile(objectId, version, chunkIndex);
                return ResponseEntity.ok().build();
            }

            // Invariant: clear the replica DB rows BEFORE deleting the physical files
            com.vault.node.model.ReplicaId repId = new com.vault.node.model.ReplicaId(objectId, version, selfId);
            replicaRepository.deleteById(repId);
            if (objectChunkReplicaRepository != null) {
                List<ObjectChunkReplica> chunkReplicas =
                        objectChunkReplicaRepository.findByObjectIdAndVersionAndNodeId(objectId, version, selfId);
                if (!chunkReplicas.isEmpty()) {
                    objectChunkReplicaRepository.deleteAll(chunkReplicas);
                }
            }
            localStorageService.deleteVersionFiles(objectId, version);

            return ResponseEntity.ok().build();
        } catch (Exception e) {
            log.error("Internal GC deletion failed for {}", objectId, e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).build();
        }
    }
}
