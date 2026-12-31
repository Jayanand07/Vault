package com.vault.node.controller;

import com.vault.common.dto.WriteResult;
import com.vault.common.model.DurabilityTier;
import com.vault.common.util.ChecksumUtil;
import com.vault.node.election.NodeState;
import com.vault.node.model.Node;
import com.vault.node.model.ObjectChunk;
import com.vault.node.model.ObjectMeta;
import com.vault.node.placement.ConsistentHashRing;
import com.vault.node.repository.ObjectChunkReplicaRepository;
import com.vault.node.security.ApiKeyFilter;
import com.vault.node.security.MetadataIntegrityException;
import com.vault.node.security.ObjectIdValidator;
import com.vault.node.service.*;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.InputStreamResource;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.util.UriComponentsBuilder;

import java.io.InputStream;
import java.io.PushbackInputStream;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

@RestController
@RequestMapping("/api/v1/objects")
@Slf4j
public class ObjectController {

    private final LocalStorageService localStorageService;
    private final MetadataService metadataService;
    private final ObjectIdValidator objectIdValidator;
    private final IdempotencyService idempotencyService;
    private final ObjectService objectService;
    private final UploadSpooler uploadSpooler;
    private final PeerObjectClient peerObjectClient;
    private final NodeState nodeState;
    private final ConsistentHashRing ring;
    private final WebClient internalWebClient;
    private final ReadRepairService readRepairService;
    private final NodeRegistryService nodeRegistryService;
    private final AdaptiveConsistencyEngine adaptiveConsistencyEngine;
    private final CorruptionGenealogyTracker corruptionGenealogyTracker;
    private final com.vault.node.metrics.VaultMetrics vaultMetrics;
    private final com.vault.node.repository.ReplicaRepository replicaRepository;
    private final ObjectChunkReplicaRepository objectChunkReplicaRepository;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.vault.node.service.CredentialQuotaService credentialQuotaService;

    private final ScheduledExecutorService idempotencyLeaseScheduler = Executors.newScheduledThreadPool(2, r -> {
        Thread t = new Thread(r, "vault-idempotency-lease");
        t.setDaemon(true);
        return t;
    });

    @jakarta.annotation.PreDestroy
    public void shutdownLeaseScheduler() {
        idempotencyLeaseScheduler.shutdownNow();
    }

    @org.springframework.beans.factory.annotation.Value("${vault.cluster.node-secret}")
    private String nodeSecret;

    public ObjectController(
            LocalStorageService localStorageService,
            MetadataService metadataService,
            ObjectIdValidator objectIdValidator,
            IdempotencyService idempotencyService,
            ObjectService objectService,
            UploadSpooler uploadSpooler,
            PeerObjectClient peerObjectClient,
            NodeState nodeState,
            ConsistentHashRing ring,
            WebClient internalWebClient,
            ReadRepairService readRepairService,
            NodeRegistryService nodeRegistryService,
            AdaptiveConsistencyEngine adaptiveConsistencyEngine,
            CorruptionGenealogyTracker corruptionGenealogyTracker,
            com.vault.node.metrics.VaultMetrics vaultMetrics,
            com.vault.node.repository.ReplicaRepository replicaRepository) {
        this(localStorageService, metadataService, objectIdValidator, idempotencyService,
                objectService, uploadSpooler, peerObjectClient, nodeState, ring, internalWebClient,
                readRepairService, nodeRegistryService, adaptiveConsistencyEngine,
                corruptionGenealogyTracker, vaultMetrics, replicaRepository, (ObjectChunkReplicaRepository) null);
    }

    public ObjectController(
            LocalStorageService localStorageService,
            MetadataService metadataService,
            ObjectIdValidator objectIdValidator,
            IdempotencyService idempotencyService,
            ObjectService objectService,
            UploadSpooler uploadSpooler,
            PeerObjectClient peerObjectClient,
            NodeState nodeState,
            ConsistentHashRing ring,
            WebClient internalWebClient,
            ReadRepairService readRepairService,
            NodeRegistryService nodeRegistryService,
            AdaptiveConsistencyEngine adaptiveConsistencyEngine,
            CorruptionGenealogyTracker corruptionGenealogyTracker,
            com.vault.node.metrics.VaultMetrics vaultMetrics,
            com.vault.node.repository.ReplicaRepository replicaRepository,
            ObjectChunkReplicaRepository objectChunkReplicaRepository) {
        this.localStorageService = localStorageService;
        this.metadataService = metadataService;
        this.objectIdValidator = objectIdValidator;
        this.idempotencyService = idempotencyService;
        this.objectService = objectService;
        this.uploadSpooler = uploadSpooler;
        this.peerObjectClient = peerObjectClient;
        this.nodeState = nodeState;
        this.ring = ring;
        this.internalWebClient = internalWebClient;
        this.readRepairService = readRepairService;
        this.nodeRegistryService = nodeRegistryService;
        this.adaptiveConsistencyEngine = adaptiveConsistencyEngine;
        this.corruptionGenealogyTracker = corruptionGenealogyTracker;
        this.vaultMetrics = vaultMetrics;
        this.replicaRepository = replicaRepository;
        this.objectChunkReplicaRepository = objectChunkReplicaRepository;
    }

    @Autowired
    public ObjectController(
            LocalStorageService localStorageService,
            MetadataService metadataService,
            ObjectIdValidator objectIdValidator,
            IdempotencyService idempotencyService,
            ObjectService objectService,
            UploadSpooler uploadSpooler,
            PeerObjectClient peerObjectClient,
            NodeState nodeState,
            ConsistentHashRing ring,
            WebClient internalWebClient,
            ReadRepairService readRepairService,
            NodeRegistryService nodeRegistryService,
            AdaptiveConsistencyEngine adaptiveConsistencyEngine,
            CorruptionGenealogyTracker corruptionGenealogyTracker,
            com.vault.node.metrics.VaultMetrics vaultMetrics,
            com.vault.node.repository.ReplicaRepository replicaRepository,
            ObjectProvider<ObjectChunkReplicaRepository> objectChunkReplicaRepositoryProvider) {
        this(localStorageService, metadataService, objectIdValidator, idempotencyService,
                objectService, uploadSpooler, peerObjectClient, nodeState, ring, internalWebClient,
                readRepairService, nodeRegistryService, adaptiveConsistencyEngine,
                corruptionGenealogyTracker, vaultMetrics, replicaRepository,
                objectChunkReplicaRepositoryProvider != null ? objectChunkReplicaRepositoryProvider.getIfAvailable() : null);
    }

    private String normalizePathKey(String objectPath) {
        if (objectPath == null) return "";
        return objectPath.startsWith("/") ? objectPath.substring(1) : objectPath;
    }

    @PutMapping(params = "key")
    public ResponseEntity<?> putObjectByQuery(
            @RequestParam("key") String objectId,
            @RequestHeader(value = "X-Idempotency-Key", required = false) String idempotencyKey,
            @RequestHeader(value = "X-Vault-Durability", defaultValue = "STANDARD") DurabilityTier tier,
            HttpServletRequest request) {
        return handlePutRaw(objectId, idempotencyKey, tier, request);
    }

    @PutMapping("/{*objectPath}")
    public ResponseEntity<?> putObjectRest(
            @PathVariable String objectPath,
            @RequestHeader(value = "X-Idempotency-Key", required = false) String idempotencyKey,
            @RequestHeader(value = "X-Vault-Durability", defaultValue = "STANDARD") DurabilityTier tier,
            HttpServletRequest request) {
        return handlePutRaw(normalizePathKey(objectPath), idempotencyKey, tier, request);
    }

    private ResponseEntity<?> handlePutRaw(
            String objectId,
            String idempotencyKey,
            DurabilityTier tier,
            HttpServletRequest request) {

        try {
            objectIdValidator.validateOrThrow(objectId);
            if (!nodeState.isLeader()) {
                return nonLeaderWriteResponse(objectId);
            }
            uploadSpooler.validateRawUploadHeaders(request, true);
            String apiKeyId = (String) request.getAttribute(ApiKeyFilter.REQUEST_API_KEY_ID_ATTR);
            String canonicalTarget = request.getRequestURI()
                    + (request.getQueryString() != null ? "?" + request.getQueryString() : "");
            return putObjectStreaming(
                    objectId, idempotencyKey, tier,
                    request.getInputStream(), request.getContentLengthLong(),
                    apiKeyId, request.getMethod(), canonicalTarget, null, null);
        } catch (IllegalArgumentException e) {
            return com.vault.node.security.ErrorResponses.entity(HttpStatus.BAD_REQUEST, "INVALID_REQUEST", e.getMessage());
        } catch (UploadSpooler.UnsupportedUploadMediaTypeException e) {
            return com.vault.node.security.ErrorResponses.entity(HttpStatus.UNSUPPORTED_MEDIA_TYPE, "UNSUPPORTED_MEDIA_TYPE", e.getMessage());
        } catch (UploadSpooler.PayloadTooLargeException e) {
            return com.vault.node.security.ErrorResponses.entity(HttpStatus.PAYLOAD_TOO_LARGE, "PAYLOAD_TOO_LARGE", e.getMessage());
        } catch (UploadSpooler.StorageQuotaExceededException e) {
            return com.vault.node.security.ErrorResponses.entity(HttpStatus.INSUFFICIENT_STORAGE, "INSUFFICIENT_STORAGE", e.getMessage());
        } catch (Exception e) {
            log.error("Failed to spool upload", e);
            return com.vault.node.security.ErrorResponses.entity(HttpStatus.INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", "Failed to process upload");
        }
    }

    private ResponseEntity<?> nonLeaderWriteResponse(String objectId) {
        String leaderAddr = nodeState.getLeaderAddress();
        if (leaderAddr == null) {
            return com.vault.node.security.ErrorResponses.entity(
                    HttpStatus.SERVICE_UNAVAILABLE, "SERVICE_UNAVAILABLE", "No leader - retry later");
        }
        URI redirectUri = UriComponentsBuilder.fromHttpUrl("http://" + leaderAddr + "/api/v1/objects")
                .queryParam("key", objectId)
                .build()
                .encode()
                .toUri();
        return ResponseEntity.status(HttpStatus.TEMPORARY_REDIRECT)
                .location(redirectUri)
                .header("X-Vault-Leader-Address", leaderAddr)
                .build();
    }

    /**
     * Streams an incoming payload in fixed chunks using ONE 8 KB buffer and at most ONE in-flight chunk spool file.
     * Objects fitting inside a single chunk reuse the single-file storage path; larger payloads split cleanly
     * into quorum-replicated chunks under leader lease and term fencing.
     */
    public ResponseEntity<?> putObjectStreaming(
            String objectId,
            String idempotencyKey,
            DurabilityTier tier,
            InputStream rawInput,
            long declaredLength,
            String apiKeyId,
            String httpMethod,
            String requestPath,
            String contentType,
            String etag) {

        boolean idempotencyClaimed = false;
        String claimedScopedKey = null;
        String claimedOwnerToken = null;
        UploadSpooler.SpooledChunk firstChunk = null;
        try {
            objectIdValidator.validateOrThrow(objectId);
            if (!nodeState.isLeader()) {
                return nonLeaderWriteResponse(objectId);
            }
            if (declaredLength > 0) {
                uploadSpooler.validateDiskHeadroom(declaredLength);
                if (idempotencyKey == null || idempotencyKey.isBlank()) {
                    objectService.validateQuotaForKey(objectId, declaredLength);
                    if (credentialQuotaService != null) {
                        credentialQuotaService.checkAvailable(apiKeyId, declaredLength);
                    }
                }
            }

            MessageDigest wholeDigest = MessageDigest.getInstance("SHA-256");
            byte[] sharedBuffer = new byte[UploadSpooler.STREAM_BUFFER_BYTES];
            PushbackInputStream pushback = new PushbackInputStream(rawInput, 1);
            firstChunk = uploadSpooler.spoolNextChunk(pushback, sharedBuffer, 0L, wholeDigest, "vault-upload-");

            if (!firstChunk.hasMoreBytes()) {
                return putObject(objectId, idempotencyKey, tier, firstChunk.file(),
                        apiKeyId, httpMethod, requestPath, contentType, etag);
            }

            boolean hasIdempotencyKey = (idempotencyKey != null && !idempotencyKey.isBlank());
            String streamKeyPrefix = hasIdempotencyKey
                    ? ("chunked-v1:" + firstChunk.sha256Hex() + ":" + declaredLength)
                    : "";
            IdempotencyService.ClaimResult claim = idempotencyService.claimOrReplay(
                    idempotencyKey, apiKeyId, httpMethod, requestPath, streamKeyPrefix, nodeState.getCurrentTerm());
            if (claim == null) {
                claim = IdempotencyService.ClaimResult.claimed();
            }
            if (claim.status() == IdempotencyService.ClaimStatus.REPLAY) {
                int cachedStatus = claim.responseCode() != null ? claim.responseCode() : HttpStatus.CREATED.value();
                return ResponseEntity.status(cachedStatus)
                        .header("X-Idempotency-Replayed", "true")
                        .body(idempotencyService.deserializePayload(claim.responsePayload()));
            }
            if (claim.status() == IdempotencyService.ClaimStatus.FINGERPRINT_MISMATCH) {
                return com.vault.node.security.ErrorResponses.entity(
                        HttpStatus.UNPROCESSABLE_ENTITY,
                        "IDEMPOTENCY_CONFLICT",
                        "Idempotency key reused with a different request fingerprint");
            }
            if (claim.status() == IdempotencyService.ClaimStatus.IN_PROGRESS) {
                return com.vault.node.security.ErrorResponses.entity(
                        HttpStatus.CONFLICT, "CONFLICT", "Request already in progress");
            }

            idempotencyClaimed = hasIdempotencyKey && claim.scopedKey() != null;
            claimedScopedKey = claim.scopedKey();
            claimedOwnerToken = claim.ownerToken();

            if (claim.supersededReclaim() && hasIdempotencyKey) {
                ObjectMeta existingActive = metadataService.findLatestActive(objectId);
                if (existingActive != null && existingActive.isChunked()
                        && (claim.priorTerm() <= 0 || existingActive.getTerm() >= claim.priorTerm())) {
                    List<ObjectChunk> existingChunks = metadataService.findOrderedChunks(objectId, existingActive.getVersion());
                    if (!existingChunks.isEmpty()
                            && existingChunks.get(0).getSha256().equalsIgnoreCase(firstChunk.sha256Hex())
                            && existingChunks.get(0).getSizeBytes() == firstChunk.sizeBytes()) {
                        long streamTotal = firstChunk.sizeBytes();
                        int read;
                        while ((read = pushback.read(sharedBuffer)) != -1) {
                            streamTotal += read;
                            if (streamTotal > uploadSpooler.getMaxObjectSizeBytes()) {
                                throw new UploadSpooler.PayloadTooLargeException(
                                        "Upload stream exceeds maximum allowed object size of "
                                                + uploadSpooler.getMaxObjectSizeBytes() + " bytes.");
                            }
                            wholeDigest.update(sharedBuffer, 0, read);
                        }
                        String fullSha = hexDigest(wholeDigest);
                        if (existingActive.getChecksumSha256().equalsIgnoreCase(fullSha)
                                && existingActive.getSizeBytes() != null
                                && existingActive.getSizeBytes() == streamTotal) {
                            var replayPayload = Map.of(
                                    "objectId", objectId,
                                    "checksum", existingActive.getChecksumSha256(),
                                    "size", existingActive.getSizeBytes()
                            );
                            if (idempotencyClaimed) {
                                idempotencyService.completeKey(
                                        claimedScopedKey, claimedOwnerToken, HttpStatus.CREATED.value(), replayPayload);
                            }
                            return ResponseEntity.status(HttpStatus.CREATED)
                                    .header("X-Idempotency-Replayed", "true")
                                    .body(replayPayload);
                        }
                        if (idempotencyClaimed) {
                            idempotencyService.releaseKey(claimedScopedKey, claimedOwnerToken);
                        }
                        return com.vault.node.security.ErrorResponses.entity(
                                HttpStatus.UNPROCESSABLE_ENTITY,
                                "IDEMPOTENCY_CONFLICT",
                                "Idempotency key reused with a different request fingerprint");
                    }
                }
            }

            final UploadSpooler.SpooledChunk chunk0 = firstChunk;
            firstChunk = null;
            return executeWriteWithIdempotencyLease(
                    objectId, tier, idempotencyClaimed, claimedScopedKey, claimedOwnerToken,
                    () -> ObjectService.withWriteContext(
                            contentType, etag, null, apiKeyId,
                            () -> objectService.putMultiChunkFromFirstChunk(
                                    objectId, chunk0, pushback, sharedBuffer, wholeDigest, tier, contentType, etag)));
        } catch (Exception e) {
            return mapWriteException(e, objectId, idempotencyClaimed, claimedScopedKey, claimedOwnerToken);
        } finally {
            if (firstChunk != null) {
                try {
                    Files.deleteIfExists(firstChunk.file());
                } catch (Exception ignored) {}
            }
        }
    }

    public ResponseEntity<?> putObject(
            String objectId,
            String idempotencyKey,
            DurabilityTier tier,
            Path tempFile) {
        return putObject(objectId, idempotencyKey, tier, tempFile, null, "PUT", "/api/v1/objects?key=" + objectId);
    }

    public ResponseEntity<?> putObject(
            String objectId,
            String idempotencyKey,
            DurabilityTier tier,
            Path tempFile,
            String apiKeyId,
            String httpMethod,
            String requestPath) {
        return putObject(objectId, idempotencyKey, tier, tempFile, apiKeyId, httpMethod, requestPath, null, null);
    }

    public ResponseEntity<?> putObject(
            String objectId,
            String idempotencyKey,
            DurabilityTier tier,
            Path tempFile,
            String apiKeyId,
            String httpMethod,
            String requestPath,
            String contentType,
            String etag) {

        boolean idempotencyClaimed = false;
        String claimedScopedKey = null;
        String claimedOwnerToken = null;
        try {
            objectIdValidator.validateOrThrow(objectId);

            // Phase 2: Redirect to leader BEFORE claiming idempotency so 307/503 never consume the key
            if (!nodeState.isLeader()) {
                String leaderAddr = nodeState.getLeaderAddress();
                if (leaderAddr == null) {
                    return com.vault.node.security.ErrorResponses.entity(
                            HttpStatus.SERVICE_UNAVAILABLE, "SERVICE_UNAVAILABLE", "No leader - retry later");
                }
                URI redirectUri = UriComponentsBuilder.fromHttpUrl("http://" + leaderAddr + "/api/v1/objects")
                        .queryParam("key", objectId)
                        .build()
                        .encode()
                        .toUri();
                return ResponseEntity.status(HttpStatus.TEMPORARY_REDIRECT)
                        .location(redirectUri)
                        .header("X-Vault-Leader-Address", leaderAddr)
                        .build();
            }

            boolean hasIdempotencyKey = (idempotencyKey != null && !idempotencyKey.isBlank());
            String bodySha256 = hasIdempotencyKey ? ChecksumUtil.sha256File(tempFile) : "";
            IdempotencyService.ClaimResult claim = idempotencyService.claimOrReplay(
                    idempotencyKey, apiKeyId, httpMethod, requestPath, bodySha256, nodeState.getCurrentTerm());
            if (claim == null) {
                claim = IdempotencyService.ClaimResult.claimed();
            }
            if (claim.status() == IdempotencyService.ClaimStatus.REPLAY) {
                int cachedStatus = claim.responseCode() != null ? claim.responseCode() : HttpStatus.CREATED.value();
                return ResponseEntity.status(cachedStatus)
                        .header("X-Idempotency-Replayed", "true")
                        .body(idempotencyService.deserializePayload(claim.responsePayload()));
            }
            if (claim.status() == IdempotencyService.ClaimStatus.FINGERPRINT_MISMATCH) {
                return com.vault.node.security.ErrorResponses.entity(
                        HttpStatus.UNPROCESSABLE_ENTITY,
                        "IDEMPOTENCY_CONFLICT",
                        "Idempotency key reused with a different request fingerprint");
            }
            if (claim.status() == IdempotencyService.ClaimStatus.IN_PROGRESS) {
                return com.vault.node.security.ErrorResponses.entity(
                        HttpStatus.CONFLICT, "CONFLICT", "Request already in progress");
            }
            idempotencyClaimed = hasIdempotencyKey && claim.scopedKey() != null;
            claimedScopedKey = claim.scopedKey();
            claimedOwnerToken = claim.ownerToken();

            // If a new leader reclaimed a prior term's IN_PROGRESS claim whose version ALREADY committed
            // ACTIVE before the old leader crashed, complete the key and replay 201 without duplicating versions.
            if (claim.supersededReclaim() && hasIdempotencyKey) {
                long bodySize = Files.size(tempFile);
                ObjectMeta existingActive = metadataService.findLatestActive(objectId);
                if (existingActive != null
                        && existingActive.getChecksumSha256() != null
                        && existingActive.getChecksumSha256().equalsIgnoreCase(bodySha256)
                        && existingActive.getSizeBytes() != null
                        && existingActive.getSizeBytes() == bodySize
                        && (claim.priorTerm() <= 0 || existingActive.getTerm() >= claim.priorTerm())) {
                    var replayPayload = Map.of(
                            "objectId", objectId,
                            "checksum", existingActive.getChecksumSha256(),
                            "size", existingActive.getSizeBytes()
                    );
                    if (idempotencyClaimed) {
                        idempotencyService.completeKey(
                                claimedScopedKey, claimedOwnerToken, HttpStatus.CREATED.value(), replayPayload);
                    }
                    return ResponseEntity.status(HttpStatus.CREATED)
                            .header("X-Idempotency-Replayed", "true")
                            .body(replayPayload);
                }
            }

            return executeWriteWithIdempotencyLease(
                    objectId, tier, idempotencyClaimed, claimedScopedKey, claimedOwnerToken,
                    () -> ObjectService.withWriteContext(
                            contentType, etag, null, apiKeyId,
                            () -> objectService.put(objectId, tempFile, tier)));

        } catch (Exception e) {
            return mapWriteException(e, objectId, idempotencyClaimed, claimedScopedKey, claimedOwnerToken);
        }
    }

    private ResponseEntity<?> executeWriteWithIdempotencyLease(
            String objectId,
            DurabilityTier tier,
            boolean idempotencyClaimed,
            String claimedScopedKey,
            String claimedOwnerToken,
            ObjectService.WriteCallable<WriteResult> writeAction) throws Exception {
        com.vault.common.model.ConsistencyMode mode = adaptiveConsistencyEngine.determineConsistency(tier);

        WriteResult result;
        final Thread uploadThread = Thread.currentThread();
        final java.util.concurrent.atomic.AtomicBoolean leaseRefreshFailed =
                new java.util.concurrent.atomic.AtomicBoolean(false);
        java.util.concurrent.ScheduledFuture<?> leaseTask = null;
        if (idempotencyClaimed && claimedOwnerToken != null) {
            long intervalMs = Math.max(50L, idempotencyService.getLeaseMs() / 3);
            leaseTask = idempotencyLeaseScheduler.scheduleAtFixedRate(
                    () -> {
                        try {
                            boolean refreshed = idempotencyService.refreshLease(claimedScopedKey, claimedOwnerToken);
                            if (!refreshed && leaseRefreshFailed.compareAndSet(false, true)) {
                                log.warn("Idempotency lease refresh returned false for {}; aborting upload", claimedScopedKey);
                                uploadThread.interrupt();
                            }
                        } catch (Exception ex) {
                            if (leaseRefreshFailed.compareAndSet(false, true)) {
                                log.warn("Failed to refresh idempotency lease for {}; aborting upload", claimedScopedKey, ex);
                                uploadThread.interrupt();
                            }
                        }
                    },
                    intervalMs,
                    intervalMs,
                    TimeUnit.MILLISECONDS);
        }
        try {
            result = writeAction.call();
            if (leaseRefreshFailed.get()) {
                throw new IllegalStateException("Upload aborted because idempotency lease refresh failed");
            }
        } catch (Exception putEx) {
            if (leaseRefreshFailed.get()) {
                Thread.interrupted();
                if (idempotencyClaimed) {
                    idempotencyService.releaseKey(claimedScopedKey, claimedOwnerToken);
                }
                return com.vault.node.security.ErrorResponses.entity(
                        HttpStatus.CONFLICT,
                        "IDEMPOTENCY_LEASE_LOST",
                        "Idempotency lease refresh failed; upload aborted");
            }
            throw putEx;
        } finally {
            if (leaseTask != null) {
                leaseTask.cancel(true);
            }
            Thread.interrupted();
        }

        var responsePayload = Map.of(
                "objectId", objectId,
                "checksum", result.getChecksumSha256(),
                "size", result.getSizeBytes()
        );

        if (idempotencyClaimed) {
            idempotencyService.completeKey(claimedScopedKey, claimedOwnerToken, 201, responsePayload);
        }
        vaultMetrics.incrementWrites();
        return ResponseEntity.status(HttpStatus.CREATED)
                .header("X-Vault-Consistency-Mode", mode.name())
                .body(responsePayload);
    }

    private ResponseEntity<?> mapWriteException(
            Exception e,
            String objectId,
            boolean idempotencyClaimed,
            String claimedScopedKey,
            String claimedOwnerToken) {
        if (idempotencyClaimed) {
            idempotencyService.releaseKey(claimedScopedKey, claimedOwnerToken);
        }
        if (e instanceof com.vault.node.service.RetentionPolicyViolationException) {
            return com.vault.node.security.ErrorResponses.entity(HttpStatus.FORBIDDEN, "RETENTION_LOCKED", e.getMessage());
        }
        if (e instanceof IllegalArgumentException) {
            return com.vault.node.security.ErrorResponses.entity(HttpStatus.BAD_REQUEST, "INVALID_REQUEST", e.getMessage());
        }
        if (e instanceof UploadSpooler.PayloadTooLargeException) {
            return com.vault.node.security.ErrorResponses.entity(HttpStatus.PAYLOAD_TOO_LARGE, "PAYLOAD_TOO_LARGE", e.getMessage());
        }
        if (e instanceof UploadSpooler.StorageQuotaExceededException) {
            return com.vault.node.security.ErrorResponses.entity(HttpStatus.INSUFFICIENT_STORAGE, "INSUFFICIENT_STORAGE", e.getMessage());
        }
        if (e instanceof com.vault.common.exception.StaleLeaderException) {
            return com.vault.node.security.ErrorResponses.entity(HttpStatus.CONFLICT, "STALE_LEADER", e.getMessage());
        }
        if (e instanceof com.vault.common.exception.InsufficientQuorumException) {
            return com.vault.node.security.ErrorResponses.entity(HttpStatus.INSUFFICIENT_STORAGE, "INSUFFICIENT_QUORUM", e.getMessage());
        }
        if (e instanceof MetadataIntegrityException) {
            log.error("Metadata integrity check failed while storing object {}", objectId);
            return com.vault.node.security.ErrorResponses.entity(
                    HttpStatus.INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", "Metadata integrity verification failed");
        }
        if (e instanceof S3PayloadDecoder.S3PayloadException s3ex) {
            throw s3ex;
        }
        if (e instanceof com.vault.node.security.AwsSigV4Verifier.SigV4Exception sigEx) {
            throw sigEx;
        }
        log.error("Failed to store object {}", objectId, e);
        return com.vault.node.security.ErrorResponses.entity(
                HttpStatus.INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", "Failed to store object");
    }

    private static String hexDigest(MessageDigest md) {
        StringBuilder sb = new StringBuilder(64);
        for (byte b : md.digest()) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    @GetMapping(params = "key")
    public ResponseEntity<?> getObjectByQuery(@RequestParam("key") String objectId, jakarta.servlet.http.HttpServletResponse servletResponse) {
        return getObject(objectId, servletResponse);
    }

    @GetMapping("/inspect")
    public ResponseEntity<?> inspectObjectByQuery(@RequestParam("key") String objectId) {
        return inspectObject(objectId);
    }

    @GetMapping("/{*objectPath}")
    public ResponseEntity<?> getOrInspectByPath(@PathVariable String objectPath, jakarta.servlet.http.HttpServletResponse servletResponse) {
        String key = normalizePathKey(objectPath);
        if ("inspect".equals(key)) {
            return com.vault.node.security.ErrorResponses.entity(
                    HttpStatus.BAD_REQUEST, "INVALID_REQUEST", "Query parameter 'key' is required for /inspect");
        }
        if (key.endsWith("/inspect") && key.length() > "/inspect".length()) {
            return inspectObject(key.substring(0, key.length() - "/inspect".length()));
        }
        return getObject(key, servletResponse);
    }

    public record VerifiedObjectRead(
            ObjectMeta meta,
            InputStream stream,
            com.vault.common.model.ConsistencyMode consistencyMode) {}

    public ObjectMeta findLatestActiveMeta(String objectId) {
        objectIdValidator.validateOrThrow(objectId);
        return metadataService.findLatestActive(objectId);
    }

    public VerifiedObjectRead resolveVerifiedObject(String objectId) throws Exception {
        return resolveVerifiedObjectRange(objectId, 0L, -1L);
    }

    public VerifiedObjectRead resolveVerifiedObjectRange(
            String objectId, long startOffset, long requestedLength) throws Exception {
        objectIdValidator.validateOrThrow(objectId);

        ObjectMeta meta = metadataService.findLatestActive(objectId);
        if (meta == null) {
            return null;
        }
        return resolveVerifiedObjectForMeta(meta, startOffset, requestedLength);
    }

    public VerifiedObjectRead resolveVerifiedObjectForMeta(
            ObjectMeta meta, long startOffset, long requestedLength) throws Exception {
        String objectId = meta.getObjectId();
        long expectedVersion = meta.getVersion();
        UUID selfId = nodeRegistryService.getSelfNodeId();
        com.vault.common.model.ConsistencyMode mode = adaptiveConsistencyEngine.determineConsistency(meta.getDurabilityTier());
        int readQuorum = mode == com.vault.common.model.ConsistencyMode.STRONG ? (meta.getDurabilityTier().getN() / 2) + 1 : 1;

        if (meta.isChunked()) {
            List<ObjectChunk> chunks = metadataService.findOrderedChunks(objectId, expectedVersion);
            if (!chunks.isEmpty()) {
                return resolveVerifiedChunkedObject(meta, chunks, mode, readQuorum, selfId, startOffset, requestedLength);
            }
        }

        InputStream stream = resolveVerifiedSingleFile(
                objectId, expectedVersion, meta.getChecksumSha256(),
                meta.getSizeBytes() != null ? meta.getSizeBytes() : -1L,
                meta.getDurabilityTier(), readQuorum, selfId);
        vaultMetrics.incrementReads();
        return new VerifiedObjectRead(meta, stream, mode);
    }

    private VerifiedObjectRead resolveVerifiedChunkedObject(
            ObjectMeta meta,
            List<ObjectChunk> chunks,
            com.vault.common.model.ConsistencyMode mode,
            int readQuorum,
            UUID selfId,
            long startOffset,
            long requestedLength) throws Exception {
        long safeStart = Math.max(0L, startOffset);
        long rangeEndExclusive = requestedLength >= 0 ? safeStart + requestedLength : Long.MAX_VALUE;
        List<ChunkedObjectInputStream.ChunkSlice> slices = new ArrayList<>();
        long cursor = 0L;
        for (ObjectChunk chunk : chunks) {
            long cSize = chunk.getSizeBytes() != null ? chunk.getSizeBytes() : 0L;
            long cEnd = cursor + cSize;
            if (cEnd > safeStart && cursor < rangeEndExclusive) {
                long sliceStart = Math.max(cursor, safeStart);
                long sliceEnd = Math.min(cEnd, rangeEndExclusive);
                long skip = sliceStart - cursor;
                long len = sliceEnd - sliceStart;
                if (len > 0) {
                    slices.add(new ChunkedObjectInputStream.ChunkSlice(chunk, skip, len));
                }
            }
            cursor = cEnd;
            if (cursor >= rangeEndExclusive) {
                break;
            }
        }
        if (slices.isEmpty()) {
            vaultMetrics.incrementReads();
            return new VerifiedObjectRead(meta, InputStream.nullInputStream(), mode);
        }

        ChunkedObjectInputStream.ChunkStreamOpener opener = chunk ->
                openVerifiedChunkWithFallback(meta, chunk, readQuorum, selfId);

        // Verify and open the first slice BEFORE returning 200/206 so missing quorum surfaces cleanly
        InputStream firstSliceStream = opener.openVerifiedChunk(slices.get(0).chunk());
        boolean handedOff = false;
        try {
            ChunkedObjectInputStream chunkedStream = new ChunkedObjectInputStream(slices, opener, firstSliceStream);
            vaultMetrics.incrementReads();
            handedOff = true;
            return new VerifiedObjectRead(meta, chunkedStream, mode);
        } finally {
            if (!handedOff) {
                try {
                    firstSliceStream.close();
                } catch (Exception ignored) {}
            }
        }
    }

    private InputStream openVerifiedChunkWithFallback(
            ObjectMeta meta,
            ObjectChunk chunk,
            int readQuorum,
            UUID selfId) throws Exception {
        String objectId = meta.getObjectId();
        long version = meta.getVersion();
        int chunkIndex = chunk.getChunkIndex();
        String expectedChecksum = chunk.getSha256();
        long expectedSize = chunk.getSizeBytes() != null ? chunk.getSizeBytes() : -1L;

        int successfulReads = 0;
        InputStream localStream = null;
        Path stagedFallbackFile = null;
        boolean handedOff = false;
        try {
            try {
                localStream = localStorageService.openVerifiedChunkStream(
                        objectId, version, chunkIndex, expectedChecksum, expectedSize);
                if (localStream != null) {
                    successfulReads++;
                }
            } catch (LocalStorageService.CorruptReplicaException e) {
                log.warn("Corruption detected BEFORE serving {} v{} c{}, falling back to peers and scheduling repair",
                        objectId, version, chunkIndex);
                markLocalChunkCorruptQuietly(objectId, version, chunkIndex, selfId);
                corruptionGenealogyTracker.recordCorruption(objectId, selfId, selfId);
                readRepairService.repairChunk(objectId, version, chunkIndex, selfId);
            }

            boolean needPayload = (localStream == null);
            if (needPayload || successfulReads < readQuorum) {
                Map<UUID, Node> candidates = new LinkedHashMap<>();
                if (objectChunkReplicaRepository != null) {
                    for (var cr : objectChunkReplicaRepository
                            .findByObjectIdAndVersionAndChunkIndex(objectId, version, chunkIndex)) {
                        if (cr.getStatus() == com.vault.common.model.ReplicaStatus.HEALTHY
                                && !cr.getNodeId().equals(selfId)) {
                            nodeRegistryService.findNode(cr.getNodeId())
                                    .ifPresent(n -> candidates.put(n.getNodeId(), n));
                        }
                    }
                }
                for (Node ringTarget : ring.getTargetNodes(objectId, meta.getDurabilityTier().getN())) {
                    if (!ringTarget.getNodeId().equals(selfId)) {
                        candidates.putIfAbsent(ringTarget.getNodeId(), ringTarget);
                    }
                }

                for (Node peer : candidates.values()) {
                    if (!needPayload && successfulReads >= readQuorum) {
                        break;
                    }
                    if (needPayload) {
                        PeerObjectClient.FetchResult fetch = peerObjectClient.fetchVerifiedChunkToTempFile(
                                peer, objectId, version, chunkIndex, expectedChecksum, expectedSize);
                        if (fetch.status() == PeerObjectClient.FetchStatus.VERIFIED && fetch.tempFile() != null) {
                            stagedFallbackFile = fetch.tempFile();
                            needPayload = false;
                            successfulReads++;
                        } else if (fetch.status() == PeerObjectClient.FetchStatus.CORRUPT) {
                            corruptionGenealogyTracker.recordCorruption(objectId, peer.getNodeId(), selfId);
                        }
                    } else {
                        PeerObjectClient.FetchStatus verifyStatus = peerObjectClient.verifyRemoteChunkChecksum(
                                peer, objectId, version, chunkIndex, expectedChecksum, expectedSize);
                        if (verifyStatus == PeerObjectClient.FetchStatus.VERIFIED) {
                            successfulReads++;
                        } else if (verifyStatus == PeerObjectClient.FetchStatus.CORRUPT) {
                            corruptionGenealogyTracker.recordCorruption(objectId, peer.getNodeId(), selfId);
                        }
                    }
                }
            }

            if (localStream == null && isSelfRingTarget(objectId, meta.getDurabilityTier(), selfId)) {
                readRepairService.repairChunk(objectId, version, chunkIndex, selfId);
            }

            if (successfulReads >= readQuorum && (localStream != null || stagedFallbackFile != null)) {
                InputStream body = localStream != null
                        ? localStream
                        : peerObjectClient.openDeleteOnCloseStream(stagedFallbackFile);
                handedOff = true;
                return body;
            }

            throw new com.vault.common.exception.InsufficientQuorumException(
                    "Insufficient verified chunk replicas for " + objectId + " v" + version + " c" + chunkIndex
                            + " (" + successfulReads + "/" + readQuorum + ")");
        } finally {
            if (!handedOff) {
                if (localStream != null) {
                    try {
                        localStream.close();
                    } catch (Exception ignored) {}
                }
                PeerObjectClient.deleteQuietly(stagedFallbackFile);
            }
        }
    }

    private boolean isSelfRingTarget(String objectId, DurabilityTier tier, UUID selfId) {
        return ring.getTargetNodes(objectId, tier.getN(), tier).stream().anyMatch(n -> n.getNodeId().equals(selfId));
    }

    private InputStream resolveVerifiedSingleFile(
            String objectId,
            long expectedVersion,
            String expectedChecksum,
            long expectedSize,
            DurabilityTier tier,
            int readQuorum,
            UUID selfId) throws Exception {
        int successfulReads = 0;

        InputStream localVerifiedStream = null;
        Path stagedFallbackFile = null;
        boolean handedOff = false;
        try {
            try {
                localVerifiedStream = localStorageService.openVerifiedStream(
                        objectId, expectedVersion, expectedChecksum, expectedSize);
                if (localVerifiedStream != null) {
                    successfulReads++;
                }
            } catch (LocalStorageService.CorruptReplicaException e) {
                log.warn("Corruption detected BEFORE serving {} v{}, falling back to peers and scheduling repair",
                        objectId, expectedVersion);
                markLocalReplicaCorruptQuietly(objectId, expectedVersion, selfId);
                corruptionGenealogyTracker.recordCorruption(objectId, selfId, selfId);
                readRepairService.repair(objectId, expectedVersion, selfId);
            }

            boolean needPayload = (localVerifiedStream == null);
            if (needPayload || successfulReads < readQuorum) {
                Map<UUID, Node> candidates = new LinkedHashMap<>();
                for (var replica : replicaRepository.findByObjectIdAndVersion(objectId, expectedVersion)) {
                    if (replica.getStatus() == com.vault.common.model.ReplicaStatus.HEALTHY
                            && !replica.getNodeId().equals(selfId)) {
                        nodeRegistryService.findNode(replica.getNodeId())
                                .ifPresent(n -> candidates.put(n.getNodeId(), n));
                    }
                }
                for (Node ringTarget : ring.getTargetNodes(objectId, tier.getN())) {
                    if (!ringTarget.getNodeId().equals(selfId)) {
                        candidates.putIfAbsent(ringTarget.getNodeId(), ringTarget);
                    }
                }

                for (Node peer : candidates.values()) {
                    if (!needPayload && successfulReads >= readQuorum) {
                        break;
                    }
                    if (needPayload) {
                        PeerObjectClient.FetchResult fetch = peerObjectClient.fetchVerifiedToTempFile(
                                peer, objectId, expectedVersion, expectedChecksum, expectedSize);
                        if (fetch.status() == PeerObjectClient.FetchStatus.VERIFIED && fetch.tempFile() != null) {
                            stagedFallbackFile = fetch.tempFile();
                            needPayload = false;
                            successfulReads++;
                        } else if (fetch.status() == PeerObjectClient.FetchStatus.CORRUPT) {
                            corruptionGenealogyTracker.recordCorruption(objectId, peer.getNodeId(), selfId);
                        }
                    } else {
                        PeerObjectClient.FetchStatus verifyStatus = peerObjectClient.verifyRemoteChecksum(
                                peer, objectId, expectedVersion, expectedChecksum, expectedSize);
                        if (verifyStatus == PeerObjectClient.FetchStatus.VERIFIED) {
                            successfulReads++;
                        } else if (verifyStatus == PeerObjectClient.FetchStatus.CORRUPT) {
                            corruptionGenealogyTracker.recordCorruption(objectId, peer.getNodeId(), selfId);
                        }
                    }
                }
            }

            if (localVerifiedStream == null && isSelfRingTarget(objectId, tier, selfId)) {
                readRepairService.repair(objectId, expectedVersion, selfId);
            }

            if (successfulReads >= readQuorum && (localVerifiedStream != null || stagedFallbackFile != null)) {
                InputStream bodyStream = localVerifiedStream != null
                        ? localVerifiedStream
                        : peerObjectClient.openDeleteOnCloseStream(stagedFallbackFile);
                handedOff = true;
                return bodyStream;
            }

            throw new com.vault.common.exception.InsufficientQuorumException(
                    "Insufficient verified replicas available to meet read quorum (" + successfulReads + "/" + readQuorum + ")");
        } finally {
            if (!handedOff) {
                if (localVerifiedStream != null) {
                    try {
                        localVerifiedStream.close();
                    } catch (Exception ignored) {}
                }
                PeerObjectClient.deleteQuietly(stagedFallbackFile);
            }
        }
    }

    public ResponseEntity<?> getObject(String objectId, jakarta.servlet.http.HttpServletResponse servletResponse) {
        try {
            VerifiedObjectRead resolved = resolveVerifiedObject(objectId);
            if (resolved == null) {
                return com.vault.node.security.ErrorResponses.entity(
                        HttpStatus.NOT_FOUND, "NOT_FOUND", "Object not found");
            }

            ObjectMeta meta = resolved.meta();
            long expectedSize = meta.getSizeBytes() != null ? meta.getSizeBytes() : -1L;

            var builder = ResponseEntity.ok()
                    .header("X-Vault-Version", String.valueOf(meta.getVersion()))
                    .header("X-Vault-Checksum", meta.getChecksumSha256())
                    .header("X-Vault-Consistency-Mode", resolved.consistencyMode().name());
            if (expectedSize >= 0) {
                builder.header("Content-Length", String.valueOf(expectedSize));
            }
            return builder.body(new InputStreamResource(resolved.stream()));

        } catch (IllegalArgumentException e) {
            return com.vault.node.security.ErrorResponses.entity(
                    HttpStatus.BAD_REQUEST, "INVALID_REQUEST", e.getMessage());
        } catch (com.vault.common.exception.InsufficientQuorumException e) {
            log.warn("Insufficient quorum while reading object {}: {}", objectId, e.getMessage());
            return com.vault.node.security.ErrorResponses.entity(
                    HttpStatus.INTERNAL_SERVER_ERROR, "INSUFFICIENT_QUORUM", "Insufficient verified replicas available");
        } catch (MetadataIntegrityException e) {
            log.error("Metadata integrity check failed while reading object {}", objectId);
            return com.vault.node.security.ErrorResponses.entity(
                    HttpStatus.INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", "Metadata integrity verification failed");
        } catch (Exception e) {
            log.error("Failed to read object {}", objectId, e);
            return com.vault.node.security.ErrorResponses.entity(
                    HttpStatus.INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", "Failed to read object");
        }
    }

    @RequestMapping(method = RequestMethod.HEAD, params = "key")
    public ResponseEntity<?> headObjectByQuery(@RequestParam("key") String objectId) {
        return headObject(objectId);
    }

    @RequestMapping(path = "/{*objectPath}", method = RequestMethod.HEAD)
    public ResponseEntity<?> headObjectByPath(@PathVariable String objectPath) {
        return headObject(normalizePathKey(objectPath));
    }

    public ResponseEntity<?> headObject(String objectId) {
        try {
            objectIdValidator.validateOrThrow(objectId);
            ObjectMeta meta = metadataService.findLatestActive(objectId);
            if (meta == null) {
                return ResponseEntity.status(HttpStatus.NOT_FOUND).build();
            }
            return ResponseEntity.ok()
                    .header("X-Vault-Version", String.valueOf(meta.getVersion()))
                    .header("X-Vault-Checksum", meta.getChecksumSha256())
                    .header("Content-Length", String.valueOf(meta.getSizeBytes()))
                    .build();
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().build();
        } catch (MetadataIntegrityException e) {
            log.error("Metadata integrity check failed on HEAD for object {}", objectId);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).build();
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).build();
        }
    }

    private void markLocalReplicaCorruptQuietly(String objectId, long version, UUID selfId) {
        try {
            replicaRepository.findById(new com.vault.node.model.ReplicaId(objectId, version, selfId))
                    .ifPresent(r -> {
                        if (r.getStatus() != com.vault.common.model.ReplicaStatus.CORRUPT) {
                            r.setStatus(com.vault.common.model.ReplicaStatus.CORRUPT);
                            replicaRepository.save(r);
                        }
                    });
        } catch (Exception ex) {
            log.warn("Failed marking corrupt replica row for {} v{} on {}: {}",
                    objectId, version, selfId, ex.getMessage());
        }
    }

    private void markLocalChunkCorruptQuietly(String objectId, long version, int chunkIndex, UUID selfId) {
        try {
            if (objectChunkReplicaRepository != null) {
                objectChunkReplicaRepository
                        .findById(new com.vault.node.model.ObjectChunkReplicaId(objectId, version, chunkIndex, selfId))
                        .ifPresent(cr -> {
                            if (cr.getStatus() != com.vault.common.model.ReplicaStatus.CORRUPT) {
                                cr.setStatus(com.vault.common.model.ReplicaStatus.CORRUPT);
                                objectChunkReplicaRepository.save(cr);
                            }
                        });
            }
            markLocalReplicaCorruptQuietly(objectId, version, selfId);
        } catch (Exception ex) {
            log.warn("Failed marking corrupt chunk replica row for {} v{} c{} on {}: {}",
                    objectId, version, chunkIndex, selfId, ex.getMessage());
        }
    }

    public ResponseEntity<?> inspectObject(String objectId) {
        try {
            objectIdValidator.validateOrThrow(objectId);
            ObjectMeta meta = metadataService.findLatestActive(objectId);
            if (meta == null) {
                return com.vault.node.security.ErrorResponses.entity(
                        HttpStatus.NOT_FOUND, "NOT_FOUND", "Object not found or tombstoned");
            }

            int expected = switch (meta.getDurabilityTier()) {
                case CRITICAL -> 5;
                case STANDARD -> 3;
                case TEMPORARY -> 1;
            };

            var wholeReplicas = replicaRepository.findByObjectIdAndVersion(objectId, meta.getVersion());
            boolean chunked = meta.getChunkCount() != null && meta.getChunkCount() > 1;
            int chunkCount = chunked ? meta.getChunkCount() : 1;

            List<Map<String, Object>> locations;
            int actualReplicas;
            long healthyReplicas;
            if (chunked && objectChunkReplicaRepository != null) {
                var chunkReplicas = objectChunkReplicaRepository.findByObjectIdAndVersion(objectId, meta.getVersion());
                Map<UUID, Long> healthyByNode = new LinkedHashMap<>();
                Map<UUID, Long> anyByNode = new LinkedHashMap<>();
                for (var cr : chunkReplicas) {
                    anyByNode.merge(cr.getNodeId(), 1L, Long::sum);
                    if (cr.getStatus() == com.vault.common.model.ReplicaStatus.HEALTHY) {
                        healthyByNode.merge(cr.getNodeId(), 1L, Long::sum);
                    }
                }
                locations = new java.util.ArrayList<>();
                long fullHealthyCount = 0L;
                for (Map.Entry<UUID, Long> entry : anyByNode.entrySet()) {
                    UUID nodeId = entry.getKey();
                    long healthyChunks = healthyByNode.getOrDefault(nodeId, 0L);
                    boolean fullHealthy = healthyChunks >= chunkCount;
                    if (fullHealthy) {
                        fullHealthyCount++;
                    }
                    String addr = nodeRegistryService.findNode(nodeId).map(Node::getAddress).orElse("");
                    locations.add(Map.of(
                            "nodeId", nodeId.toString(),
                            "address", addr,
                            "checksum", meta.getChecksumSha256(),
                            "status", fullHealthy ? com.vault.common.model.ReplicaStatus.HEALTHY.name()
                                    : com.vault.common.model.ReplicaStatus.CORRUPT.name(),
                            "healthyChunks", healthyChunks,
                            "expectedChunks", chunkCount,
                            "verified", fullHealthy
                    ));
                }
                actualReplicas = anyByNode.size();
                healthyReplicas = fullHealthyCount;
            } else {
                actualReplicas = wholeReplicas.size();
                healthyReplicas = wholeReplicas.stream()
                        .filter(r -> r.getStatus() == com.vault.common.model.ReplicaStatus.HEALTHY)
                        .count();
                locations = wholeReplicas.stream().map(r -> {
                    String addr = nodeRegistryService.findNode(r.getNodeId()).map(Node::getAddress).orElse("");
                    return Map.<String, Object>of(
                            "nodeId", r.getNodeId().toString(),
                            "address", addr,
                            "checksum", r.getChecksumSha256(),
                            "status", r.getStatus().name(),
                            "verified", r.getStatus() == com.vault.common.model.ReplicaStatus.HEALTHY
                    );
                }).toList();
            }

            return ResponseEntity.ok(Map.ofEntries(
                Map.entry("objectId", meta.getObjectId()),
                Map.entry("version", meta.getVersion()),
                Map.entry("sizeBytes", meta.getSizeBytes()),
                Map.entry("checksumSha256", meta.getChecksumSha256()),
                Map.entry("durabilityTier", meta.getDurabilityTier().name()),
                Map.entry("chunked", chunked),
                Map.entry("chunkCount", chunkCount),
                Map.entry("expectedReplicas", expected),
                Map.entry("actualReplicas", actualReplicas),
                Map.entry("healthyReplicas", healthyReplicas),
                Map.entry("degradedPlacement", healthyReplicas < expected),
                Map.entry("replicaLocations", locations),
                Map.entry("storagePath", localStorageService.getRelativePath(objectId, meta.getVersion())),
                Map.entry("status", meta.getStatus().name()),
                Map.entry("createdAt", meta.getCreatedAt() != null ? meta.getCreatedAt().toString() : "")
            ));
        } catch (IllegalArgumentException e) {
            return com.vault.node.security.ErrorResponses.entity(HttpStatus.BAD_REQUEST, "INVALID_REQUEST", e.getMessage());
        } catch (MetadataIntegrityException e) {
            log.error("Metadata integrity check failed while inspecting object {}", objectId);
            return com.vault.node.security.ErrorResponses.entity(
                    HttpStatus.INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", "Metadata integrity verification failed");
        } catch (Exception e) {
            log.error("Failed to inspect object {}", objectId, e);
            return com.vault.node.security.ErrorResponses.entity(
                    HttpStatus.INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", "Failed to inspect object");
        }
    }

    @GetMapping
    public ResponseEntity<?> listObjects(
            @RequestParam(required = false, defaultValue = "") String prefix,
            @RequestParam(required = false, defaultValue = "100") int limit,
            @RequestParam(required = false, defaultValue = "0") int page) {
        try {
            int effectiveLimit = Math.min(Math.max(limit, 1), 1000);
            int effectivePage = Math.max(page, 0);
            var resultPage = metadataService.listObjects(prefix, effectiveLimit, effectivePage);
            var results = resultPage.getContent().stream()
                .map(meta -> {
                    boolean chunked = meta.getChunkCount() != null && meta.getChunkCount() > 1;
                    Map<String, Object> item = new LinkedHashMap<>();
                    item.put("objectId", meta.getObjectId());
                    item.put("version", meta.getVersion());
                    item.put("size", meta.getSizeBytes());
                    item.put("checksum", meta.getChecksumSha256());
                    item.put("tier", meta.getDurabilityTier().name());
                    item.put("chunked", chunked);
                    item.put("chunkCount", chunked ? meta.getChunkCount() : 1);
                    item.put("contentType", meta.getContentType() != null ? meta.getContentType() : "application/octet-stream");
                    item.put("createdAt", meta.getCreatedAt() != null ? meta.getCreatedAt().toString() : "");
                    return item;
                }).toList();
            return ResponseEntity.ok(Map.of(
                "objects", results,
                "total", resultPage.getTotalElements(),
                "page", resultPage.getNumber(),
                "totalPages", resultPage.getTotalPages()
            ));
        } catch (MetadataIntegrityException e) {
            log.error("Metadata integrity check failed while listing objects with prefix '{}'", prefix);
            return com.vault.node.security.ErrorResponses.entity(
                    HttpStatus.INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", "Metadata integrity verification failed");
        } catch (Exception e) {
            return com.vault.node.security.ErrorResponses.entity(
                    HttpStatus.INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", "Failed to list objects");
        }
    }

    @DeleteMapping(params = "key")
    public ResponseEntity<?> deleteObjectByQuery(@RequestParam("key") String objectId) {
        return deleteObject(objectId);
    }

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.vault.node.service.AuditEventService auditEventService;

    private void recordObjectDeleteAudit(String objectId) {
        if (auditEventService == null) {
            return;
        }
        String actorId = null;
        var attrs = org.springframework.web.context.request.RequestContextHolder.getRequestAttributes();
        if (attrs instanceof org.springframework.web.context.request.ServletRequestAttributes sra) {
            Object attr = sra.getRequest().getAttribute(com.vault.node.security.ApiKeyFilter.REQUEST_API_KEY_ID_ATTR);
            actorId = attr != null ? attr.toString() : null;
        }
        auditEventService.record(actorId, "OBJECT_DELETE", "OBJECT", objectId, "SUCCESS", null);
    }

    @DeleteMapping("/{*objectPath}")
    public ResponseEntity<?> deleteObjectByPath(@PathVariable String objectPath) {
        return deleteObject(normalizePathKey(objectPath));
    }

    public ResponseEntity<?> deleteObject(String objectId) {
        try {
            objectIdValidator.validateOrThrow(objectId);
            
            // Phase 2: Redirect to leader if not leader
            if (!nodeState.isLeader()) {
                String leaderAddr = nodeState.getLeaderAddress();
                if (leaderAddr == null) {
                    return com.vault.node.security.ErrorResponses.entity(
                            HttpStatus.SERVICE_UNAVAILABLE, "SERVICE_UNAVAILABLE", "No leader - retry later");
                }
                URI redirectUri = UriComponentsBuilder.fromHttpUrl("http://" + leaderAddr + "/api/v1/objects")
                        .queryParam("key", objectId)
                        .build()
                        .encode()
                        .toUri();
                return ResponseEntity.status(HttpStatus.TEMPORARY_REDIRECT)
                        .location(redirectUri)
                        .header("X-Vault-Leader-Address", leaderAddr)
                        .build();
            }

            objectService.delete(objectId);
            vaultMetrics.incrementDeletes();
            recordObjectDeleteAudit(objectId);
            return ResponseEntity.noContent().build();
            
        } catch (com.vault.node.service.RetentionPolicyViolationException e) {
            return com.vault.node.security.ErrorResponses.entity(HttpStatus.FORBIDDEN, "RETENTION_LOCKED", e.getMessage());
        } catch (IllegalArgumentException e) {
            return com.vault.node.security.ErrorResponses.entity(HttpStatus.BAD_REQUEST, "INVALID_REQUEST", e.getMessage());
        } catch (com.vault.common.exception.StaleLeaderException e) {
            return com.vault.node.security.ErrorResponses.entity(HttpStatus.CONFLICT, "STALE_LEADER", e.getMessage());
        } catch (MetadataIntegrityException e) {
            log.error("Metadata integrity check failed while deleting object {}", objectId);
            return com.vault.node.security.ErrorResponses.entity(
                    HttpStatus.INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", "Metadata integrity verification failed");
        } catch (Exception e) {
            log.error("Failed to delete object {}", objectId, e);
            if (e instanceof com.vault.common.exception.InsufficientQuorumException) {
                return com.vault.node.security.ErrorResponses.entity(
                        HttpStatus.INSUFFICIENT_STORAGE, "INSUFFICIENT_QUORUM", "Insufficient verified replicas available");
            }
            return com.vault.node.security.ErrorResponses.entity(
                    HttpStatus.INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", "Failed to delete object");
        }
    }
}
