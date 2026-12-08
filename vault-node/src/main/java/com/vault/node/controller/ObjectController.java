package com.vault.node.controller;

import com.vault.common.dto.WriteResult;
import com.vault.common.model.DurabilityTier;
import com.vault.common.util.ChecksumUtil;
import com.vault.node.election.NodeState;
import com.vault.node.model.Node;
import com.vault.node.model.ObjectMeta;
import com.vault.node.placement.ConsistentHashRing;
import com.vault.node.security.ApiKeyFilter;
import com.vault.node.security.MetadataIntegrityException;
import com.vault.node.security.ObjectIdValidator;
import com.vault.node.service.*;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import java.nio.file.Files;
import java.nio.file.Path;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.io.InputStreamResource;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.util.UriComponentsBuilder;

import java.io.InputStream;
import java.net.URI;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

@RestController
@RequestMapping("/api/v1/objects")
@RequiredArgsConstructor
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

    @org.springframework.beans.factory.annotation.Value("${vault.cluster.node-secret}")
    private String nodeSecret;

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

        Path tempFile = null;
        try {
            objectIdValidator.validateOrThrow(objectId);
            tempFile = uploadSpooler.spoolBounded(request, "vault-native-upload-", true);
            String apiKeyId = (String) request.getAttribute(ApiKeyFilter.REQUEST_API_KEY_ID_ATTR);
            String canonicalTarget = request.getRequestURI()
                    + (request.getQueryString() != null ? "?" + request.getQueryString() : "");
            return putObject(objectId, idempotencyKey, tier, tempFile, apiKeyId, request.getMethod(), canonicalTarget);
        } catch (IllegalArgumentException e) {
            return com.vault.node.security.ErrorResponses.entity(HttpStatus.BAD_REQUEST, "INVALID_REQUEST", e.getMessage());
        } catch (UploadSpooler.UnsupportedUploadMediaTypeException e) {
            return com.vault.node.security.ErrorResponses.entity(HttpStatus.UNSUPPORTED_MEDIA_TYPE, "UNSUPPORTED_MEDIA_TYPE", e.getMessage());
        } catch (UploadSpooler.PayloadTooLargeException e) {
            return com.vault.node.security.ErrorResponses.entity(HttpStatus.PAYLOAD_TOO_LARGE, "PAYLOAD_TOO_LARGE", e.getMessage());
        } catch (Exception e) {
            log.error("Failed to spool upload", e);
            return com.vault.node.security.ErrorResponses.entity(HttpStatus.INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", "Failed to process upload");
        } finally {
            if (tempFile != null) {
                try {
                    Files.deleteIfExists(tempFile);
                } catch (Exception ignore) {}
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

            // Phase 7: Compute consistency mode
            com.vault.common.model.ConsistencyMode mode = adaptiveConsistencyEngine.determineConsistency(tier);

            // Process write via ObjectService while keeping the idempotency lease refreshed
            WriteResult result;
            final Thread uploadThread = Thread.currentThread();
            final java.util.concurrent.atomic.AtomicBoolean leaseRefreshFailed =
                    new java.util.concurrent.atomic.AtomicBoolean(false);
            ScheduledExecutorService leaseRefresher = null;
            if (idempotencyClaimed && claimedOwnerToken != null) {
                long intervalMs = Math.max(50L, idempotencyService.getLeaseMs() / 3);
                final String scoped = claimedScopedKey;
                final String token = claimedOwnerToken;
                leaseRefresher = Executors.newSingleThreadScheduledExecutor(r -> {
                    Thread t = new Thread(r, "vault-idempotency-lease");
                    t.setDaemon(true);
                    return t;
                });
                leaseRefresher.scheduleAtFixedRate(
                        () -> {
                            try {
                                boolean refreshed = idempotencyService.refreshLease(scoped, token);
                                if (!refreshed && leaseRefreshFailed.compareAndSet(false, true)) {
                                    log.warn("Idempotency lease refresh returned false for {}; aborting upload", scoped);
                                    uploadThread.interrupt();
                                }
                            } catch (Exception ex) {
                                if (leaseRefreshFailed.compareAndSet(false, true)) {
                                    log.warn("Failed to refresh idempotency lease for {}; aborting upload", scoped, ex);
                                    uploadThread.interrupt();
                                }
                            }
                        },
                        intervalMs,
                        intervalMs,
                        TimeUnit.MILLISECONDS);
            }
            try {
                result = (contentType == null && etag == null)
                        ? objectService.put(objectId, tempFile, tier)
                        : ObjectService.withWriteMetadata(contentType, etag,
                                () -> objectService.put(objectId, tempFile, tier));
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
                if (leaseRefresher != null) {
                    leaseRefresher.shutdownNow();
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

        } catch (IllegalArgumentException e) {
            if (idempotencyClaimed) {
                idempotencyService.releaseKey(claimedScopedKey, claimedOwnerToken);
            }
            return com.vault.node.security.ErrorResponses.entity(HttpStatus.BAD_REQUEST, "INVALID_REQUEST", e.getMessage());
        } catch (com.vault.common.exception.StaleLeaderException e) {
            if (idempotencyClaimed) {
                idempotencyService.releaseKey(claimedScopedKey, claimedOwnerToken);
            }
            return com.vault.node.security.ErrorResponses.entity(HttpStatus.CONFLICT, "STALE_LEADER", e.getMessage());
        } catch (com.vault.common.exception.InsufficientQuorumException e) {
            if (idempotencyClaimed) {
                idempotencyService.releaseKey(claimedScopedKey, claimedOwnerToken);
            }
            return com.vault.node.security.ErrorResponses.entity(HttpStatus.INSUFFICIENT_STORAGE, "INSUFFICIENT_QUORUM", e.getMessage());
        } catch (MetadataIntegrityException e) {
            if (idempotencyClaimed) {
                idempotencyService.releaseKey(claimedScopedKey, claimedOwnerToken);
            }
            log.error("Metadata integrity check failed while storing object {}", objectId);
            return com.vault.node.security.ErrorResponses.entity(
                    HttpStatus.INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", "Metadata integrity verification failed");
        } catch (Exception e) {
            log.error("Failed to store object {}", objectId, e);
            if (idempotencyClaimed) {
                idempotencyService.releaseKey(claimedScopedKey, claimedOwnerToken);
            }
            return com.vault.node.security.ErrorResponses.entity(
                    HttpStatus.INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", "Failed to store object");
        }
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
            return ResponseEntity.badRequest().body(Map.of("error", "Query parameter 'key' is required for /inspect"));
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
        objectIdValidator.validateOrThrow(objectId);

        ObjectMeta meta = metadataService.findLatestActive(objectId);
        if (meta == null) {
            return null;
        }

        long expectedVersion = meta.getVersion();
        String expectedChecksum = meta.getChecksumSha256();
        long expectedSize = meta.getSizeBytes() != null ? meta.getSizeBytes() : -1L;
        UUID selfId = nodeRegistryService.getSelfNodeId();

        com.vault.common.model.ConsistencyMode mode = adaptiveConsistencyEngine.determineConsistency(meta.getDurabilityTier());
        int readQuorum = mode == com.vault.common.model.ConsistencyMode.STRONG ? (meta.getDurabilityTier().getN() / 2) + 1 : 1;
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

            if (successfulReads >= readQuorum && (localVerifiedStream != null || stagedFallbackFile != null)) {
                vaultMetrics.incrementReads();
                InputStream bodyStream = localVerifiedStream != null
                        ? localVerifiedStream
                        : peerObjectClient.openDeleteOnCloseStream(stagedFallbackFile);
                handedOff = true;
                return new VerifiedObjectRead(meta, bodyStream, mode);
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
            return com.vault.node.security.ErrorResponses.entity(
                    HttpStatus.INTERNAL_SERVER_ERROR, "INSUFFICIENT_QUORUM", e.getMessage());
        } catch (MetadataIntegrityException e) {
            log.error("Metadata integrity check failed while reading object {}", objectId);
            return com.vault.node.security.ErrorResponses.entity(
                    HttpStatus.INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", "Metadata integrity verification failed");
        } catch (Exception e) {
            log.error("Failed to read object {}", objectId, e);
            return com.vault.node.security.ErrorResponses.entity(
                    HttpStatus.INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", e.getMessage());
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

    public ResponseEntity<?> inspectObject(String objectId) {
        try {
            objectIdValidator.validateOrThrow(objectId);
            ObjectMeta meta = metadataService.findLatestActive(objectId);
            if (meta == null) {
                return com.vault.node.security.ErrorResponses.entity(
                        HttpStatus.NOT_FOUND, "NOT_FOUND", "Object not found or tombstoned");
            }

            var replicas = replicaRepository.findByObjectIdAndVersion(objectId, meta.getVersion());
            int expected = switch (meta.getDurabilityTier()) {
                case CRITICAL -> 5;
                case STANDARD -> 3;
                case TEMPORARY -> 1;
            };

            long healthyReplicas = replicas.stream()
                    .filter(r -> r.getStatus() == com.vault.common.model.ReplicaStatus.HEALTHY)
                    .count();

            var locations = replicas.stream().map(r -> Map.of(
                "nodeId", r.getNodeId().toString(),
                "checksum", r.getChecksumSha256(),
                "status", r.getStatus().name(),
                "verified", r.getStatus() == com.vault.common.model.ReplicaStatus.HEALTHY
            )).toList();

            return ResponseEntity.ok(Map.ofEntries(
                Map.entry("objectId", meta.getObjectId()),
                Map.entry("version", meta.getVersion()),
                Map.entry("sizeBytes", meta.getSizeBytes()),
                Map.entry("checksumSha256", meta.getChecksumSha256()),
                Map.entry("durabilityTier", meta.getDurabilityTier().name()),
                Map.entry("expectedReplicas", expected),
                Map.entry("actualReplicas", replicas.size()),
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
                    HttpStatus.INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", e.getMessage());
        }
    }

    @GetMapping
    public ResponseEntity<?> listObjects(
            @RequestParam(required = false, defaultValue = "") String prefix,
            @RequestParam(required = false, defaultValue = "100") int limit) {
        try {
            int effectiveLimit = Math.min(Math.max(limit, 1), 1000);
            var page = metadataService.listObjects(prefix, effectiveLimit);
            var results = page.getContent().stream()
                .map(meta -> Map.of(
                    "objectId", meta.getObjectId(),
                    "size", meta.getSizeBytes(),
                    "checksum", meta.getChecksumSha256(),
                    "tier", meta.getDurabilityTier().name()
                )).toList();
            return ResponseEntity.ok(Map.of(
                "objects", results,
                "total", page.getTotalElements(),
                "page", page.getNumber()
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
            return ResponseEntity.noContent().build();
            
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
                        HttpStatus.INSUFFICIENT_STORAGE, "INSUFFICIENT_QUORUM", e.getMessage());
            }
            return com.vault.node.security.ErrorResponses.entity(
                    HttpStatus.INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", e.getMessage());
        }
    }
}
