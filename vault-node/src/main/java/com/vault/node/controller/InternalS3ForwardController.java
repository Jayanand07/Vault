package com.vault.node.controller;

import com.vault.common.dto.WriteResult;
import com.vault.common.exception.InsufficientQuorumException;
import com.vault.common.exception.StaleLeaderException;
import com.vault.common.model.DurabilityTier;
import com.vault.node.election.NodeState;
import com.vault.node.security.MetadataIntegrityException;
import com.vault.node.security.ObjectIdValidator;
import com.vault.node.service.ObjectService;
import com.vault.node.service.S3MultipartService;
import com.vault.node.service.UploadSpooler;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Map;

/**
 * Internal leader-only endpoints used when follower nodes transparently forward
 * already-authenticated S3 writes, deletes, and multipart calls to the elected leader.
 */
@RestController
@RequestMapping("/internal")
@RequiredArgsConstructor
@Slf4j
public class InternalS3ForwardController {

    private final ObjectService objectService;
    private final S3MultipartService s3MultipartService;
    private final UploadSpooler uploadSpooler;
    private final ObjectIdValidator validator;
    private final NodeState nodeState;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.vault.node.metrics.VaultMetrics vaultMetrics;

    @Value("${vault.cluster.node-secret}")
    private String nodeSecret;

    @Value("${vault.cluster.previous-node-secrets:}")
    private String previousNodeSecretsString = "";

    private boolean isAuthorized(String secret) {
        if (secret == null || secret.isEmpty()) {
            return false;
        }
        byte[] incoming = secret.getBytes(StandardCharsets.UTF_8);
        if (nodeSecret != null && !nodeSecret.isEmpty()
                && MessageDigest.isEqual(nodeSecret.getBytes(StandardCharsets.UTF_8), incoming)) {
            return true;
        }
        if (previousNodeSecretsString != null && !previousNodeSecretsString.isBlank()) {
            for (String prev : previousNodeSecretsString.split(",")) {
                String trimmed = prev.trim();
                if (!trimmed.isEmpty()
                        && MessageDigest.isEqual(trimmed.getBytes(StandardCharsets.UTF_8), incoming)) {
                    return true;
                }
            }
        }
        return false;
    }

    @PostMapping("/s3-put")
    public ResponseEntity<?> forwardPut(
            @RequestHeader("X-Vault-Node-Secret") String secret,
            @RequestHeader("X-Vault-Object-Id") String objectId,
            @RequestHeader(value = "X-Vault-S3-Content-Type", required = false) String contentType,
            @RequestHeader(value = "X-Vault-S3-Etag", required = false) String etag,
            @RequestHeader(value = "X-Vault-Credential-Id", required = false) String credentialId,
            HttpServletRequest request) {
        if (!isAuthorized(secret)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        if (!nodeState.isLeader()) {
            return ResponseEntity.status(HttpStatus.CONFLICT)
                    .body(Map.of("error", "Target node is no longer leader"));
        }
        try {
            validator.validateOrThrow(objectId);
            MessageDigest md5Digest = MessageDigest.getInstance("MD5");
            java.security.DigestInputStream md5In =
                    new java.security.DigestInputStream(request.getInputStream(), md5Digest);
            WriteResult result = ObjectService.withWriteContext(
                    contentType,
                    etag,
                    () -> java.util.HexFormat.of().formatHex(md5Digest.digest()),
                    credentialId,
                    () -> objectService.putStreaming(objectId, md5In, DurabilityTier.STANDARD, contentType, etag));
            if (vaultMetrics != null) {
                vaultMetrics.incrementWrites();
            }
            return ResponseEntity.ok(Map.of(
                    "objectId", objectId,
                    "sha256", result.getChecksumSha256(),
                    "size", result.getSizeBytes()));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));
        } catch (UploadSpooler.PayloadTooLargeException e) {
            return ResponseEntity.status(HttpStatus.PAYLOAD_TOO_LARGE).body(Map.of("error", e.getMessage()));
        } catch (UploadSpooler.StorageQuotaExceededException e) {
            return ResponseEntity.status(HttpStatus.INSUFFICIENT_STORAGE).body(Map.of("error", e.getMessage()));
        } catch (StaleLeaderException e) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("error", e.getMessage()));
        } catch (InsufficientQuorumException e) {
            return ResponseEntity.status(HttpStatus.INSUFFICIENT_STORAGE).body(Map.of("error", e.getMessage()));
        } catch (MetadataIntegrityException e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(Map.of("error", "Metadata integrity failure"));
        } catch (Exception e) {
            log.error("Forwarded S3 PUT failed for {}", objectId, e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(Map.of("error", "Internal server error"));
        }
    }

    @DeleteMapping("/s3-delete")
    public ResponseEntity<?> forwardDelete(
            @RequestHeader("X-Vault-Node-Secret") String secret,
            @RequestHeader("X-Vault-Object-Id") String objectId) {
        if (!isAuthorized(secret)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        if (!nodeState.isLeader()) {
            return ResponseEntity.status(HttpStatus.CONFLICT)
                    .body(Map.of("error", "Target node is no longer leader"));
        }
        try {
            validator.validateOrThrow(objectId);
            objectService.delete(objectId);
            if (vaultMetrics != null) {
                vaultMetrics.incrementDeletes();
            }
            return ResponseEntity.noContent().build();
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));
        } catch (StaleLeaderException e) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("error", e.getMessage()));
        } catch (InsufficientQuorumException e) {
            return ResponseEntity.status(HttpStatus.INSUFFICIENT_STORAGE).body(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            log.error("Forwarded S3 DELETE failed for {}", objectId, e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(Map.of("error", "Internal server error"));
        }
    }

    @PostMapping("/s3-multipart/create")
    public ResponseEntity<?> forwardMultipartCreate(
            @RequestHeader("X-Vault-Node-Secret") String secret,
            @RequestHeader("X-Vault-S3-Bucket") String bucket,
            @RequestHeader("X-Vault-Object-Id") String objectId,
            @RequestHeader(value = "X-Vault-S3-Content-Type", required = false) String contentType,
            @RequestHeader(value = "X-Vault-Credential-Id", required = false) String credentialId) {
        if (!isAuthorized(secret)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        if (!nodeState.isLeader()) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("error", "Target node is no longer leader"));
        }
        String uploadId = s3MultipartService.initiateUpload(bucket, objectId, contentType, credentialId);
        return ResponseEntity.ok(Map.of("uploadId", uploadId));
    }

    @PostMapping("/s3-multipart/part")
    public ResponseEntity<?> forwardMultipartPart(
            @RequestHeader("X-Vault-Node-Secret") String secret,
            @RequestHeader("X-Vault-Object-Id") String objectId,
            @RequestHeader("X-Vault-S3-Upload-Id") String uploadId,
            @RequestHeader("X-Vault-S3-Part-Number") int partNumber,
            @RequestHeader(value = "X-Vault-S3-Etag", required = false) String md5Hex,
            @RequestHeader(value = "X-Vault-S3-Sha256", required = false) String sha256Hex,
            HttpServletRequest request) {
        if (!isAuthorized(secret)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        if (!nodeState.isLeader()) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("error", "Target node is no longer leader"));
        }
        try {
            String etag = s3MultipartService.stagePartStreaming(
                    objectId, uploadId, partNumber, request.getInputStream(), null);
            return ResponseEntity.ok(Map.of("etag", etag));
        } catch (S3MultipartService.MultipartException e) {
            return ResponseEntity.status(e.status()).body(Map.of("code", e.s3Code(), "error", e.getMessage()));
        } catch (UploadSpooler.PayloadTooLargeException e) {
            return ResponseEntity.status(HttpStatus.PAYLOAD_TOO_LARGE).body(Map.of("code", "EntityTooLarge", "error", e.getMessage()));
        } catch (UploadSpooler.StorageQuotaExceededException e) {
            return ResponseEntity.status(HttpStatus.INSUFFICIENT_STORAGE).body(Map.of("code", "InsufficientStorage", "error", e.getMessage()));
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(Map.of("error", "Internal server error"));
        }
    }

    @PostMapping("/s3-multipart/complete")
    public ResponseEntity<?> forwardMultipartComplete(
            @RequestHeader("X-Vault-Node-Secret") String secret,
            @RequestHeader("X-Vault-S3-Bucket") String bucket,
            @RequestHeader("X-Vault-S3-Key") String key,
            @RequestHeader("X-Vault-Object-Id") String objectId,
            @RequestHeader("X-Vault-S3-Upload-Id") String uploadId,
            @RequestBody byte[] xmlBody) {
        if (!isAuthorized(secret)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        if (!nodeState.isLeader()) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("error", "Target node is no longer leader"));
        }
        try {
            var completed = s3MultipartService.completeUpload(bucket, key, objectId, uploadId, xmlBody);
            if (vaultMetrics != null) {
                vaultMetrics.incrementWrites();
            }
            return ResponseEntity.ok(Map.of("etag", completed.etag()));
        } catch (S3MultipartService.MultipartException e) {
            return ResponseEntity.status(e.status()).body(Map.of("code", e.s3Code(), "error", e.getMessage()));
        } catch (UploadSpooler.PayloadTooLargeException e) {
            return ResponseEntity.status(HttpStatus.PAYLOAD_TOO_LARGE).body(Map.of("code", "EntityTooLarge", "error", e.getMessage()));
        } catch (UploadSpooler.StorageQuotaExceededException e) {
            return ResponseEntity.status(HttpStatus.INSUFFICIENT_STORAGE).body(Map.of("code", "InsufficientStorage", "error", e.getMessage()));
        } catch (StaleLeaderException e) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("error", e.getMessage()));
        } catch (InsufficientQuorumException e) {
            return ResponseEntity.status(HttpStatus.INSUFFICIENT_STORAGE).body(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            log.error("Forwarded multipart complete failed for {}", uploadId, e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(Map.of("error", "Internal server error"));
        }
    }

    @DeleteMapping("/s3-multipart/abort")
    public ResponseEntity<?> forwardMultipartAbort(
            @RequestHeader("X-Vault-Node-Secret") String secret,
            @RequestHeader("X-Vault-Object-Id") String objectId,
            @RequestHeader("X-Vault-S3-Upload-Id") String uploadId) {
        if (!isAuthorized(secret)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        if (!nodeState.isLeader()) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("error", "Target node is no longer leader"));
        }
        try {
            s3MultipartService.abortUpload(objectId, uploadId);
            return ResponseEntity.noContent().build();
        } catch (S3MultipartService.MultipartException e) {
            return ResponseEntity.status(e.status()).body(Map.of("code", e.s3Code(), "error", e.getMessage()));
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(Map.of("error", "Internal server error"));
        }
    }
}
