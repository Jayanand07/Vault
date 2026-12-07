package com.vault.node.controller;

import com.vault.common.dto.WriteResult;
import com.vault.common.exception.InsufficientQuorumException;
import com.vault.common.exception.StaleLeaderException;
import com.vault.common.model.DurabilityTier;
import com.vault.node.election.NodeState;
import com.vault.node.security.MetadataIntegrityException;
import com.vault.node.security.ObjectIdValidator;
import com.vault.node.service.ObjectService;
import com.vault.node.service.UploadSpooler;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Map;

/**
 * Internal leader-only endpoints used when follower nodes transparently forward
 * already-authenticated S3 writes and deletes to the elected leader over the private port.
 */
@RestController
@RequestMapping("/internal")
@RequiredArgsConstructor
@Slf4j
public class InternalS3ForwardController {

    private final ObjectService objectService;
    private final UploadSpooler uploadSpooler;
    private final ObjectIdValidator validator;
    private final NodeState nodeState;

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
            HttpServletRequest request) {
        if (!isAuthorized(secret)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        if (!nodeState.isLeader()) {
            return ResponseEntity.status(HttpStatus.CONFLICT)
                    .body(Map.of("error", "Target node is no longer leader"));
        }
        Path tempFile = null;
        try {
            validator.validateOrThrow(objectId);
            tempFile = uploadSpooler.spoolStreamBounded(request.getInputStream(), "vault-s3-fwd-");
            WriteResult result = objectService.put(objectId, tempFile, DurabilityTier.STANDARD, contentType, etag);
            return ResponseEntity.ok(Map.of(
                    "objectId", objectId,
                    "sha256", result.getChecksumSha256(),
                    "size", result.getSizeBytes()));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));
        } catch (UploadSpooler.PayloadTooLargeException e) {
            return ResponseEntity.status(HttpStatus.PAYLOAD_TOO_LARGE).body(Map.of("error", e.getMessage()));
        } catch (StaleLeaderException e) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("error", e.getMessage()));
        } catch (InsufficientQuorumException e) {
            return ResponseEntity.status(HttpStatus.INSUFFICIENT_STORAGE).body(Map.of("error", e.getMessage()));
        } catch (MetadataIntegrityException e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(Map.of("error", "Metadata integrity failure"));
        } catch (Exception e) {
            log.error("Forwarded S3 PUT failed for {}", objectId, e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(Map.of("error", e.getMessage()));
        } finally {
            if (tempFile != null) {
                try {
                    Files.deleteIfExists(tempFile);
                } catch (Exception ignored) {}
            }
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
            return ResponseEntity.noContent().build();
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));
        } catch (StaleLeaderException e) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("error", e.getMessage()));
        } catch (InsufficientQuorumException e) {
            return ResponseEntity.status(HttpStatus.INSUFFICIENT_STORAGE).body(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            log.error("Forwarded S3 DELETE failed for {}", objectId, e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(Map.of("error", e.getMessage()));
        }
    }
}
