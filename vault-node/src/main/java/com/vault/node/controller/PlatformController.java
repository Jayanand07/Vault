package com.vault.node.controller;

import com.vault.node.election.NodeState;
import com.vault.node.model.BucketLifecycleRule;
import com.vault.node.model.ObjectMeta;
import com.vault.node.model.Tenant;
import com.vault.node.security.ApiKeyFilter;
import com.vault.node.security.ErrorResponses;
import com.vault.node.security.ObjectIdValidator;
import com.vault.node.service.AuditEventService;
import com.vault.node.service.ObjectService;
import com.vault.node.service.PlatformService;
import com.vault.node.service.RetentionPolicyViolationException;
import com.vault.node.service.UploadSpooler;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.OffsetDateTime;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * REST endpoints for GCS/Drive-style platform features: version history &amp; Trash restore,
 * custom metadata &amp; search, WORM retention / legal hold, offline-sync delta feed,
 * tenant registry, and bucket lifecycle rules.
 */
@RestController
@RequestMapping("/api/v1")
@RequiredArgsConstructor
@Slf4j
public class PlatformController {

    public record RetentionRequest(OffsetDateTime retentionUntil, Boolean legalHold) {}

    public record CreateTenantRequest(String slug, String name, String planTier, Long quotaBytes) {}

    public record CreateLifecycleRuleRequest(String prefix, Integer expireAfterDays, Integer keepLastVersions) {}

    public record SoftDeleteRequest(Integer retentionDays) {}

    private final PlatformService platformService;
    private final ObjectController objectController;
    private final ObjectService objectService;
    private final ObjectIdValidator objectIdValidator;
    private final UploadSpooler uploadSpooler;
    private final NodeState nodeState;

    @Autowired(required = false)
    private AuditEventService auditEventService;

    @Autowired(required = false)
    private com.vault.node.security.BucketAccessGuard bucketAccessGuard;

    @GetMapping("/buckets")
    public ResponseEntity<List<Map<String, Object>>> listBuckets(HttpServletRequest request) {
        boolean unrestricted = bucketAccessGuard == null || bucketAccessGuard.isUnrestricted(request);
        String ownerId = resolveCallerOwner(request);
        List<Map<String, Object>> out = platformService.listBucketsForOwner(ownerId, unrestricted).stream()
                .map(b -> {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("name", b.getName());
                    m.put("ownerCredentialId", b.getOwnerCredentialId());
                    m.put("softDeleteRetentionDays", b.getSoftDeleteRetentionDays());
                    m.put("createdAt", b.getCreatedAt());
                    return m;
                })
                .toList();
        return ResponseEntity.ok(out);
    }

    @PutMapping("/buckets/{bucket}")
    public ResponseEntity<?> createBucket(@PathVariable String bucket, HttpServletRequest request) {
        String ownerId = resolveCallerOwner(request);
        try {
            var saved = platformService.createOrClaimBucket(bucket, ownerId, isAdmin(request));
            recordAudit(request, "BUCKET_CREATE", "BUCKET", bucket, "SUCCESS", "owner=" + ownerId);
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("name", saved.getName());
            m.put("ownerCredentialId", saved.getOwnerCredentialId());
            m.put("softDeleteRetentionDays", saved.getSoftDeleteRetentionDays());
            m.put("createdAt", saved.getCreatedAt());
            return ResponseEntity.status(HttpStatus.CREATED).body(m);
        } catch (RetentionPolicyViolationException e) {
            return ErrorResponses.entity(request, HttpStatus.FORBIDDEN, "FORBIDDEN", e.getMessage());
        }
    }

    @GetMapping("/platform/versions")
    public ResponseEntity<?> listVersions(@RequestParam("key") String objectId, HttpServletRequest request) {
        objectIdValidator.validateOrThrow(objectId);
        List<Map<String, Object>> versions = platformService.listVersions(objectId).stream()
                .map(PlatformController::toMetaMap)
                .toList();
        return ResponseEntity.ok(Map.of("objectId", objectId, "versions", versions));
    }

    @PostMapping("/platform/restore")
    public ResponseEntity<?> restoreVersion(
            @RequestParam("key") String objectId,
            @RequestParam("version") long version,
            HttpServletRequest request) {
        objectIdValidator.validateOrThrow(objectId);
        if (!nodeState.isLeader()) {
            String leaderAddr = nodeState.getLeaderAddress();
            if (leaderAddr == null) {
                return ErrorResponses.entity(request, HttpStatus.SERVICE_UNAVAILABLE,
                        "SERVICE_UNAVAILABLE", "No leader - retry later");
            }
            return ErrorResponses.entity(request, HttpStatus.CONFLICT,
                    "NOT_LEADER", "Restore must run on leader: " + leaderAddr);
        }

        ObjectMeta target = platformService.findActiveVersion(objectId, version);
        if (target == null) {
            return ErrorResponses.entity(request, HttpStatus.NOT_FOUND,
                    "NOT_FOUND", "Active version not found: " + objectId + " v" + version);
        }

        ObjectController.VerifiedObjectRead read = null;
        Path tempFile = null;
        try {
            read = objectController.resolveVerifiedObjectForMeta(target, 0L, -1L);
            long expectedSize = target.getSizeBytes() != null ? target.getSizeBytes() : 0L;
            uploadSpooler.validateDiskHeadroom(expectedSize);
            tempFile = uploadSpooler.createTempFile("vault-restore-", ".tmp");
            try (InputStream in = read.stream();
                 OutputStream out = Files.newOutputStream(
                         tempFile, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
                in.transferTo(out);
            }
            final Path restoreFile = tempFile;
            var result = com.vault.node.service.MetadataService.withObjectEventType(
                    "OBJECT_RESTORE",
                    () -> objectService.put(
                            objectId, restoreFile, target.getDurabilityTier(), target.getContentType(), target.getEtag()));
            recordAudit(request, "OBJECT_RESTORE", "OBJECT", objectId, "SUCCESS", "restoredFromVersion=" + version);
            return ResponseEntity.status(HttpStatus.CREATED).body(Map.of(
                    "objectId", objectId,
                    "restoredFromVersion", version,
                    "checksum", result.getChecksumSha256(),
                    "sizeBytes", result.getSizeBytes()));
        } catch (RetentionPolicyViolationException e) {
            return ErrorResponses.entity(request, HttpStatus.FORBIDDEN, "RETENTION_LOCKED", e.getMessage());
        } catch (Exception e) {
            log.error("Failed restoring {} v{}", objectId, version, e);
            return ErrorResponses.entity(request, HttpStatus.INTERNAL_SERVER_ERROR,
                    "INTERNAL_ERROR", "Failed restoring object version");
        } finally {
            if (read != null && read.stream() != null) {
                try {
                    read.stream().close();
                } catch (Exception ignored) {}
            }
            if (tempFile != null) {
                try {
                    Files.deleteIfExists(tempFile);
                } catch (Exception ignored) {}
            }
        }
    }

    @PutMapping("/platform/metadata")
    public ResponseEntity<?> updateMetadata(
            @RequestParam("key") String objectId,
            @RequestBody Map<String, String> metadata,
            HttpServletRequest request) {
        objectIdValidator.validateOrThrow(objectId);
        ObjectMeta updated = platformService.updateCustomMetadata(objectId, metadata);
        recordAudit(request, "OBJECT_METADATA_UPDATE", "OBJECT", objectId, "SUCCESS", null);
        return ResponseEntity.ok(toMetaMap(updated));
    }

    @PutMapping("/platform/retention")
    public ResponseEntity<?> updateRetention(
            @RequestParam("key") String objectId,
            @RequestBody RetentionRequest body,
            HttpServletRequest request) {
        objectIdValidator.validateOrThrow(objectId);
        if (body == null || (body.retentionUntil() == null && body.legalHold() == null)) {
            throw new IllegalArgumentException("Provide retentionUntil and/or legalHold");
        }
        try {
            ObjectMeta updated = platformService.updateRetention(
                    objectId, body.retentionUntil(), body.legalHold(), isAdmin(request));
            recordAudit(request, "OBJECT_RETENTION_UPDATE", "OBJECT", objectId, "SUCCESS",
                    "legalHold=" + updated.getLegalHold());
            return ResponseEntity.ok(toMetaMap(updated));
        } catch (RetentionPolicyViolationException e) {
            return ErrorResponses.entity(request, HttpStatus.FORBIDDEN, "RETENTION_LOCKED", e.getMessage());
        }
    }

    @GetMapping("/platform/search")
    public ResponseEntity<?> search(
            @RequestParam(value = "q", defaultValue = "") String query,
            @RequestParam(value = "prefix", defaultValue = "") String prefix,
            @RequestParam(value = "limit", defaultValue = "50") int limit) {
        List<Map<String, Object>> results = platformService.searchObjects(query, prefix, limit).stream()
                .map(PlatformController::toMetaMap)
                .toList();
        return ResponseEntity.ok(Map.of("results", results, "count", results.size()));
    }

    @GetMapping("/sync/changes")
    public ResponseEntity<?> getSyncChanges(
            @RequestParam(value = "cursor", defaultValue = "0") long cursor,
            @RequestParam(value = "limit", defaultValue = "200") int limit,
            HttpServletRequest request) {
        boolean unrestricted = bucketAccessGuard == null || bucketAccessGuard.isUnrestricted(request);
        java.util.Set<String> allowed = unrestricted
                ? null
                : platformService.listBucketsForOwner(resolveCallerOwner(request), false).stream()
                        .map(com.vault.node.model.S3Bucket::getName)
                        .collect(java.util.stream.Collectors.toSet());
        return ResponseEntity.ok(platformService.getSyncChanges(cursor, limit, allowed));
    }

    @PostMapping("/admin/tenants")
    public ResponseEntity<Tenant> createTenant(
            @RequestBody CreateTenantRequest body, HttpServletRequest request) {
        if (body == null) {
            throw new IllegalArgumentException("Request body must not be empty");
        }
        Tenant created = platformService.createTenant(body.slug(), body.name(), body.planTier(), body.quotaBytes());
        recordAudit(request, "TENANT_CREATE", "TENANT", created.getId().toString(), "SUCCESS",
                "slug=" + created.getSlug());
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    @GetMapping("/admin/tenants")
    public ResponseEntity<List<Tenant>> listTenants() {
        return ResponseEntity.ok(platformService.listTenants());
    }

    @PutMapping("/buckets/{bucket}/soft-delete")
    public ResponseEntity<?> setSoftDelete(
            @PathVariable String bucket,
            @RequestBody SoftDeleteRequest body,
            HttpServletRequest request) {
        if (body == null) {
            throw new IllegalArgumentException("Request body must not be empty");
        }
        var saved = platformService.setSoftDeleteRetention(bucket, body.retentionDays());
        recordAudit(request, "BUCKET_SOFT_DELETE_UPDATE", "BUCKET", bucket, "SUCCESS",
                "retentionDays=" + saved.getSoftDeleteRetentionDays());
        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put("bucket", saved.getName());
        resp.put("softDeleteRetentionDays", saved.getSoftDeleteRetentionDays());
        return ResponseEntity.ok(resp);
    }

    @PostMapping("/buckets/{bucket}/lifecycle")
    public ResponseEntity<BucketLifecycleRule> createLifecycleRule(
            @PathVariable String bucket,
            @RequestBody CreateLifecycleRuleRequest body,
            HttpServletRequest request) {
        if (body == null) {
            throw new IllegalArgumentException("Request body must not be empty");
        }
        BucketLifecycleRule created = platformService.createLifecycleRule(
                bucket, body.prefix(), body.expireAfterDays(), body.keepLastVersions());
        recordAudit(request, "LIFECYCLE_RULE_CREATE", "BUCKET", bucket, "SUCCESS",
                "ruleId=" + created.getId());
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    @GetMapping("/buckets/{bucket}/lifecycle")
    public ResponseEntity<List<BucketLifecycleRule>> listLifecycleRules(@PathVariable String bucket) {
        return ResponseEntity.ok(platformService.listLifecycleRules(bucket));
    }

    @DeleteMapping("/buckets/{bucket}/lifecycle/{ruleId}")
    public ResponseEntity<?> deleteLifecycleRule(
            @PathVariable String bucket,
            @PathVariable String ruleId,
            HttpServletRequest request) {
        UUID id;
        try {
            id = UUID.fromString(ruleId);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid lifecycle rule UUID: " + ruleId);
        }
        if (!platformService.deleteLifecycleRule(bucket, id)) {
            return ErrorResponses.entity(request, HttpStatus.NOT_FOUND, "NOT_FOUND", "Lifecycle rule not found");
        }
        recordAudit(request, "LIFECYCLE_RULE_DELETE", "BUCKET", bucket, "SUCCESS", "ruleId=" + id);
        return ResponseEntity.noContent().build();
    }

    private void recordAudit(
            HttpServletRequest req, String action, String type, String resId, String outcome, String detail) {
        if (auditEventService == null) {
            return;
        }
        Object actor = req != null ? req.getAttribute(ApiKeyFilter.REQUEST_API_KEY_ID_ATTR) : null;
        auditEventService.record(actor != null ? actor.toString() : null, action, type, resId, outcome, detail);
    }

    private static String resolveCallerOwner(HttpServletRequest req) {
        String jwtOwner = com.vault.node.security.BucketAccessGuard.jwtOwner(req);
        if (jwtOwner != null && !jwtOwner.isBlank()) {
            return jwtOwner;
        }
        Object actor = req != null ? req.getAttribute(ApiKeyFilter.REQUEST_API_KEY_ID_ATTR) : null;
        return actor != null ? actor.toString() : null;
    }

    private static boolean isAdmin(HttpServletRequest req) {
        if (req == null) return false;
        Object attr = req.getAttribute(ApiKeyFilter.REQUEST_API_KEY_SCOPES_ATTR);
        return attr instanceof Collection<?> scopes && scopes.contains("admin");
    }

    private static Map<String, Object> toMetaMap(ObjectMeta m) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("objectId", m.getObjectId());
        map.put("version", m.getVersion());
        map.put("status", m.getStatus().name());
        map.put("sizeBytes", m.getSizeBytes());
        map.put("checksum", m.getChecksumSha256());
        map.put("contentType", m.getContentType());
        map.put("durabilityTier", m.getDurabilityTier().name());
        map.put("createdAt", m.getCreatedAt());
        map.put("legalHold", Boolean.TRUE.equals(m.getLegalHold()));
        if (m.getRetentionUntil() != null) {
            map.put("retentionUntil", m.getRetentionUntil());
        }
        if (m.getCustomMetadata() != null) {
            map.put("customMetadata", m.getCustomMetadata());
        }
        if (m.getChangeSeq() != null) {
            map.put("changeSeq", m.getChangeSeq());
        }
        return map;
    }
}
