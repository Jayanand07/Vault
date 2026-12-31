package com.vault.node.controller;

import com.vault.node.model.ObjectMeta;
import com.vault.node.security.ApiKeyFilter;
import com.vault.node.security.ErrorResponses;
import com.vault.node.security.ObjectIdValidator;
import com.vault.node.service.AuditEventService;
import com.vault.node.service.ShareLinkService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.InputStreamResource;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.UUID;

/**
 * Authenticated share-link management ({@code /api/v1/shares}) and public token-gated
 * share delivery ({@code /s/{token}}). Raw tokens are stored only as SHA-256 hashes.
 */
@RestController
@RequiredArgsConstructor
@Slf4j
public class ShareLinkController {

    public record CreateShareLinkRequest(
            String objectId,
            Long ttlSeconds,
            Integer maxDownloads,
            Boolean allowDownload,
            String password) {}

    private final ShareLinkService shareLinkService;
    private final ObjectController objectController;
    private final ObjectIdValidator objectIdValidator;

    @Autowired(required = false)
    private AuditEventService auditEventService;

    @Autowired(required = false)
    private com.vault.node.security.BucketAccessGuard bucketAccessGuard;

    @PostMapping("/api/v1/shares")
    public ResponseEntity<?> createShareLink(
            @RequestBody CreateShareLinkRequest body,
            HttpServletRequest request) {
        if (body == null || body.objectId() == null || body.objectId().isBlank()) {
            throw new IllegalArgumentException("objectId is required");
        }
        objectIdValidator.validateOrThrow(body.objectId());
        if (bucketAccessGuard != null && !bucketAccessGuard.canAccessObject(request, body.objectId())) {
            return ErrorResponses.entity(request, HttpStatus.FORBIDDEN, "FORBIDDEN",
                    "Access denied: this bucket belongs to another credential");
        }
        long ttl = body.ttlSeconds() != null ? body.ttlSeconds() : 3600L;
        boolean allowDownload = body.allowDownload() == null || body.allowDownload();
        Object actor = request.getAttribute(ApiKeyFilter.REQUEST_API_KEY_ID_ATTR);
        String actorId = actor != null ? actor.toString() : null;

        ShareLinkService.IssuedShareLink issued = shareLinkService.createShareLink(
                body.objectId(), ttl, body.maxDownloads(), allowDownload, body.password(), actorId);
        if (auditEventService != null) {
            auditEventService.record(actorId, "SHARE_LINK_CREATE", "SHARE_LINK",
                    issued.id().toString(), "SUCCESS", "objectId=" + body.objectId());
        }
        return ResponseEntity.status(HttpStatus.CREATED).body(issued);
    }

    @GetMapping("/api/v1/shares")
    public ResponseEntity<?> listShareLinks(
            @RequestParam("key") String objectId,
            HttpServletRequest request) {
        objectIdValidator.validateOrThrow(objectId);
        if (bucketAccessGuard != null && !bucketAccessGuard.canAccessObject(request, objectId)) {
            return ErrorResponses.entity(request, HttpStatus.FORBIDDEN, "FORBIDDEN",
                    "Access denied: this bucket belongs to another credential");
        }
        return ResponseEntity.ok(shareLinkService.listForObject(objectId));
    }

    @DeleteMapping("/api/v1/shares/{id}")
    public ResponseEntity<?> revokeShareLink(@PathVariable("id") String rawId, HttpServletRequest request) {
        UUID id;
        try {
            id = UUID.fromString(rawId);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid share link UUID: " + rawId);
        }
        com.vault.node.model.ShareLink existing = shareLinkService.findById(id).orElse(null);
        if (existing == null) {
            return ErrorResponses.entity(request, HttpStatus.NOT_FOUND, "NOT_FOUND", "Share link not found");
        }
        if (bucketAccessGuard != null && !bucketAccessGuard.canAccessObject(request, existing.getObjectId())) {
            return ErrorResponses.entity(request, HttpStatus.FORBIDDEN, "FORBIDDEN",
                    "Access denied: only the bucket owner or an admin may revoke this share link");
        }
        shareLinkService.revoke(id);
        if (auditEventService != null) {
            Object actor = request.getAttribute(ApiKeyFilter.REQUEST_API_KEY_ID_ATTR);
            auditEventService.record(actor != null ? actor.toString() : null,
                    "SHARE_LINK_REVOKE", "SHARE_LINK", id.toString(), "SUCCESS", null);
        }
        return ResponseEntity.noContent().build();
    }

    @org.springframework.web.bind.annotation.RequestMapping(
            value = "/s/{token}", method = org.springframework.web.bind.annotation.RequestMethod.HEAD)
    public ResponseEntity<?> headShareLink(@PathVariable("token") String token) {
        return ResponseEntity.ok().header("Cache-Control", "no-store").build();
    }

    @GetMapping("/s/{token}")
    public ResponseEntity<?> accessShareLink(
            @PathVariable("token") String token,
            @RequestHeader(value = "X-Share-Password", required = false) String passwordHeader,
            @RequestParam(value = "download", defaultValue = "false") boolean download,
            HttpServletRequest request) {
        ShareLinkService.ResolveResult resolved = shareLinkService.resolveAndConsume(token, passwordHeader);
        return switch (resolved.outcome()) {
            case NOT_FOUND -> ErrorResponses.entity(request, HttpStatus.NOT_FOUND, "NOT_FOUND", "Share link not found");
            case REVOKED_OR_EXPIRED -> ErrorResponses.entity(request, HttpStatus.GONE, "SHARE_EXPIRED", "Share link expired or revoked");
            case PASSWORD_REQUIRED_OR_INVALID -> ErrorResponses.entity(
                    request, HttpStatus.FORBIDDEN, "SHARE_PASSWORD_INVALID", "Share link password required or invalid");
            case LIMIT_EXCEEDED -> ErrorResponses.entity(
                    request, HttpStatus.TOO_MANY_REQUESTS, "SHARE_LIMIT_EXCEEDED", "Share link download limit reached");
            case OK -> streamSharedObject(resolved.link().getObjectId(),
                    Boolean.TRUE.equals(resolved.link().getAllowDownload()) && download, request);
        };
    }

    private ResponseEntity<?> streamSharedObject(String objectId, boolean asAttachment, HttpServletRequest request) {
        ObjectController.VerifiedObjectRead read = null;
        boolean handedOff = false;
        try {
            read = objectController.resolveVerifiedObject(objectId);
            if (read == null) {
                return ErrorResponses.entity(request, HttpStatus.NOT_FOUND, "NOT_FOUND", "Shared object no longer exists");
            }
            ObjectMeta meta = read.meta();
            String contentType = (meta.getContentType() != null && !meta.getContentType().isBlank())
                    ? meta.getContentType()
                    : MediaType.APPLICATION_OCTET_STREAM_VALUE;
            String fileName = safeDownloadName(objectId);
            String disposition = asAttachment
                    ? "attachment; filename=\"" + fileName + "\""
                    : "inline; filename=\"" + fileName + "\"";

            handedOff = true;
            return ResponseEntity.ok()
                    .header("Content-Type", contentType)
                    .header("Content-Disposition", disposition)
                    .header("Cache-Control", "no-store")
                    .header("Content-Length", String.valueOf(meta.getSizeBytes() != null ? meta.getSizeBytes() : 0L))
                    .body(new InputStreamResource(read.stream()));
        } catch (Exception e) {
            log.error("Failed serving shared object {}", objectId, e);
            return ErrorResponses.entity(request, HttpStatus.INTERNAL_SERVER_ERROR,
                    "INTERNAL_ERROR", "Failed serving shared object");
        } finally {
            if (!handedOff && read != null && read.stream() != null) {
                try {
                    read.stream().close();
                } catch (Exception ignored) {}
            }
        }
    }

    private static String safeDownloadName(String objectId) {
        int slash = objectId.lastIndexOf('/');
        String base = slash >= 0 ? objectId.substring(slash + 1) : objectId;
        String cleaned = base.replaceAll("[^A-Za-z0-9._-]", "_");
        return cleaned.isBlank() ? "download" : cleaned;
    }
}
