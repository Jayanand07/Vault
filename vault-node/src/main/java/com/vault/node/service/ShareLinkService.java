package com.vault.node.service;

import com.vault.common.util.ChecksumUtil;
import com.vault.node.model.ShareLink;
import com.vault.node.repository.ShareLinkRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.OffsetDateTime;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;

/**
 * Manages expiring, optionally password-protected and download-capped share links.
 * Stores only SHA-256 token hashes and salted SHA-256 password hashes; raw share tokens
 * are returned exactly once at creation time.
 */
@Service
@RequiredArgsConstructor
public class ShareLinkService {

    private static final SecureRandom RNG = new SecureRandom();
    private static final long MAX_TTL_SECONDS = 365L * 24 * 3600;

    public record IssuedShareLink(
            UUID id,
            String objectId,
            String token,
            String sharePath,
            boolean allowDownload,
            Integer maxDownloads,
            boolean passwordProtected,
            OffsetDateTime expiresAt,
            OffsetDateTime createdAt) {}

    public record ShareLinkSummary(
            UUID id,
            String objectId,
            String createdBy,
            boolean allowDownload,
            Integer maxDownloads,
            int downloadCount,
            boolean passwordProtected,
            OffsetDateTime expiresAt,
            OffsetDateTime revokedAt,
            OffsetDateTime createdAt) {}

    public enum ResolveOutcome {
        OK,
        NOT_FOUND,
        REVOKED_OR_EXPIRED,
        PASSWORD_REQUIRED_OR_INVALID,
        LIMIT_EXCEEDED
    }

    public record ResolveResult(ResolveOutcome outcome, ShareLink link) {}

    private final ShareLinkRepository shareLinkRepository;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private WebhookService webhookService;

    @Transactional
    public IssuedShareLink createShareLink(
            String objectId,
            long ttlSeconds,
            Integer maxDownloads,
            boolean allowDownload,
            String rawPassword,
            String actorId) {
        if (ttlSeconds <= 0 || ttlSeconds > MAX_TTL_SECONDS) {
            throw new IllegalArgumentException("ttlSeconds must be between 1 and " + MAX_TTL_SECONDS);
        }
        if (maxDownloads != null && maxDownloads <= 0) {
            throw new IllegalArgumentException("maxDownloads must be > 0 when specified");
        }

        byte[] tokenBytes = new byte[32];
        RNG.nextBytes(tokenBytes);
        String rawToken = Base64.getUrlEncoder().withoutPadding().encodeToString(tokenBytes);
        String tokenHash = ChecksumUtil.sha256(rawToken.getBytes(StandardCharsets.UTF_8));

        ShareLink entity = new ShareLink();
        entity.setId(UUID.randomUUID());
        entity.setTokenHash(tokenHash);
        entity.setObjectId(objectId);
        entity.setCreatedBy(actorId);
        entity.setAllowDownload(allowDownload);
        entity.setMaxDownloads(maxDownloads);
        entity.setDownloadCount(0);
        entity.setExpiresAt(OffsetDateTime.now().plusSeconds(ttlSeconds));
        entity.setCreatedAt(OffsetDateTime.now());
        if (rawPassword != null && !rawPassword.isBlank()) {
            entity.setPasswordHash(hashPassword(rawPassword));
        }

        ShareLink saved = shareLinkRepository.saveAndFlush(entity);
        if (webhookService != null) {
            java.util.Map<String, Object> payload = new java.util.LinkedHashMap<>();
            payload.put("event", "SHARE_LINK_CREATE");
            payload.put("shareId", saved.getId().toString());
            payload.put("objectId", saved.getObjectId());
            payload.put("expiresAt", saved.getExpiresAt().toString());
            payload.put("createdBy", actorId);
            payload.put("timestamp", OffsetDateTime.now().toString());
            webhookService.enqueueObjectEvent("SHARE_LINK_CREATE", saved.getObjectId(), payload);
        }
        return new IssuedShareLink(
                saved.getId(),
                saved.getObjectId(),
                rawToken,
                "/s/" + rawToken,
                Boolean.TRUE.equals(saved.getAllowDownload()),
                saved.getMaxDownloads(),
                saved.getPasswordHash() != null,
                saved.getExpiresAt(),
                saved.getCreatedAt());
    }

    @Transactional
    public ResolveResult resolveAndConsume(String rawToken, String providedPassword) {
        if (rawToken == null || rawToken.isBlank() || rawToken.length() > 128) {
            return new ResolveResult(ResolveOutcome.NOT_FOUND, null);
        }
        String tokenHash = ChecksumUtil.sha256(rawToken.getBytes(StandardCharsets.UTF_8));
        ShareLink link = shareLinkRepository.findByTokenHash(tokenHash).orElse(null);
        if (link == null) {
            return new ResolveResult(ResolveOutcome.NOT_FOUND, null);
        }
        OffsetDateTime now = OffsetDateTime.now();
        if (link.getRevokedAt() != null || !link.getExpiresAt().isAfter(now)) {
            return new ResolveResult(ResolveOutcome.REVOKED_OR_EXPIRED, link);
        }
        if (link.getPasswordHash() != null && !verifyPassword(providedPassword, link.getPasswordHash())) {
            return new ResolveResult(ResolveOutcome.PASSWORD_REQUIRED_OR_INVALID, link);
        }
        if (link.getMaxDownloads() != null && link.getDownloadCount() >= link.getMaxDownloads()) {
            return new ResolveResult(ResolveOutcome.LIMIT_EXCEEDED, link);
        }
        int updated = shareLinkRepository.tryIncrementDownloadCount(link.getId(), now);
        if (updated == 0) {
            return new ResolveResult(ResolveOutcome.LIMIT_EXCEEDED, link);
        }
        return new ResolveResult(ResolveOutcome.OK, link);
    }

    @Transactional(readOnly = true)
    public List<ShareLinkSummary> listForObject(String objectId) {
        return shareLinkRepository.findByObjectIdOrderByCreatedAtDesc(objectId).stream()
                .map(s -> new ShareLinkSummary(
                        s.getId(),
                        s.getObjectId(),
                        s.getCreatedBy(),
                        Boolean.TRUE.equals(s.getAllowDownload()),
                        s.getMaxDownloads(),
                        s.getDownloadCount() != null ? s.getDownloadCount() : 0,
                        s.getPasswordHash() != null,
                        s.getExpiresAt(),
                        s.getRevokedAt(),
                        s.getCreatedAt()))
                .toList();
    }

    @Transactional(readOnly = true)
    public java.util.Optional<ShareLink> findById(UUID id) {
        return shareLinkRepository.findById(id);
    }

    @Transactional
    public boolean revoke(UUID id) {
        ShareLink link = shareLinkRepository.findById(id).orElse(null);
        if (link == null) {
            return false;
        }
        if (link.getRevokedAt() == null) {
            link.setRevokedAt(OffsetDateTime.now());
            shareLinkRepository.saveAndFlush(link);
            if (webhookService != null) {
                java.util.Map<String, Object> payload = new java.util.LinkedHashMap<>();
                payload.put("event", "SHARE_LINK_REVOKE");
                payload.put("shareId", link.getId().toString());
                payload.put("objectId", link.getObjectId());
                payload.put("timestamp", OffsetDateTime.now().toString());
                webhookService.enqueueObjectEvent("SHARE_LINK_REVOKE", link.getObjectId(), payload);
            }
        }
        return true;
    }

    private static String hashPassword(String rawPassword) {
        byte[] salt = new byte[16];
        RNG.nextBytes(salt);
        String saltHex = HexFormat.of().formatHex(salt);
        String digest = ChecksumUtil.sha256((saltHex + ":" + rawPassword).getBytes(StandardCharsets.UTF_8));
        return "v1$" + saltHex + "$" + digest;
    }

    private static boolean verifyPassword(String rawPassword, String storedHash) {
        if (rawPassword == null || storedHash == null || !storedHash.startsWith("v1$")) {
            return false;
        }
        String[] parts = storedHash.split("\\$");
        if (parts.length != 3) {
            return false;
        }
        String expected = parts[2];
        String actual = ChecksumUtil.sha256((parts[1] + ":" + rawPassword).getBytes(StandardCharsets.UTF_8));
        return MessageDigest.isEqual(
                expected.getBytes(StandardCharsets.UTF_8),
                actual.getBytes(StandardCharsets.UTF_8));
    }
}
