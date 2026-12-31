package com.vault.node.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vault.node.election.NodeState;
import com.vault.node.model.S3Bucket;
import com.vault.node.model.Tenant;
import com.vault.node.model.Webhook;
import com.vault.node.model.WebhookDelivery;
import com.vault.node.repository.S3BucketRepository;
import com.vault.node.repository.TenantRepository;
import com.vault.node.repository.WebhookDeliveryRepository;
import com.vault.node.repository.WebhookRepository;
import com.vault.node.security.MetadataIntegrityService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.domain.PageRequest;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.util.StringUtils;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Manages outbound HMAC-SHA256 signed webhooks with SSRF-safe target validation,
 * AES-256-GCM encrypted signing secrets at rest, and persistent exponential-backoff retries.
 */
@Service
@Slf4j
public class WebhookService {

    private static final String AES_GCM = "AES/GCM/NoPadding";
    private static final int GCM_IV_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final int MAX_ATTEMPTS = 5;
    private static final SecureRandom RNG = new SecureRandom();
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Pattern VALID_KMS_ALIAS = Pattern.compile("^[A-Za-z0-9:/._-]{1,255}$");

    public record IssuedWebhook(
            UUID id,
            String name,
            String targetUrl,
            List<String> events,
            String signingSecret,
            boolean enabled,
            OffsetDateTime createdAt) {}

    public record WebhookSummary(
            UUID id,
            UUID tenantId,
            String name,
            String targetUrl,
            List<String> events,
            boolean enabled,
            OffsetDateTime createdAt) {}

    private final WebhookRepository webhookRepository;
    private final WebhookDeliveryRepository deliveryRepository;
    private final TenantRepository tenantRepository;
    private final String masterKeyId;
    private final SecretKey masterKey;
    private final boolean allowPrivateTargets;
    private final HttpClient httpClient;

    @Autowired(required = false)
    private NodeState nodeState;

    @Autowired(required = false)
    private S3BucketRepository s3BucketRepository;

    @Autowired(required = false)
    private PlatformTransactionManager transactionManager;

    private static final long DISPATCH_LEASE_SECONDS = 60L;

    public WebhookService(
            WebhookRepository webhookRepository,
            WebhookDeliveryRepository deliveryRepository,
            TenantRepository tenantRepository,
            @Value("${vault.s3.master-key:}") String masterKeyConfig,
            @Value("${vault.s3.master-key-id:s3k1}") String masterKeyId,
            @Value("${vault.webhooks.allow-private-targets:false}") boolean allowPrivateTargets) {
        this.webhookRepository = webhookRepository;
        this.deliveryRepository = deliveryRepository;
        this.tenantRepository = tenantRepository;
        this.masterKeyId = StringUtils.hasText(masterKeyId) ? masterKeyId.trim() : "s3k1";
        if (StringUtils.hasText(masterKeyConfig)) {
            SecretKeySpec parsed = MetadataIntegrityService.parseAndValidateSecretKey(masterKeyConfig, "vault.s3.master-key");
            byte[] keyBytes = parsed.getEncoded();
            if (keyBytes.length != 32) {
                throw new IllegalStateException("vault.s3.master-key must decode to exactly 32 bytes for AES-256-GCM");
            }
            this.masterKey = new SecretKeySpec(keyBytes, "AES");
        } else {
            this.masterKey = null;
        }
        this.allowPrivateTargets = allowPrivateTargets;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    public static void validateTargetUrl(String rawUrl, boolean allowPrivateTargets) {
        if (rawUrl == null || rawUrl.isBlank() || rawUrl.length() > 1024) {
            throw new IllegalArgumentException("Invalid webhook targetUrl");
        }
        URI uri;
        try {
            uri = URI.create(rawUrl.trim());
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Malformed webhook targetUrl");
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!"https".equals(scheme) && !(allowPrivateTargets && "http".equals(scheme))) {
            throw new IllegalArgumentException("Webhook targetUrl must use HTTPS");
        }
        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw new IllegalArgumentException("Webhook targetUrl must include a host");
        }
        if (allowPrivateTargets) {
            return;
        }
        try {
            InetAddress[] resolved = InetAddress.getAllByName(host);
            for (InetAddress addr : resolved) {
                if (isBlockedAddress(addr)) {
                    throw new IllegalArgumentException(
                            "Webhook targetUrl resolves to a blocked private/loopback/link-local address");
                }
            }
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("Could not resolve webhook target host: " + host);
        }
    }

    private static boolean isBlockedAddress(InetAddress addr) {
        if (addr.isAnyLocalAddress()
                || addr.isLoopbackAddress()
                || addr.isLinkLocalAddress()
                || addr.isSiteLocalAddress()
                || addr.isMulticastAddress()) {
            return true;
        }
        byte[] raw = addr.getAddress();
        if (raw.length == 4) {
            int b0 = raw[0] & 0xFF;
            int b1 = raw[1] & 0xFF;
            if (b0 == 0 || b0 == 127 || b0 == 10) return true;
            if (b0 == 100 && b1 >= 64 && b1 <= 127) return true; // CGNAT 100.64.0.0/10
            if (b0 == 169 && b1 == 254) return true;
            if (b0 == 172 && b1 >= 16 && b1 <= 31) return true;
            if (b0 == 192 && b1 == 168) return true;
        } else if (raw.length == 16) {
            int b0 = raw[0] & 0xFF;
            if ((b0 & 0xFE) == 0xFC) return true; // IPv6 ULA fc00::/7
        }
        return false;
    }

    @Transactional
    public IssuedWebhook createWebhook(UUID tenantId, String name, String targetUrl, List<String> events) {
        if (masterKey == null) {
            throw new IllegalStateException("VAULT_S3_MASTER_KEY is required to encrypt webhook signing secrets");
        }
        if (name == null || name.isBlank() || name.length() > 128) {
            throw new IllegalArgumentException("Webhook name must be 1..128 characters");
        }
        validateTargetUrl(targetUrl, allowPrivateTargets);
        List<String> cleanedEvents = (events == null || events.isEmpty())
                ? List.of("*")
                : events.stream().map(e -> e.trim().toUpperCase(Locale.ROOT)).filter(s -> !s.isEmpty()).toList();

        byte[] secretBytes = new byte[32];
        RNG.nextBytes(secretBytes);
        String rawSecret = "whsec_" + Base64.getUrlEncoder().withoutPadding().encodeToString(secretBytes);
        byte[] encrypted = encryptSecret(rawSecret, targetUrl.trim());

        Webhook hook = new Webhook();
        hook.setId(UUID.randomUUID());
        hook.setTenantId(tenantId);
        hook.setName(name.trim());
        hook.setTargetUrl(targetUrl.trim());
        hook.setSecretEncrypted(encrypted);
        hook.setSecretKeyId(masterKeyId);
        hook.setEvents(cleanedEvents.toArray(String[]::new));
        hook.setEnabled(true);
        hook.setCreatedAt(OffsetDateTime.now());
        Webhook saved = webhookRepository.saveAndFlush(hook);

        return new IssuedWebhook(
                saved.getId(),
                saved.getName(),
                saved.getTargetUrl(),
                Arrays.asList(saved.getEvents()),
                rawSecret,
                Boolean.TRUE.equals(saved.getEnabled()),
                saved.getCreatedAt());
    }

    @Transactional(readOnly = true)
    public List<WebhookSummary> listWebhooks() {
        return webhookRepository.findAllByOrderByCreatedAtDesc().stream()
                .map(h -> new WebhookSummary(
                        h.getId(),
                        h.getTenantId(),
                        h.getName(),
                        h.getTargetUrl(),
                        Arrays.asList(h.getEvents()),
                        Boolean.TRUE.equals(h.getEnabled()),
                        h.getCreatedAt()))
                .toList();
    }

    @Transactional
    public boolean deleteWebhook(UUID id) {
        if (!webhookRepository.existsById(id)) {
            return false;
        }
        webhookRepository.deleteById(id);
        return true;
    }

    @Transactional
    public Tenant updateTenantKmsKey(UUID tenantId, String kmsKeyAlias) {
        Tenant tenant = tenantRepository.findById(tenantId)
                .orElseThrow(() -> new IllegalArgumentException("Tenant not found: " + tenantId));
        if (kmsKeyAlias != null && !kmsKeyAlias.isBlank()) {
            String trimmed = kmsKeyAlias.trim();
            if (!VALID_KMS_ALIAS.matcher(trimmed).matches()) {
                throw new IllegalArgumentException("Invalid KMS key alias format");
            }
            tenant.setKmsKeyAlias(trimmed);
        } else {
            tenant.setKmsKeyAlias(null);
        }
        return tenantRepository.saveAndFlush(tenant);
    }

    public WebhookDelivery triggerAndDeliver(UUID webhookId, String eventType, Map<String, Object> payload) {
        Webhook hook = webhookRepository.findById(webhookId)
                .orElseThrow(() -> new IllegalArgumentException("Webhook not found: " + webhookId));
        String json;
        try {
            json = MAPPER.writeValueAsString(payload);
        } catch (Exception e) {
            throw new IllegalArgumentException("Failed serializing webhook payload", e);
        }
        WebhookDelivery delivery = new WebhookDelivery();
        delivery.setId(UUID.randomUUID());
        delivery.setWebhookId(hook.getId());
        delivery.setEventType(eventType);
        delivery.setPayloadJson(json);
        delivery.setStatus("PENDING");
        delivery.setAttempts(0);
        delivery.setCreatedAt(OffsetDateTime.now());
        delivery.setNextAttemptAt(delivery.getCreatedAt());
        delivery = deliveryRepository.saveAndFlush(delivery);
        return attemptDelivery(hook, delivery);
    }

    /**
     * Inserts {@code PENDING} outbox delivery rows for every enabled webhook matching {@code eventType}
     * and {@code tenantId}, participating directly in the caller's database transaction so events never
     * fire for rolled-back operations and never disappear if the node crashes right after commit.
     */
    @Transactional(propagation = Propagation.REQUIRED)
    public int enqueueEvent(String eventType, UUID tenantId, Map<String, Object> payload) {
        if (eventType == null || eventType.isBlank()) {
            return 0;
        }
        String normEvent = eventType.trim().toUpperCase(Locale.ROOT);
        List<Webhook> enabledHooks = webhookRepository.findByEnabledTrue();
        if (enabledHooks.isEmpty()) {
            return 0;
        }
        String json;
        try {
            json = MAPPER.writeValueAsString(payload);
        } catch (Exception e) {
            throw new IllegalArgumentException("Failed serializing webhook payload", e);
        }
        OffsetDateTime now = OffsetDateTime.now();
        int enqueued = 0;
        for (Webhook hook : enabledHooks) {
            if (!matchesTenant(hook, tenantId) || !matchesEvent(hook, normEvent)) {
                continue;
            }
            WebhookDelivery delivery = new WebhookDelivery();
            delivery.setId(UUID.randomUUID());
            delivery.setWebhookId(hook.getId());
            delivery.setEventType(normEvent);
            delivery.setPayloadJson(json);
            delivery.setStatus("PENDING");
            delivery.setAttempts(0);
            delivery.setCreatedAt(now);
            delivery.setNextAttemptAt(now);
            deliveryRepository.save(delivery);
            enqueued++;
        }
        return enqueued;
    }

    @Transactional(propagation = Propagation.REQUIRED)
    public int enqueueObjectEvent(String eventType, String objectId, Map<String, Object> payload) {
        UUID tenantId = resolveTenantIdForObject(objectId);
        if (tenantId != null && !payload.containsKey("tenantId")) {
            Map<String, Object> copy = new java.util.LinkedHashMap<>(payload);
            copy.put("tenantId", tenantId.toString());
            return enqueueEvent(eventType, tenantId, copy);
        }
        return enqueueEvent(eventType, tenantId, payload);
    }

    public UUID resolveTenantIdForObject(String objectId) {
        if (s3BucketRepository == null || objectId == null) {
            return null;
        }
        int slash = objectId.indexOf('/');
        if (slash <= 0) {
            return null;
        }
        String bucketName = objectId.substring(0, slash);
        return s3BucketRepository.findById(bucketName)
                .map(S3Bucket::getTenantId)
                .orElse(null);
    }

    private static boolean matchesTenant(Webhook hook, UUID eventTenantId) {
        return hook.getTenantId() == null || hook.getTenantId().equals(eventTenantId);
    }

    private static boolean matchesEvent(Webhook hook, String eventType) {
        String[] subscribed = hook.getEvents();
        if (subscribed == null || subscribed.length == 0) {
            return false;
        }
        for (String s : subscribed) {
            if (s == null) continue;
            String norm = s.trim().toUpperCase(Locale.ROOT);
            if ("*".equals(norm) || norm.equals(eventType)) {
                return true;
            }
        }
        return false;
    }

    @Transactional(readOnly = true)
    public List<WebhookDelivery> listDeliveries(UUID webhookId, int limit) {
        int clamped = Math.max(1, Math.min(limit, 100));
        return deliveryRepository.findByWebhookIdOrderByCreatedAtDesc(webhookId, PageRequest.of(0, clamped));
    }

    @Scheduled(fixedDelayString = "${vault.webhooks.retry-interval-ms:5000}")
    public void retryDueDeliveries() {
        if (nodeState != null && !nodeState.isLeader()) {
            return; // Only the elected leader dispatches outbound webhooks to prevent duplicate sends
        }
        OffsetDateTime now = OffsetDateTime.now();
        List<WebhookDelivery> due = deliveryRepository.findDueForDispatch(now, PageRequest.of(0, 25));
        for (WebhookDelivery candidate : due) {
            if (!claimForDispatch(candidate.getId(), now)) {
                continue;
            }
            WebhookDelivery fresh = deliveryRepository.findById(candidate.getId()).orElse(null);
            if (fresh == null) {
                continue;
            }
            Webhook hook = webhookRepository.findById(fresh.getWebhookId())
                    .filter(h -> Boolean.TRUE.equals(h.getEnabled()))
                    .orElse(null);
            if (hook == null) {
                fresh.setStatus("FAILED");
                fresh.setLastError("Webhook disabled or deleted");
                deliveryRepository.saveAndFlush(fresh);
                continue;
            }
            attemptDelivery(hook, fresh);
        }
    }

    private boolean claimForDispatch(UUID deliveryId, OffsetDateTime now) {
        OffsetDateTime leaseUntil = now.plusSeconds(DISPATCH_LEASE_SECONDS);
        if (transactionManager != null) {
            TransactionTemplate tx = new TransactionTemplate(transactionManager);
            Integer claimed = tx.execute(status -> deliveryRepository.tryClaimForDispatch(deliveryId, now, leaseUntil));
            return claimed != null && claimed > 0;
        }
        return deliveryRepository.tryClaimForDispatch(deliveryId, now, leaseUntil) > 0;
    }

    public static String computeSignatureHeader(String secret, long epochSeconds, String body) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            String signedPayload = epochSeconds + "." + body;
            String hex = HexFormat.of().formatHex(mac.doFinal(signedPayload.getBytes(StandardCharsets.UTF_8)));
            return "t=" + epochSeconds + ",v1=" + hex;
        } catch (Exception e) {
            throw new IllegalStateException("Failed computing webhook HMAC signature", e);
        }
    }

    private WebhookDelivery attemptDelivery(Webhook hook, WebhookDelivery delivery) {
        int attempt = (delivery.getAttempts() != null ? delivery.getAttempts() : 0) + 1;
        delivery.setAttempts(attempt);
        try {
            validateTargetUrl(hook.getTargetUrl(), allowPrivateTargets);
            String secret = decryptSecret(hook.getSecretEncrypted(), hook.getTargetUrl());
            long ts = Instant.now().getEpochSecond();
            String sigHeader = computeSignatureHeader(secret, ts, delivery.getPayloadJson());

            HttpRequest req = HttpRequest.newBuilder(URI.create(hook.getTargetUrl()))
                    .timeout(Duration.ofSeconds(10))
                    .header("Content-Type", "application/json")
                    .header("X-Vault-Event", delivery.getEventType())
                    .header("X-Vault-Delivery-Id", delivery.getId().toString())
                    .header("X-Vault-Signature", sigHeader)
                    .POST(HttpRequest.BodyPublishers.ofString(delivery.getPayloadJson(), StandardCharsets.UTF_8))
                    .build();
            HttpResponse<Void> resp = httpClient.send(req, HttpResponse.BodyHandlers.discarding());
            delivery.setLastHttpStatus(resp.statusCode());
            if (resp.statusCode() >= 200 && resp.statusCode() < 300) {
                delivery.setStatus("DELIVERED");
                delivery.setDeliveredAt(OffsetDateTime.now());
                delivery.setLastError(null);
            } else {
                markFailedAttempt(delivery, attempt, "HTTP " + resp.statusCode());
            }
        } catch (Exception e) {
            markFailedAttempt(delivery, attempt, truncate(e.getMessage(), 500));
        }
        return deliveryRepository.saveAndFlush(delivery);
    }

    private static void markFailedAttempt(WebhookDelivery delivery, int attempt, String error) {
        delivery.setLastError(error);
        if (attempt >= MAX_ATTEMPTS) {
            delivery.setStatus("FAILED");
        } else {
            delivery.setStatus("PENDING");
            long backoffSec = Math.min(3600L, 10L * (1L << Math.min(attempt, 8)));
            delivery.setNextAttemptAt(OffsetDateTime.now().plusSeconds(backoffSec));
        }
    }

    private byte[] encryptSecret(String rawSecret, String aad) {
        try {
            byte[] iv = new byte[GCM_IV_BYTES];
            RNG.nextBytes(iv);
            Cipher cipher = Cipher.getInstance(AES_GCM);
            cipher.init(Cipher.ENCRYPT_MODE, masterKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
            cipher.updateAAD(aad.getBytes(StandardCharsets.UTF_8));
            byte[] ct = cipher.doFinal(rawSecret.getBytes(StandardCharsets.UTF_8));
            byte[] out = new byte[iv.length + ct.length];
            System.arraycopy(iv, 0, out, 0, iv.length);
            System.arraycopy(ct, 0, out, iv.length, ct.length);
            return out;
        } catch (Exception e) {
            throw new IllegalStateException("Failed encrypting webhook secret", e);
        }
    }

    private String decryptSecret(byte[] blob, String aad) {
        if (masterKey == null) {
            throw new IllegalStateException("VAULT_S3_MASTER_KEY is required to decrypt webhook secrets");
        }
        try {
            byte[] iv = Arrays.copyOfRange(blob, 0, GCM_IV_BYTES);
            byte[] ct = Arrays.copyOfRange(blob, GCM_IV_BYTES, blob.length);
            Cipher cipher = Cipher.getInstance(AES_GCM);
            cipher.init(Cipher.DECRYPT_MODE, masterKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
            cipher.updateAAD(aad.getBytes(StandardCharsets.UTF_8));
            return new String(cipher.doFinal(ct), StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new IllegalStateException("Failed decrypting webhook secret", e);
        }
    }

    private static String truncate(String s, int max) {
        if (s == null) return "unknown error";
        return s.length() <= max ? s : s.substring(0, max);
    }
}
