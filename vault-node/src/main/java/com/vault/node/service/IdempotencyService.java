package com.vault.node.service;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vault.common.model.IdempotencyStatus;
import com.vault.common.util.ChecksumUtil;
import com.vault.node.model.IdempotencyKey;
import com.vault.node.repository.IdempotencyKeyRepository;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

@Service
@RequiredArgsConstructor
@Slf4j
public class IdempotencyService {

    public enum ClaimStatus {
        CLAIMED,
        IN_PROGRESS,
        REPLAY,
        FINGERPRINT_MISMATCH
    }

    public record ClaimResult(
            ClaimStatus status,
            Integer responseCode,
            String responsePayload,
            String scopedKey,
            String ownerToken,
            boolean supersededReclaim,
            long priorTerm) {

        public static ClaimResult claimed() {
            return new ClaimResult(ClaimStatus.CLAIMED, null, null, null, null, false, 0L);
        }

        public static ClaimResult claimed(String scopedKey, String ownerToken) {
            return new ClaimResult(ClaimStatus.CLAIMED, null, null, scopedKey, ownerToken, false, 0L);
        }

        public static ClaimResult claimedSuperseded(String scopedKey, String ownerToken, long priorTerm) {
            return new ClaimResult(ClaimStatus.CLAIMED, null, null, scopedKey, ownerToken, true, priorTerm);
        }

        public static ClaimResult inProgress() {
            return new ClaimResult(ClaimStatus.IN_PROGRESS, null, null, null, null, false, 0L);
        }

        public static ClaimResult replay(Integer code, String payload) {
            return new ClaimResult(ClaimStatus.REPLAY, code, payload, null, null, false, 0L);
        }

        public static ClaimResult fingerprintMismatch() {
            return new ClaimResult(ClaimStatus.FINGERPRINT_MISMATCH, null, null, null, null, false, 0L);
        }
    }

    private final IdempotencyKeyRepository repository;
    private final ObjectMapper objectMapper;
    private final NamedParameterJdbcTemplate jdbcTemplate;
    private final PlatformTransactionManager transactionManager;

    @Getter
    @Value("${vault.idempotency.lease-ms:15000}")
    private long leaseMs = 15000L;

    public String scopeKey(String apiKeyId, String rawKey) {
        if (rawKey == null || rawKey.isBlank()) {
            return null;
        }
        String effectiveApiKeyId = normalizeApiKeyId(apiKeyId);
        return ChecksumUtil.sha256((effectiveApiKeyId + "|" + rawKey).getBytes(StandardCharsets.UTF_8));
    }

    public String computeFingerprint(String apiKeyId, String method, String path, String bodySha256) {
        String effectiveApiKeyId = normalizeApiKeyId(apiKeyId);
        String effectiveMethod = (method != null && !method.isBlank())
                ? method.toUpperCase(Locale.ROOT)
                : "PUT";
        String effectivePath = path != null ? path : "";
        String effectiveBody = bodySha256 != null ? bodySha256 : "";
        String raw = effectiveApiKeyId + "|" + effectiveMethod + "|" + effectivePath + "|" + effectiveBody;
        return ChecksumUtil.sha256(raw.getBytes(StandardCharsets.UTF_8));
    }

    private static String normalizeApiKeyId(String apiKeyId) {
        return (apiKeyId != null && !apiKeyId.isBlank()) ? apiKeyId : "anonymous";
    }

    public ClaimResult claimOrReplay(String rawKey) {
        return claimOrReplay(rawKey, "anonymous", "PUT", "", "");
    }

    /**
     * Atomically claims a caller-scoped idempotency key with request fingerprint binding and a
     * lease-based lock, returns cached DONE replay for matching fingerprints, returns
     * FINGERPRINT_MISMATCH (422) when reused for a different request, or reclaims expired leases.
     */
    public ClaimResult claimOrReplay(
            String rawKey,
            String apiKeyId,
            String method,
            String path,
            String bodySha256) {
        return claimOrReplay(rawKey, apiKeyId, method, path, bodySha256, 0L);
    }

    /**
     * Atomically claims a caller-scoped idempotency key with request fingerprint binding and a
     * lease-based lock, returns cached DONE replay for matching fingerprints, returns
     * FINGERPRINT_MISMATCH (422) when reused for a different request, or reclaims expired/superseded-term leases.
     */
    public ClaimResult claimOrReplay(
            String rawKey,
            String apiKeyId,
            String method,
            String path,
            String bodySha256,
            long currentLeaderTerm) {
        String scopedKey = scopeKey(apiKeyId, rawKey);
        if (scopedKey == null) {
            return ClaimResult.claimed();
        }

        String fingerprint = computeFingerprint(apiKeyId, method, path, bodySha256);
        String ownerToken = currentLeaderTerm > 0
                ? "t" + currentLeaderTerm + ":" + UUID.randomUUID()
                : UUID.randomUUID().toString();
        long effectiveLeaseMs = Math.max(50L, leaseMs);

        for (int attempt = 0; attempt < 2; attempt++) {
            Instant nowInstant = Instant.now();
            Timestamp nowTs = Timestamp.from(nowInstant);
            Timestamp expiresTs = Timestamp.from(nowInstant.plus(24, ChronoUnit.HOURS));
            Timestamp leaseExpiresTs = Timestamp.from(nowInstant.plusMillis(effectiveLeaseMs));

            if (tryAtomicInsert(scopedKey, fingerprint, ownerToken, nowTs, expiresTs, leaseExpiresTs)) {
                return ClaimResult.claimed(scopedKey, ownerToken);
            }

            String expectedSupersededToken = "";
            long supersededPriorTerm = 0L;
            Optional<IdempotencyKey> existing = findRowBypassingCache(scopedKey);
            if (existing.isPresent()) {
                IdempotencyKey ik = existing.get();
                boolean retained = ik.getExpiresAt() == null || !ik.getExpiresAt().toInstant().isBefore(nowInstant);
                boolean leaseActive = ik.getStatus() == IdempotencyStatus.IN_PROGRESS
                        && isLeaseActive(ik, nowInstant);

                if (retained) {
                    if (ik.getStatus() == IdempotencyStatus.DONE || leaseActive) {
                        if (ik.getFingerprint() != null && !ik.getFingerprint().equals(fingerprint)) {
                            return ClaimResult.fingerprintMismatch();
                        }
                        if (ik.getStatus() == IdempotencyStatus.DONE) {
                            return ClaimResult.replay(ik.getResponseCode(), ik.getResponsePayload());
                        }
                        java.util.OptionalLong claimTerm = parseClaimTerm(ik.getOwnerToken());
                        if (currentLeaderTerm > 0 && claimTerm.isPresent()
                                && claimTerm.getAsLong() < currentLeaderTerm) {
                            expectedSupersededToken = ik.getOwnerToken();
                            supersededPriorTerm = claimTerm.getAsLong();
                        } else {
                            return ClaimResult.inProgress();
                        }
                    }
                }
            }

            if (tryAtomicReclaimExpiredOrStale(
                    scopedKey, fingerprint, ownerToken, nowTs, expiresTs, leaseExpiresTs, expectedSupersededToken)) {
                return !expectedSupersededToken.isEmpty()
                        ? ClaimResult.claimedSuperseded(scopedKey, ownerToken, supersededPriorTerm)
                        : ClaimResult.claimed(scopedKey, ownerToken);
            }
        }

        return ClaimResult.inProgress();
    }

    private static java.util.OptionalLong parseClaimTerm(String ownerToken) {
        if (ownerToken == null || !ownerToken.startsWith("t")) {
            return java.util.OptionalLong.empty();
        }
        int colon = ownerToken.indexOf(':');
        if (colon <= 1) {
            return java.util.OptionalLong.empty();
        }
        try {
            return java.util.OptionalLong.of(Long.parseLong(ownerToken.substring(1, colon)));
        } catch (NumberFormatException e) {
            return java.util.OptionalLong.empty();
        }
    }

    private boolean isLeaseActive(IdempotencyKey ik, Instant nowInstant) {
        if (ik.getLeaseExpiresAt() != null) {
            return !ik.getLeaseExpiresAt().toInstant().isBefore(nowInstant);
        }
        return ik.getCreatedAt() != null
                && !ik.getCreatedAt().toInstant().isBefore(nowInstant.minusMillis(Math.max(50L, leaseMs)));
    }

    private boolean tryAtomicInsert(
            String scopedKey,
            String fingerprint,
            String ownerToken,
            Timestamp nowTs,
            Timestamp expiresTs,
            Timestamp leaseExpiresTs) {
        TransactionTemplate requiresNew = new TransactionTemplate(transactionManager);
        requiresNew.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        try {
            Integer inserted = requiresNew.execute(status -> jdbcTemplate.update(
                    """
                    INSERT INTO idempotency_keys (key, status, fingerprint, owner_token, lease_expires_at, created_at, expires_at)
                    VALUES (:key, 'IN_PROGRESS', :fingerprint, :ownerToken, :leaseExpiresAt, :now, :expiresAt)
                    """,
                    new MapSqlParameterSource()
                            .addValue("key", scopedKey)
                            .addValue("fingerprint", fingerprint)
                            .addValue("ownerToken", ownerToken)
                            .addValue("leaseExpiresAt", leaseExpiresTs)
                            .addValue("now", nowTs)
                            .addValue("expiresAt", expiresTs)));
            return inserted != null && inserted == 1;
        } catch (DataIntegrityViolationException duplicateKey) {
            return false;
        }
    }

    private boolean tryAtomicReclaimExpiredOrStale(
            String scopedKey,
            String fingerprint,
            String ownerToken,
            Timestamp nowTs,
            Timestamp expiresTs,
            Timestamp leaseExpiresTs,
            String expectedSupersededToken) {
        Timestamp legacyStaleBefore = Timestamp.from(nowTs.toInstant().minusMillis(Math.max(50L, leaseMs)));
        String supersededTokenParam = expectedSupersededToken != null ? expectedSupersededToken : "";
        TransactionTemplate requiresNew = new TransactionTemplate(transactionManager);
        requiresNew.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        Integer updated = requiresNew.execute(status -> jdbcTemplate.update(
                """
                UPDATE idempotency_keys
                SET status = 'IN_PROGRESS',
                    response_code = NULL,
                    response_payload = NULL,
                    fingerprint = :fingerprint,
                    owner_token = :ownerToken,
                    lease_expires_at = :leaseExpiresAt,
                    created_at = :now,
                    expires_at = :expiresAt
                WHERE key = :key
                  AND (
                       expires_at < :now
                    OR (
                         status = 'IN_PROGRESS'
                     AND (
                          (lease_expires_at IS NOT NULL AND lease_expires_at < :now)
                       OR (lease_expires_at IS NULL AND created_at < :legacyStaleBefore)
                       OR (:expectedSupersededToken <> '' AND owner_token = :expectedSupersededToken)
                     )
                    )
                  )
                """,
                new MapSqlParameterSource()
                        .addValue("key", scopedKey)
                        .addValue("fingerprint", fingerprint)
                        .addValue("ownerToken", ownerToken)
                        .addValue("leaseExpiresAt", leaseExpiresTs)
                        .addValue("now", nowTs)
                        .addValue("expiresAt", expiresTs)
                        .addValue("legacyStaleBefore", legacyStaleBefore)
                        .addValue("expectedSupersededToken", supersededTokenParam)));
        return updated != null && updated == 1;
    }

    public boolean refreshLease(String scopedKey, String ownerToken) {
        if (scopedKey == null || scopedKey.isBlank() || ownerToken == null || ownerToken.isBlank()) {
            return false;
        }
        Instant newLeaseExpiry = Instant.now().plusMillis(Math.max(50L, leaseMs));
        TransactionTemplate requiresNew = new TransactionTemplate(transactionManager);
        requiresNew.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        Integer updated = requiresNew.execute(status -> jdbcTemplate.update(
                """
                UPDATE idempotency_keys
                SET lease_expires_at = :leaseExpiresAt
                WHERE key = :key
                  AND status = 'IN_PROGRESS'
                  AND owner_token = :ownerToken
                """,
                new MapSqlParameterSource()
                        .addValue("key", scopedKey)
                        .addValue("ownerToken", ownerToken)
                        .addValue("leaseExpiresAt", Timestamp.from(newLeaseExpiry))));
        return updated != null && updated == 1;
    }

    private Optional<IdempotencyKey> findRowBypassingCache(String scopedKey) {
        java.util.List<IdempotencyKey> rows = jdbcTemplate.query(
                """
                SELECT key, status, response_code, response_payload, fingerprint, owner_token,
                       lease_expires_at, created_at, expires_at
                FROM idempotency_keys
                WHERE key = :key
                """,
                new MapSqlParameterSource("key", scopedKey),
                (rs, rowNum) -> {
                    IdempotencyKey ik = new IdempotencyKey();
                    ik.setKey(rs.getString("key"));
                    String statusStr = rs.getString("status");
                    if (statusStr != null) {
                        ik.setStatus(IdempotencyStatus.valueOf(statusStr));
                    }
                    int rc = rs.getInt("response_code");
                    ik.setResponseCode(rs.wasNull() ? null : rc);
                    ik.setResponsePayload(rs.getString("response_payload"));
                    ik.setFingerprint(rs.getString("fingerprint"));
                    ik.setOwnerToken(rs.getString("owner_token"));
                    ik.setLeaseExpiresAt(toOffsetDateTime(rs.getTimestamp("lease_expires_at")));
                    ik.setCreatedAt(toOffsetDateTime(rs.getTimestamp("created_at")));
                    ik.setExpiresAt(toOffsetDateTime(rs.getTimestamp("expires_at")));
                    return ik;
                });
        return rows.isEmpty() ? Optional.empty() : Optional.of(rows.get(0));
    }

    private static OffsetDateTime toOffsetDateTime(Timestamp ts) {
        return ts == null ? null : OffsetDateTime.ofInstant(ts.toInstant(), java.time.ZoneOffset.UTC);
    }

    @Transactional
    public void completeKey(String scopedKey, String ownerToken, int responseCode, Object responsePayload) {
        if (scopedKey == null || scopedKey.isBlank()) {
            return;
        }
        repository.findById(scopedKey).ifPresent(ik -> {
            if (ik.getStatus() != IdempotencyStatus.IN_PROGRESS) {
                return;
            }
            if (ownerToken != null && ik.getOwnerToken() != null && !ownerToken.equals(ik.getOwnerToken())) {
                log.warn("Ignoring completeKey for {} due to ownerToken mismatch", scopedKey);
                return;
            }
            ik.setStatus(IdempotencyStatus.DONE);
            ik.setResponseCode(responseCode);
            ik.setLeaseExpiresAt(null);
            ik.setExpiresAt(OffsetDateTime.now().plusHours(24));
            try {
                ik.setResponsePayload(responsePayload != null ? objectMapper.writeValueAsString(responsePayload) : null);
            } catch (Exception e) {
                log.error("Failed to serialize response payload for idempotency key {}", scopedKey, e);
            }
            repository.save(ik);
        });
    }

    @Transactional
    public void completeKey(String rawKey, int responseCode, Object responsePayload) {
        String scopedKey = scopeKey("anonymous", rawKey);
        completeKey(scopedKey, null, responseCode, responsePayload);
    }

    /**
     * Releases an in-progress idempotency claim owned by this request so retries can proceed.
     */
    @Transactional
    public void releaseKey(String scopedKey, String ownerToken) {
        if (scopedKey == null || scopedKey.isBlank()) {
            return;
        }
        if (ownerToken != null && !ownerToken.isBlank()) {
            jdbcTemplate.update(
                    "DELETE FROM idempotency_keys WHERE key = :key AND status = 'IN_PROGRESS' AND owner_token = :ownerToken",
                    new MapSqlParameterSource()
                            .addValue("key", scopedKey)
                            .addValue("ownerToken", ownerToken));
        } else {
            jdbcTemplate.update(
                    "DELETE FROM idempotency_keys WHERE key = :key AND status = 'IN_PROGRESS'",
                    new MapSqlParameterSource("key", scopedKey));
        }
    }

    @Transactional
    public void releaseKey(String rawKey) {
        releaseKey(scopeKey("anonymous", rawKey), null);
    }

    public Object deserializePayload(String rawJson) {
        if (rawJson == null || rawJson.isBlank()) {
            return Map.of();
        }
        try {
            return objectMapper.readValue(rawJson, new TypeReference<Map<String, Object>>() {});
        } catch (Exception e) {
            return rawJson;
        }
    }
}
