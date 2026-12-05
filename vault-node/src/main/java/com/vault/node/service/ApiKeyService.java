package com.vault.node.service;

import com.google.common.io.BaseEncoding;
import com.vault.common.util.ChecksumUtil;
import com.vault.node.model.ApiKey;
import com.vault.node.repository.ApiKeyRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Manages salted-SHA256 hashed, scoped, revocable API keys stored in {@code api_keys}.
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class ApiKeyService {

    public static final Set<String> ALLOWED_SCOPES = Set.of("read", "write", "admin");
    private static final String HASH_PREFIX = "v1$";
    private static final Pattern PREFIXED_KEY = Pattern.compile("^vk_([0-9a-fA-F]{32})_[0-9a-fA-F]+$");
    private static final SecureRandom RANDOM = new SecureRandom();

    public record AuthenticatedKey(String apiKeyId, Set<String> scopes, boolean bootstrapAdmin) {}

    public record IssuedApiKey(UUID id, String name, List<String> scopes, String key, OffsetDateTime createdAt) {}

    public record ApiKeySummary(
            UUID id,
            String name,
            List<String> scopes,
            OffsetDateTime createdAt,
            OffsetDateTime revokedAt,
            OffsetDateTime lastUsedAt) {}

    private final ApiKeyRepository apiKeyRepository;

    @Transactional
    public IssuedApiKey createKey(String name, List<String> scopes) {
        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("API key name must not be blank");
        }
        String trimmedName = name.trim();
        if (trimmedName.length() > 255) {
            throw new IllegalArgumentException("API key name exceeds 255 characters");
        }

        String[] normalizedScopes = normalizeAndValidateScopes(scopes);

        UUID id = UUID.randomUUID();
        String compactId = id.toString().replace("-", "");
        String secretHex = randomHex(32);
        String rawKey = "vk_" + compactId + "_" + secretHex;
        String saltedHash = hashWithNewSalt(rawKey);

        ApiKey entity = new ApiKey();
        entity.setId(id);
        entity.setName(trimmedName);
        entity.setKeyHash(saltedHash);
        entity.setScopes(normalizedScopes);
        entity.setCreatedAt(OffsetDateTime.now());
        ApiKey saved = apiKeyRepository.saveAndFlush(entity);

        log.info("Issued new API key '{}' (id={}, scopes={})", trimmedName, id, Arrays.toString(normalizedScopes));
        return new IssuedApiKey(saved.getId(), saved.getName(), List.of(saved.getScopes()), rawKey, saved.getCreatedAt());
    }

    @Transactional
    public boolean revokeKey(UUID id) {
        Optional<ApiKey> found = apiKeyRepository.findById(id);
        if (found.isEmpty()) {
            return false;
        }
        ApiKey key = found.get();
        if (key.getRevokedAt() == null) {
            key.setRevokedAt(OffsetDateTime.now());
            apiKeyRepository.saveAndFlush(key);
            log.info("Revoked API key '{}' (id={})", key.getName(), id);
        }
        return true;
    }

    @Transactional(readOnly = true)
    public List<ApiKeySummary> listKeys() {
        List<ApiKey> keys = apiKeyRepository.findAllByOrderByCreatedAtAsc();
        List<ApiKeySummary> result = new ArrayList<>(keys.size());
        for (ApiKey k : keys) {
            result.add(new ApiKeySummary(
                    k.getId(),
                    k.getName(),
                    k.getScopes() == null ? List.of() : List.of(k.getScopes()),
                    k.getCreatedAt(),
                    k.getRevokedAt(),
                    k.getLastUsedAt()
            ));
        }
        return result;
    }

    /**
     * Authenticates a presented raw API key directly against PostgreSQL (without positive caching so
     * revocations take effect immediately) and records {@code last_used_at}.
     */
    public Optional<AuthenticatedKey> authenticateStoredKey(String rawKey) {
        if (rawKey == null || rawKey.isBlank()) {
            return Optional.empty();
        }

        Matcher matcher = PREFIXED_KEY.matcher(rawKey);
        if (matcher.matches()) {
            UUID candidateId = parseCompactUuid(matcher.group(1));
            Optional<ApiKey> opt = apiKeyRepository.findById(candidateId);
            if (opt.isEmpty()) {
                return Optional.empty();
            }
            ApiKey key = opt.get();
            if (key.getRevokedAt() != null || !verifySaltedHash(rawKey, key.getKeyHash())) {
                return Optional.empty();
            }
            recordLastUsed(key.getId());
            return Optional.of(toAuthenticatedKey(key));
        }

        for (ApiKey active : apiKeyRepository.findByRevokedAtIsNull()) {
            if (verifySaltedHash(rawKey, active.getKeyHash())) {
                recordLastUsed(active.getId());
                return Optional.of(toAuthenticatedKey(active));
            }
        }
        return Optional.empty();
    }

    private void recordLastUsed(UUID id) {
        try {
            apiKeyRepository.touchLastUsed(id, OffsetDateTime.now());
        } catch (Exception e) {
            log.debug("Failed to update last_used_at for API key {}: {}", id, e.getMessage());
        }
    }

    private static AuthenticatedKey toAuthenticatedKey(ApiKey key) {
        Set<String> scopeSet = key.getScopes() == null
                ? Set.of()
                : Set.copyOf(Arrays.asList(key.getScopes()));
        return new AuthenticatedKey(key.getId().toString(), scopeSet, false);
    }

    private static String[] normalizeAndValidateScopes(List<String> rawScopes) {
        if (rawScopes == null || rawScopes.isEmpty()) {
            throw new IllegalArgumentException("scopes must contain at least one scope");
        }
        LinkedHashSet<String> normalized = new LinkedHashSet<>();
        for (String s : rawScopes) {
            if (s == null || s.isBlank()) {
                throw new IllegalArgumentException("scopes must not contain blank entries");
            }
            String lower = s.trim().toLowerCase(Locale.ROOT);
            if (!ALLOWED_SCOPES.contains(lower)) {
                throw new IllegalArgumentException("Unsupported API key scope '" + s + "'; allowed: " + ALLOWED_SCOPES);
            }
            normalized.add(lower);
        }
        return normalized.toArray(String[]::new);
    }

    private static String hashWithNewSalt(String rawKey) {
        String saltHex = randomHex(16);
        String digest = ChecksumUtil.sha256((saltHex + ":" + rawKey).getBytes(StandardCharsets.UTF_8));
        return HASH_PREFIX + saltHex + "$" + digest;
    }

    private static boolean verifySaltedHash(String rawKey, String storedHash) {
        if (storedHash == null || !storedHash.startsWith(HASH_PREFIX)) {
            return false;
        }
        String remainder = storedHash.substring(HASH_PREFIX.length());
        int sep = remainder.indexOf('$');
        if (sep <= 0 || sep >= remainder.length() - 1) {
            return false;
        }
        String saltHex = remainder.substring(0, sep);
        String expectedDigestHex = remainder.substring(sep + 1);
        String actualDigestHex = ChecksumUtil.sha256((saltHex + ":" + rawKey).getBytes(StandardCharsets.UTF_8));
        return MessageDigest.isEqual(
                expectedDigestHex.getBytes(StandardCharsets.UTF_8),
                actualDigestHex.getBytes(StandardCharsets.UTF_8)
        );
    }

    private static String randomHex(int numBytes) {
        byte[] bytes = new byte[numBytes];
        RANDOM.nextBytes(bytes);
        return BaseEncoding.base16().lowerCase().encode(bytes);
    }

    private static UUID parseCompactUuid(String hex32) {
        String formatted = hex32.substring(0, 8) + "-" +
                hex32.substring(8, 12) + "-" +
                hex32.substring(12, 16) + "-" +
                hex32.substring(16, 20) + "-" +
                hex32.substring(20, 32);
        return UUID.fromString(formatted);
    }
}
