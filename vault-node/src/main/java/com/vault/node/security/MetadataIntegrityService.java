package com.vault.node.security;

import com.vault.node.metrics.VaultMetrics;
import com.vault.node.model.ObjectMeta;
import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.lang.Nullable;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Authenticates {@link ObjectMeta} records using HMAC-SHA-256 keyed from deployment
 * configuration outside PostgreSQL, protecting against database-only tampering.
 */
@Service
@Slf4j
public class MetadataIntegrityService {

    public static final String HMAC_ALGORITHM = "HmacSHA256";
    public static final String CANONICAL_DOMAIN_TAG = "vault.object-meta.v1";
    public static final String CANONICAL_DOMAIN_TAG_V2 = "vault.object-meta.v2";
    public static final String V2_KEY_ID_PREFIX = "v2:";
    public static final int MIN_KEY_BYTES = 32;
    public static final int MIN_DISTINCT_KEY_BYTES = 8;

    private static final Pattern HEX_PATTERN = Pattern.compile("^[0-9a-fA-F]+$");
    private static final Pattern KEY_ID_PATTERN = Pattern.compile("^[A-Za-z0-9._-]{1,64}$");
    private static final Set<String> WEAK_LITERAL_KEYS = WeakSecretPolicy.EXPOSED_DEFAULT_KEY_MATERIAL;

    private final boolean enabled;
    private final String activeKeyId;
    private final String activeKeyConfig;
    private final String verificationKeysConfig;
    private final boolean allowLegacyUnsigned;
    private final VaultMetrics vaultMetrics;

    private SecretKeySpec activeKey;
    private Map<String, SecretKeySpec> verificationKeyring = Collections.emptyMap();

    @Autowired
    public MetadataIntegrityService(
            @Value("${vault.security.metadata-hmac.enabled:true}") boolean enabled,
            @Value("${vault.security.metadata-hmac.key-id:v1}") String activeKeyId,
            @Value("${vault.security.metadata-hmac.key:}") String activeKeyConfig,
            @Value("${vault.security.metadata-hmac.verification-keys:}") String verificationKeysConfig,
            @Value("${vault.security.metadata-hmac.allow-legacy-unsigned:false}") boolean allowLegacyUnsigned,
            @Nullable VaultMetrics vaultMetrics) {
        this.enabled = enabled;
        this.activeKeyId = activeKeyId == null ? "" : activeKeyId.trim();
        this.activeKeyConfig = activeKeyConfig;
        this.verificationKeysConfig = verificationKeysConfig;
        this.allowLegacyUnsigned = allowLegacyUnsigned;
        this.vaultMetrics = vaultMetrics;
    }

    @PostConstruct
    public void init() {
        if (!enabled) {
            log.warn("SECURITY WARNING: Object metadata HMAC integrity verification is DISABLED "
                    + "(vault.security.metadata-hmac.enabled=false). Database-only metadata tampering will NOT be detected.");
            this.activeKey = null;
            this.verificationKeyring = Collections.emptyMap();
            return;
        }

        validateKeyId(this.activeKeyId, "vault.security.metadata-hmac.key-id");
        SecretKeySpec parsedActive = parseAndValidateSecretKey(
                this.activeKeyConfig, "VAULT_METADATA_HMAC_KEY (vault.security.metadata-hmac.key)");

        Map<String, SecretKeySpec> ring = new HashMap<>();
        ring.put(this.activeKeyId, parsedActive);

        if (StringUtils.hasText(this.verificationKeysConfig)) {
            Map<String, SecretKeySpec> additional = parseVerificationKeys(this.verificationKeysConfig);
            for (Map.Entry<String, SecretKeySpec> entry : additional.entrySet()) {
                SecretKeySpec existing = ring.get(entry.getKey());
                if (existing != null && !MessageDigest.isEqual(existing.getEncoded(), entry.getValue().getEncoded())) {
                    throw new IllegalStateException(
                            "Conflicting HMAC key material configured for key ID '" + entry.getKey()
                                    + "' between active key and vault.security.metadata-hmac.verification-keys.");
                }
                ring.putIfAbsent(entry.getKey(), entry.getValue());
            }
        }

        this.activeKey = parsedActive;
        this.verificationKeyring = Collections.unmodifiableMap(ring);

        if (allowLegacyUnsigned) {
            log.warn("SECURITY NOTICE: vault.security.metadata-hmac.allow-legacy-unsigned=true is active. "
                    + "Unsigned legacy rows are permitted temporarily for verified-baseline rollout; "
                    + "disable allow-legacy-unsigned once backfill is complete.");
        }
        log.info("Object metadata HMAC-SHA-256 protection enabled (activeKeyId='{}', verificationKeyIds={}).",
                this.activeKeyId, this.verificationKeyring.keySet());
    }

    public boolean isEnabled() {
        return enabled;
    }

    public boolean isAllowLegacyUnsigned() {
        return allowLegacyUnsigned;
    }

    public String getActiveKeyId() {
        return activeKeyId;
    }

    public boolean hasVerificationKey(String keyId) {
        return keyId != null && verificationKeyring.containsKey(keyId);
    }

    /**
     * Signs {@code meta} in place using the active HMAC key and active key ID.
     * Normalizes {@code createdAt} to UTC microsecond precision before computing the signature.
     */
    public void sign(ObjectMeta meta) {
        if (meta == null) {
            throw new IllegalArgumentException("ObjectMeta must not be null");
        }
        if (!enabled) {
            return;
        }
        ensureInitialized();
        String taggedKeyId = V2_KEY_ID_PREFIX + activeKeyId;
        if (taggedKeyId.length() > 64) {
            throw new IllegalStateException("metadata-hmac key-id exceeds 61 characters required for v2 prefix.");
        }
        meta.normalizeCreatedAt();
        meta.normalizeRetentionUntil();
        byte[] macBytes = computeHmacBytes(canonicalPayloadV2(meta, activeKeyId), activeKey);
        meta.setMetadataHmacKeyId(taggedKeyId);
        meta.setMetadataHmac(toLowerHex(macBytes));
    }

    /**
     * Verifies {@code meta} against the configured keyring using constant-time comparison.
     * Throws {@link MetadataIntegrityException} on missing, malformed, or mismatched signatures.
     */
    public void verifyOrThrow(ObjectMeta meta) {
        if (meta == null || !enabled) {
            return;
        }
        ensureInitialized();

        String storedHmac = meta.getMetadataHmac();
        String storedKeyId = meta.getMetadataHmacKeyId();
        boolean hmacBlank = !StringUtils.hasText(storedHmac);
        boolean keyIdBlank = !StringUtils.hasText(storedKeyId);

        if (hmacBlank && keyIdBlank) {
            if (allowLegacyUnsigned) {
                if (vaultMetrics != null) {
                    vaultMetrics.incrementMetadataLegacyUnsigned();
                }
                log.warn("Allowing unsigned legacy metadata row during rollout: objectId='{}', version={}, status={}",
                        meta.getObjectId(), meta.getVersion(), meta.getStatus());
                return;
            }
            recordFailure("MISSING_SIGNATURE", meta, null);
            throw new MetadataIntegrityException(
                    "Metadata integrity verification failed: missing HMAC signature for "
                            + meta.getObjectId() + " v" + meta.getVersion());
        }

        if (hmacBlank || keyIdBlank) {
            recordFailure("INCOMPLETE_SIGNATURE_FIELDS", meta, storedKeyId);
            throw new MetadataIntegrityException(
                    "Metadata integrity verification failed: incomplete signature fields for "
                            + meta.getObjectId() + " v" + meta.getVersion());
        }

        String normalizedKeyId = storedKeyId.trim();
        boolean isV2 = normalizedKeyId.startsWith(V2_KEY_ID_PREFIX);
        String lookupKeyId = isV2 ? normalizedKeyId.substring(V2_KEY_ID_PREFIX.length()) : normalizedKeyId;
        SecretKeySpec signingKey = verificationKeyring.get(lookupKeyId);
        if (signingKey == null) {
            recordFailure("UNKNOWN_KEY_ID", meta, normalizedKeyId);
            throw new MetadataIntegrityException(
                    "Metadata integrity verification failed: unknown HMAC key ID '" + normalizedKeyId
                            + "' for " + meta.getObjectId() + " v" + meta.getVersion());
        }

        byte[] actualMacBytes;
        try {
            actualMacBytes = decodeStrictHex32(storedHmac.trim());
        } catch (IllegalArgumentException e) {
            recordFailure("MALFORMED_HMAC_HEX", meta, normalizedKeyId);
            throw new MetadataIntegrityException(
                    "Metadata integrity verification failed: malformed HMAC signature for "
                            + meta.getObjectId() + " v" + meta.getVersion(), e);
        }

        byte[] payload = isV2 ? canonicalPayloadV2(meta, lookupKeyId) : canonicalPayload(meta, lookupKeyId);
        byte[] expectedMacBytes = computeHmacBytes(payload, signingKey);
        if (!MessageDigest.isEqual(expectedMacBytes, actualMacBytes)) {
            recordFailure("SIGNATURE_MISMATCH", meta, normalizedKeyId);
            throw new MetadataIntegrityException(
                    "Metadata integrity verification failed: HMAC mismatch for "
                            + meta.getObjectId() + " v" + meta.getVersion());
        }
    }

    /**
     * Validates static startup configuration without instantiating a Spring bean.
     */
    public static void validateConfiguration(
            boolean enabled,
            String activeKeyId,
            String activeKeyConfig,
            String verificationKeysConfig) {
        if (!enabled) {
            return;
        }
        String trimmedKeyId = activeKeyId == null ? "" : activeKeyId.trim();
        validateKeyId(trimmedKeyId, "vault.security.metadata-hmac.key-id");
        SecretKeySpec active = parseAndValidateSecretKey(
                activeKeyConfig, "VAULT_METADATA_HMAC_KEY (vault.security.metadata-hmac.key)");
        if (StringUtils.hasText(verificationKeysConfig)) {
            Map<String, SecretKeySpec> extra = parseVerificationKeys(verificationKeysConfig);
            SecretKeySpec conflicting = extra.get(trimmedKeyId);
            if (conflicting != null && !MessageDigest.isEqual(active.getEncoded(), conflicting.getEncoded())) {
                throw new IllegalStateException(
                        "Conflicting HMAC key material configured for key ID '" + trimmedKeyId
                                + "' between active key and vault.security.metadata-hmac.verification-keys.");
            }
        }
    }

    public static Map<String, SecretKeySpec> parseVerificationKeys(String config) {
        if (!StringUtils.hasText(config)) {
            return Collections.emptyMap();
        }
        Map<String, SecretKeySpec> keys = new HashMap<>();
        String[] entries = config.split(",");
        for (String rawEntry : entries) {
            String entry = rawEntry.trim();
            if (entry.isEmpty()) {
                continue;
            }
            int eq = entry.indexOf('=');
            if (eq <= 0 || eq == entry.length() - 1) {
                throw new IllegalStateException(
                        "Invalid entry in vault.security.metadata-hmac.verification-keys; expected 'keyId=keyMaterial'.");
            }
            String keyId = entry.substring(0, eq).trim();
            String keyVal = entry.substring(eq + 1).trim();
            validateKeyId(keyId, "vault.security.metadata-hmac.verification-keys");
            SecretKeySpec spec = parseAndValidateSecretKey(
                    keyVal, "vault.security.metadata-hmac.verification-keys[" + keyId + "]");
            SecretKeySpec existing = keys.putIfAbsent(keyId, spec);
            if (existing != null && !MessageDigest.isEqual(existing.getEncoded(), spec.getEncoded())) {
                throw new IllegalStateException(
                        "Duplicate conflicting key material in vault.security.metadata-hmac.verification-keys for key ID '"
                                + keyId + "'.");
            }
        }
        return keys;
    }

    public static SecretKeySpec parseAndValidateSecretKey(String rawConfig, String sourceLabel) {
        if (!StringUtils.hasText(rawConfig)) {
            throw new IllegalStateException(
                    "Metadata HMAC protection is enabled but " + sourceLabel + " is missing or empty.");
        }
        String trimmed = rawConfig.trim();
        String lower = trimmed.toLowerCase();
        if (WEAK_LITERAL_KEYS.contains(lower)
                || lower.startsWith("replace_with")
                || lower.startsWith("dev-only-")) {
            throw new IllegalStateException(
                    "Refusing to start: " + sourceLabel + " uses a known placeholder or exposed default value.");
        }

        byte[] keyBytes = decodeKeyMaterial(trimmed, sourceLabel);
        try {
            if (keyBytes.length < MIN_KEY_BYTES) {
                throw new IllegalStateException(
                        "Refusing to start: " + sourceLabel + " must decode to at least "
                                + MIN_KEY_BYTES + " bytes (256 bits) for HMAC-SHA-256.");
            }
            Set<Byte> distinct = new HashSet<>();
            for (byte b : keyBytes) {
                distinct.add(b);
            }
            if (distinct.size() < MIN_DISTINCT_KEY_BYTES) {
                throw new IllegalStateException(
                        "Refusing to start: " + sourceLabel + " has insufficient entropy.");
            }
            return new SecretKeySpec(keyBytes, HMAC_ALGORITHM);
        } finally {
            Arrays.fill(keyBytes, (byte) 0);
        }
    }

    private static byte[] decodeKeyMaterial(String trimmed, String sourceLabel) {
        if (trimmed.startsWith("hex:")) {
            String hex = trimmed.substring(4).trim();
            return decodeHexBytes(hex, sourceLabel);
        }
        if (trimmed.startsWith("base64:")) {
            String b64 = trimmed.substring(7).trim();
            return decodeBase64Bytes(b64, sourceLabel);
        }
        if (trimmed.startsWith("raw:")) {
            return trimmed.substring(4).getBytes(StandardCharsets.UTF_8);
        }
        if (trimmed.length() >= 64 && trimmed.length() % 2 == 0 && HEX_PATTERN.matcher(trimmed).matches()) {
            return decodeHexBytes(trimmed, sourceLabel);
        }
        return trimmed.getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] decodeHexBytes(String hex, String sourceLabel) {
        if (hex.isEmpty() || hex.length() % 2 != 0 || !HEX_PATTERN.matcher(hex).matches()) {
            throw new IllegalStateException("Invalid hex-encoded key material in " + sourceLabel + ".");
        }
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(hex.charAt(i * 2), 16);
            int lo = Character.digit(hex.charAt(i * 2 + 1), 16);
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    private static byte[] decodeBase64Bytes(String b64, String sourceLabel) {
        if (b64.isEmpty()) {
            throw new IllegalStateException("Empty base64 key material in " + sourceLabel + ".");
        }
        try {
            return Base64.getDecoder().decode(b64);
        } catch (IllegalArgumentException e) {
            try {
                return Base64.getUrlDecoder().decode(b64);
            } catch (IllegalArgumentException e2) {
                throw new IllegalStateException("Invalid base64 key material in " + sourceLabel + ".", e2);
            }
        }
    }

    private static void validateKeyId(String keyId, String sourceLabel) {
        if (!StringUtils.hasText(keyId) || !KEY_ID_PATTERN.matcher(keyId).matches()) {
            throw new IllegalStateException(
                    "Invalid key ID in " + sourceLabel + ": must be 1..64 characters of [A-Za-z0-9._-].");
        }
    }

    private void ensureInitialized() {
        if (activeKey == null) {
            throw new IllegalStateException("MetadataIntegrityService is not initialized with an active HMAC key.");
        }
    }

    private void recordFailure(String reason, ObjectMeta meta, String keyId) {
        if (vaultMetrics != null) {
            vaultMetrics.incrementMetadataHmacFailures();
        }
        log.error("SECURITY ALERT: Object metadata integrity check failed (reason={}, objectId='{}', version={}, status={}, keyId='{}')",
                reason,
                meta.getObjectId(),
                meta.getVersion(),
                meta.getStatus(),
                keyId);
    }

    /**
     * Produces deterministic, length-prefixed canonical bytes over all security-relevant fields.
     */
    byte[] canonicalPayload(ObjectMeta meta, String keyId) {
        try (ByteArrayOutputStream baos = new ByteArrayOutputStream(256);
             DataOutputStream dos = new DataOutputStream(baos)) {
            writeString(dos, CANONICAL_DOMAIN_TAG);
            writeString(dos, keyId);
            writeString(dos, meta.getObjectId());
            writeBoxedLong(dos, meta.getVersion());
            writeBoxedLong(dos, meta.getSizeBytes());
            writeString(dos, meta.getChecksumSha256());
            writeString(dos, meta.getContentType());
            writeString(dos, meta.getDurabilityTier() != null ? meta.getDurabilityTier().name() : null);
            writeBoxedLong(dos, meta.getTerm());
            writeString(dos, meta.getStatus() != null ? meta.getStatus().name() : null);
            writeTimestamp(dos, meta.getCreatedAt());
            if (meta.getChunkSize() != null || meta.getChunkCount() != null) {
                writeBoxedLong(dos, meta.getChunkSize());
                writeBoxedInteger(dos, meta.getChunkCount());
            }
            if (meta.getOwnerCredentialId() != null) {
                writeString(dos, meta.getOwnerCredentialId());
            }
            dos.flush();
            return baos.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException("Failed to serialize canonical ObjectMeta payload", e);
        }
    }

    /**
     * Produces v2 canonical bytes unconditionally binding V18 security columns
     * ({@code tenantId}, {@code customMetadata}, {@code retentionUntil}, {@code legalHold})
     * so database-only attackers cannot clear WORM locks or alter metadata without detection.
     */
    byte[] canonicalPayloadV2(ObjectMeta meta, String keyId) {
        try (ByteArrayOutputStream baos = new ByteArrayOutputStream(320);
             DataOutputStream dos = new DataOutputStream(baos)) {
            writeString(dos, CANONICAL_DOMAIN_TAG_V2);
            writeString(dos, keyId);
            writeString(dos, meta.getObjectId());
            writeBoxedLong(dos, meta.getVersion());
            writeBoxedLong(dos, meta.getSizeBytes());
            writeString(dos, meta.getChecksumSha256());
            writeString(dos, meta.getContentType());
            writeString(dos, meta.getDurabilityTier() != null ? meta.getDurabilityTier().name() : null);
            writeBoxedLong(dos, meta.getTerm());
            writeString(dos, meta.getStatus() != null ? meta.getStatus().name() : null);
            writeTimestamp(dos, meta.getCreatedAt());
            writeBoxedLong(dos, meta.getChunkSize());
            writeBoxedInteger(dos, meta.getChunkCount());
            writeString(dos, meta.getOwnerCredentialId());
            writeString(dos, meta.getTenantId() != null ? meta.getTenantId().toString() : null);
            writeString(dos, meta.getCustomMetadata());
            writeTimestamp(dos, meta.getRetentionUntil());
            dos.writeByte(Boolean.TRUE.equals(meta.getLegalHold()) ? 1 : 0);
            dos.flush();
            return baos.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException("Failed to serialize canonical v2 ObjectMeta payload", e);
        }
    }

    private byte[] computeHmacBytes(byte[] payload, SecretKeySpec keySpec) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(keySpec);
            return mac.doFinal(payload);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to compute metadata HMAC-SHA-256", e);
        }
    }

    private static void writeString(DataOutputStream dos, String value) throws IOException {
        if (value == null) {
            dos.writeByte(0);
            return;
        }
        byte[] utf8 = value.getBytes(StandardCharsets.UTF_8);
        dos.writeByte(1);
        dos.writeInt(utf8.length);
        dos.write(utf8);
    }

    private static void writeBoxedLong(DataOutputStream dos, Long value) throws IOException {
        if (value == null) {
            dos.writeByte(0);
            return;
        }
        dos.writeByte(1);
        dos.writeLong(value);
    }

    private static void writeBoxedInteger(DataOutputStream dos, Integer value) throws IOException {
        if (value == null) {
            dos.writeByte(0);
            return;
        }
        dos.writeByte(1);
        dos.writeInt(value);
    }

    private static void writeTimestamp(DataOutputStream dos, OffsetDateTime ts) throws IOException {
        if (ts == null) {
            dos.writeByte(0);
            return;
        }
        Instant truncated = ts.toInstant().truncatedTo(ChronoUnit.MICROS);
        dos.writeByte(1);
        dos.writeLong(truncated.getEpochSecond());
        dos.writeInt(truncated.getNano());
    }

    private static byte[] decodeStrictHex32(String hex) {
        if (hex.length() != 64 || !HEX_PATTERN.matcher(hex).matches()) {
            throw new IllegalArgumentException("Expected 64-character hex HMAC-SHA-256 signature");
        }
        byte[] out = new byte[32];
        for (int i = 0; i < 32; i++) {
            int hi = Character.digit(hex.charAt(i * 2), 16);
            int lo = Character.digit(hex.charAt(i * 2 + 1), 16);
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    private static String toLowerHex(byte[] bytes) {
        char[] hexChars = new char[bytes.length * 2];
        final char[] alphabet = "0123456789abcdef".toCharArray();
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            hexChars[i * 2] = alphabet[v >>> 4];
            hexChars[i * 2 + 1] = alphabet[v & 0x0F];
        }
        return new String(hexChars);
    }
}

