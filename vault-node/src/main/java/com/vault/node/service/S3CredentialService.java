package com.vault.node.service;

import com.vault.node.model.S3Credential;
import com.vault.node.repository.S3CredentialRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Manages S3 access credentials whose secret access keys are encrypted at rest with AES-256-GCM
 * using {@code VAULT_S3_MASTER_KEY}. Secrets are returned once on creation and decrypted only when
 * verifying SigV4 signatures against non-revoked rows.
 */
@Service
@Slf4j
public class S3CredentialService {

    private static final String AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int AES_256_KEY_BYTES = 32;
    private static final int GCM_IV_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final int MIN_DISTINCT_KEY_BYTES = 8;
    private static final char[] ACCESS_KEY_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".toCharArray();
    private static final Pattern HEX_PATTERN = Pattern.compile("^[0-9a-fA-F]+$");
    private static final Pattern KEY_ID_PATTERN = Pattern.compile("^[A-Za-z0-9._-]{1,64}$");
    private static final Set<String> WEAK_LITERAL_KEYS = Set.of(
            "changeme", "vault_secret", "vault-secret", "secret", "secret123",
            "password", "admin", "test-key", "vault-dev-key", "dev-only-node-secret",
            "dev-only-s3-master-key", "00000000000000000000000000000000"
    );
    private static final SecureRandom RANDOM = new SecureRandom();

    public record IssuedS3Credential(
            String accessKeyId,
            String secretAccessKey,
            String keyId,
            String name,
            List<String> scopes,
            OffsetDateTime createdAt) {}

    public record S3CredentialSummary(
            String accessKeyId,
            String keyId,
            String name,
            List<String> scopes,
            OffsetDateTime createdAt,
            OffsetDateTime revokedAt) {}

    public record ResolvedS3Credential(
            String accessKeyId,
            String secretAccessKey,
            Set<String> scopes) {}

    private final S3CredentialRepository s3CredentialRepository;
    private final String primaryKeyId;
    private final SecretKey primaryEncryptionKey;
    private final Map<String, SecretKey> decryptionKeys;

    public S3CredentialService(
            S3CredentialRepository s3CredentialRepository,
            @Value("${vault.s3.master-key:}") String masterKeyConfig,
            @Value("${vault.s3.master-key-id:s3k1}") String masterKeyId,
            @Value("${vault.s3.master-verification-keys:}") String verificationKeysConfig) {
        this.s3CredentialRepository = s3CredentialRepository;
        this.primaryKeyId = StringUtils.hasText(masterKeyId) ? masterKeyId.trim() : "s3k1";
        validateKeyId(this.primaryKeyId, "vault.s3.master-key-id");

        Map<String, SecretKey> keys = new HashMap<>();
        if (StringUtils.hasText(masterKeyConfig)) {
            this.primaryEncryptionKey = parseAndValidateAes256Key(masterKeyConfig, "vault.s3.master-key");
            keys.put(this.primaryKeyId, this.primaryEncryptionKey);
        } else {
            this.primaryEncryptionKey = null;
        }
        if (StringUtils.hasText(verificationKeysConfig)) {
            for (String entry : verificationKeysConfig.split(",")) {
                String trimmed = entry.trim();
                if (trimmed.isEmpty()) {
                    continue;
                }
                int eq = trimmed.indexOf('=');
                if (eq <= 0 || eq >= trimmed.length() - 1) {
                    throw new IllegalStateException(
                            "Invalid entry in vault.s3.master-verification-keys: expected <keyId>=<key>");
                }
                String kid = trimmed.substring(0, eq).trim();
                String keyVal = trimmed.substring(eq + 1).trim();
                validateKeyId(kid, "vault.s3.master-verification-keys");
                keys.put(kid, parseAndValidateAes256Key(
                        keyVal, "vault.s3.master-verification-keys[" + kid + "]"));
            }
        }
        this.decryptionKeys = Map.copyOf(keys);
    }

    /**
     * Validates master key configuration for non-dev startup fail-fast checks.
     */
    public static void validateRequiredConfiguration(
            String masterKeyConfig, String masterKeyId, String verificationKeysConfig) {
        validateKeyId(masterKeyId, "vault.s3.master-key-id");
        parseAndValidateAes256Key(masterKeyConfig, "vault.s3.master-key");
        if (StringUtils.hasText(verificationKeysConfig)) {
            for (String entry : verificationKeysConfig.split(",")) {
                String trimmed = entry.trim();
                if (trimmed.isEmpty()) {
                    continue;
                }
                int eq = trimmed.indexOf('=');
                if (eq <= 0 || eq >= trimmed.length() - 1) {
                    throw new IllegalStateException(
                            "Invalid entry in vault.s3.master-verification-keys: expected <keyId>=<key>");
                }
                String kid = trimmed.substring(0, eq).trim();
                String keyVal = trimmed.substring(eq + 1).trim();
                validateKeyId(kid, "vault.s3.master-verification-keys");
                parseAndValidateAes256Key(keyVal, "vault.s3.master-verification-keys[" + kid + "]");
            }
        }
    }

    @Transactional
    public IssuedS3Credential createCredential(String name, List<String> scopes) {
        if (primaryEncryptionKey == null) {
            throw new IllegalStateException("VAULT_S3_MASTER_KEY is required to issue S3 credentials");
        }
        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("S3 credential name must not be blank");
        }
        String trimmedName = name.trim();
        if (trimmedName.length() > 255) {
            throw new IllegalArgumentException("S3 credential name exceeds 255 characters");
        }

        String[] normalizedScopes = normalizeAndValidateScopes(scopes);
        String accessKeyId = generateAccessKeyId();
        String secretAccessKey = generateSecretAccessKey();
        byte[] encrypted = encryptSecret(secretAccessKey, accessKeyId);

        S3Credential entity = new S3Credential();
        entity.setAccessKeyId(accessKeyId);
        entity.setSecretEncrypted(encrypted);
        entity.setKeyId(primaryKeyId);
        entity.setName(trimmedName);
        entity.setScopes(normalizedScopes);
        entity.setCreatedAt(OffsetDateTime.now());
        S3Credential saved = s3CredentialRepository.saveAndFlush(entity);

        log.info("Issued S3 credential '{}' (accessKeyId={}, keyId={}, scopes={})",
                trimmedName, accessKeyId, primaryKeyId, Arrays.toString(normalizedScopes));
        return new IssuedS3Credential(
                saved.getAccessKeyId(),
                secretAccessKey,
                saved.getKeyId(),
                saved.getName(),
                List.of(saved.getScopes()),
                saved.getCreatedAt()
        );
    }

    @Transactional(readOnly = true)
    public List<S3CredentialSummary> listCredentials() {
        List<S3Credential> rows = s3CredentialRepository.findAllByOrderByCreatedAtAsc();
        List<S3CredentialSummary> summaries = new ArrayList<>(rows.size());
        for (S3Credential row : rows) {
            summaries.add(new S3CredentialSummary(
                    row.getAccessKeyId(),
                    row.getKeyId(),
                    row.getName(),
                    row.getScopes() == null ? List.of() : List.of(row.getScopes()),
                    row.getCreatedAt(),
                    row.getRevokedAt()
            ));
        }
        return summaries;
    }

    @Transactional
    public boolean revokeCredential(String accessKeyId) {
        if (accessKeyId == null || accessKeyId.isBlank()) {
            return false;
        }
        Optional<S3Credential> found = s3CredentialRepository.findById(accessKeyId.trim());
        if (found.isEmpty()) {
            return false;
        }
        S3Credential cred = found.get();
        if (cred.getRevokedAt() == null) {
            cred.setRevokedAt(OffsetDateTime.now());
            s3CredentialRepository.saveAndFlush(cred);
            log.info("Revoked S3 credential '{}' (accessKeyId={})", cred.getName(), accessKeyId);
        }
        return true;
    }

    /**
     * Resolves an active (non-revoked) S3 credential directly from PostgreSQL without positive
     * caching so revocations take effect immediately.
     */
    @Transactional(readOnly = true)
    public Optional<ResolvedS3Credential> resolveActiveCredential(String accessKeyId) {
        if (accessKeyId == null || accessKeyId.isBlank()) {
            return Optional.empty();
        }
        Optional<S3Credential> opt = s3CredentialRepository.findById(accessKeyId.trim());
        if (opt.isEmpty()) {
            return Optional.empty();
        }
        S3Credential cred = opt.get();
        if (cred.getRevokedAt() != null) {
            return Optional.empty();
        }
        String plaintextSecret = decryptSecret(cred);
        Set<String> scopeSet = cred.getScopes() == null
                ? Set.of()
                : Set.copyOf(Arrays.asList(cred.getScopes()));
        return Optional.of(new ResolvedS3Credential(cred.getAccessKeyId(), plaintextSecret, scopeSet));
    }

    byte[] encryptSecret(String plaintextSecret, String accessKeyId) {
        byte[] iv = new byte[GCM_IV_BYTES];
        RANDOM.nextBytes(iv);
        byte[] plainBytes = plaintextSecret.getBytes(StandardCharsets.UTF_8);
        try {
            Cipher cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, primaryEncryptionKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
            cipher.updateAAD(accessKeyId.getBytes(StandardCharsets.UTF_8));
            byte[] ciphertext = cipher.doFinal(plainBytes);
            byte[] combined = new byte[iv.length + ciphertext.length];
            System.arraycopy(iv, 0, combined, 0, iv.length);
            System.arraycopy(ciphertext, 0, combined, iv.length, ciphertext.length);
            return combined;
        } catch (Exception e) {
            throw new IllegalStateException("Failed to encrypt S3 credential secret", e);
        } finally {
            Arrays.fill(plainBytes, (byte) 0);
        }
    }

    String decryptSecret(S3Credential cred) {
        SecretKey key = decryptionKeys.get(cred.getKeyId());
        if (key == null) {
            throw new IllegalStateException(
                    "No VAULT_S3_MASTER_KEY registered for credential keyId='" + cred.getKeyId() + "'");
        }
        byte[] combined = cred.getSecretEncrypted();
        if (combined == null || combined.length <= GCM_IV_BYTES + (GCM_TAG_BITS / 8)) {
            throw new IllegalStateException("Corrupt encrypted S3 secret payload for " + cred.getAccessKeyId());
        }
        byte[] iv = Arrays.copyOfRange(combined, 0, GCM_IV_BYTES);
        byte[] ciphertext = Arrays.copyOfRange(combined, GCM_IV_BYTES, combined.length);
        try {
            Cipher cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, iv));
            cipher.updateAAD(cred.getAccessKeyId().getBytes(StandardCharsets.UTF_8));
            byte[] plain = cipher.doFinal(ciphertext);
            try {
                return new String(plain, StandardCharsets.UTF_8);
            } finally {
                Arrays.fill(plain, (byte) 0);
            }
        } catch (Exception e) {
            throw new IllegalStateException("Failed to decrypt S3 secret for " + cred.getAccessKeyId(), e);
        }
    }

    private static String generateAccessKeyId() {
        StringBuilder sb = new StringBuilder(20);
        sb.append("VLT");
        for (int i = 0; i < 17; i++) {
            sb.append(ACCESS_KEY_ALPHABET[RANDOM.nextInt(ACCESS_KEY_ALPHABET.length)]);
        }
        return sb.toString();
    }

    private static String generateSecretAccessKey() {
        byte[] randomBytes = new byte[30];
        RANDOM.nextBytes(randomBytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(randomBytes);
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
            if (!ApiKeyService.ALLOWED_SCOPES.contains(lower)) {
                throw new IllegalArgumentException(
                        "Unsupported S3 credential scope '" + s + "'; allowed: " + ApiKeyService.ALLOWED_SCOPES);
            }
            normalized.add(lower);
        }
        return normalized.toArray(String[]::new);
    }

    private static SecretKey parseAndValidateAes256Key(String rawConfig, String sourceLabel) {
        if (!StringUtils.hasText(rawConfig)) {
            throw new IllegalStateException("Refusing to start: " + sourceLabel + " is missing or empty.");
        }
        String trimmed = rawConfig.trim();
        String lower = trimmed.toLowerCase(Locale.ROOT);
        if (WEAK_LITERAL_KEYS.contains(lower)
                || lower.startsWith("replace_with")
                || lower.startsWith("dev-only-")) {
            throw new IllegalStateException(
                    "Refusing to start: " + sourceLabel + " uses a known placeholder or exposed default value.");
        }

        boolean explicitBinaryEncoding = trimmed.startsWith("hex:") || trimmed.startsWith("base64:")
                || (trimmed.length() >= 64 && trimmed.length() % 2 == 0 && HEX_PATTERN.matcher(trimmed).matches());
        byte[] decoded = decodeKeyMaterial(trimmed, sourceLabel);
        byte[] aesKey = null;
        try {
            if (decoded.length < AES_256_KEY_BYTES) {
                throw new IllegalStateException(
                        "Refusing to start: " + sourceLabel + " must decode to at least "
                                + AES_256_KEY_BYTES + " bytes (256 bits) for AES-256-GCM.");
            }
            Set<Byte> distinct = new HashSet<>();
            for (byte b : decoded) {
                distinct.add(b);
            }
            if (distinct.size() < MIN_DISTINCT_KEY_BYTES) {
                throw new IllegalStateException("Refusing to start: " + sourceLabel + " has insufficient entropy.");
            }
            if (decoded.length == AES_256_KEY_BYTES) {
                aesKey = Arrays.copyOf(decoded, AES_256_KEY_BYTES);
            } else if (explicitBinaryEncoding) {
                throw new IllegalStateException(
                        "Refusing to start: encoded " + sourceLabel + " must decode to exact 32 bytes for AES-256-GCM.");
            } else {
                aesKey = MessageDigest.getInstance("SHA-256").digest(decoded);
            }
            return new SecretKeySpec(aesKey, "AES");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        } finally {
            Arrays.fill(decoded, (byte) 0);
            if (aesKey != null) {
                Arrays.fill(aesKey, (byte) 0);
            }
        }
    }

    private static byte[] decodeKeyMaterial(String trimmed, String sourceLabel) {
        if (trimmed.startsWith("hex:")) {
            return decodeHexBytes(trimmed.substring(4).trim(), sourceLabel);
        }
        if (trimmed.startsWith("base64:")) {
            return decodeBase64Bytes(trimmed.substring(7).trim(), sourceLabel);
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
            out[i] = (byte) ((Character.digit(hex.charAt(i * 2), 16) << 4)
                    | Character.digit(hex.charAt(i * 2 + 1), 16));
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
        if (!StringUtils.hasText(keyId) || !KEY_ID_PATTERN.matcher(keyId.trim()).matches()) {
            throw new IllegalStateException(
                    "Invalid key ID in " + sourceLabel + ": expected 1-64 [A-Za-z0-9._-] chars.");
        }
    }
}
