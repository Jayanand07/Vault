package com.vault.node.security;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.extern.slf4j.Slf4j;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * External {@link KeyManagementProvider} backed by HashiCorp Vault's Transit Secrets Engine
 * ({@code /v1/{mount}/encrypt/{key}} and {@code /v1/{mount}/decrypt/{key}}).
 * Uses pure-JDK {@link HttpClient}, binds envelope AAD as Transit {@code context},
 * enforces HTTPS outside explicit local test opt-in, and never logs tokens or plaintext DEKs.
 */
@Slf4j
public class VaultTransitKmsProvider implements KeyManagementProvider {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Pattern SAFE_SEGMENT = Pattern.compile("^[A-Za-z0-9._-]+$");

    private final boolean enabled;
    private final URI baseUri;
    private final String mount;
    private final String defaultKeyName;
    private final String token;
    private final String namespace;
    private final HttpClient httpClient;

    public VaultTransitKmsProvider(
            boolean enabled,
            String address,
            String mount,
            String defaultKeyName,
            String token,
            String namespace,
            boolean allowInsecureHttp) {
        this.enabled = enabled;
        this.mount = normalizeSegment(mount == null || mount.isBlank() ? "transit" : mount, "mount");
        this.defaultKeyName = defaultKeyName == null ? "" : defaultKeyName.trim();
        this.token = token == null ? "" : token.trim();
        this.namespace = (namespace == null || namespace.isBlank()) ? null : namespace.trim();
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .build();

        if (!enabled) {
            this.baseUri = null;
            return;
        }
        this.baseUri = validateAddress(address, allowInsecureHttp);
        if (this.defaultKeyName.isEmpty() || !SAFE_SEGMENT.matcher(this.defaultKeyName).matches()) {
            throw new IllegalStateException("Invalid or empty KMS key name for VaultTransitKmsProvider.");
        }
        if (this.token.isEmpty()) {
            throw new IllegalStateException("Vault Transit KMS token must not be empty when enabled.");
        }
    }

    public static URI validateAddress(String address, boolean allowInsecureHttp) {
        if (address == null || address.isBlank()) {
            throw new IllegalStateException("KMS address is required when external Vault Transit KMS is enabled.");
        }
        URI uri = URI.create(address.trim().replaceAll("/+$", ""));
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!"https".equals(scheme) && !(allowInsecureHttp && "http".equals(scheme))) {
            throw new IllegalStateException("Vault Transit KMS address must use HTTPS.");
        }
        if (uri.getHost() == null || uri.getHost().isBlank()) {
            throw new IllegalStateException("Vault Transit KMS address must include a host.");
        }
        return uri;
    }

    @Override
    public boolean isEnabled() {
        return enabled;
    }

    @Override
    public String activeKeyId() {
        return defaultKeyName;
    }

    @Override
    public byte[] wrapDek(String kekId, byte[] plaintextDek, byte[] aad) {
        ensureEnabled();
        String keyName = resolveKeyName(kekId);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("plaintext", Base64.getEncoder().encodeToString(plaintextDek));
        if (aad != null && aad.length > 0) {
            body.put("context", Base64.getEncoder().encodeToString(aad));
        }
        JsonNode data = postTransit("encrypt/" + keyName, body);
        String ciphertext = data.path("ciphertext").asText(null);
        if (ciphertext == null || ciphertext.isBlank()) {
            throw new IllegalStateException("Vault Transit encrypt response missing ciphertext.");
        }
        return ciphertext.getBytes(StandardCharsets.UTF_8);
    }

    @Override
    public byte[] unwrapDek(String kekId, byte[] wrappedDek, byte[] aad) {
        ensureEnabled();
        String keyName = resolveKeyName(kekId);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("ciphertext", new String(wrappedDek, StandardCharsets.UTF_8));
        if (aad != null && aad.length > 0) {
            body.put("context", Base64.getEncoder().encodeToString(aad));
        }
        JsonNode data = postTransit("decrypt/" + keyName, body);
        String plaintextB64 = data.path("plaintext").asText(null);
        if (plaintextB64 == null || plaintextB64.isBlank()) {
            throw new IllegalStateException("Vault Transit decrypt response missing plaintext.");
        }
        return Base64.getDecoder().decode(plaintextB64);
    }

    private JsonNode postTransit(String relativeOp, Map<String, Object> payload) {
        try {
            String json = MAPPER.writeValueAsString(payload);
            URI uri = URI.create(baseUri.toString() + "/v1/" + mount + "/" + relativeOp);
            HttpRequest.Builder req = HttpRequest.newBuilder(uri)
                    .timeout(Duration.ofSeconds(10))
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json")
                    .header("X-Vault-Token", token)
                    .POST(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8));
            if (namespace != null) {
                req.header("X-Vault-Namespace", namespace);
            }
            HttpResponse<String> resp = httpClient.send(req.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (resp.statusCode() != 200) {
                throw new IllegalStateException("Vault Transit KMS request failed with HTTP " + resp.statusCode());
            }
            JsonNode root = MAPPER.readTree(resp.body());
            JsonNode data = root.path("data");
            if (data.isMissingNode() || data.isNull()) {
                throw new IllegalStateException("Vault Transit KMS response missing 'data' object.");
            }
            return data;
        } catch (IllegalStateException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("Vault Transit KMS call failed: " + e.getMessage(), e);
        }
    }

    private String resolveKeyName(String kekId) {
        String candidate = (kekId == null || kekId.isBlank()) ? defaultKeyName : kekId.trim();
        return normalizeSegment(candidate, "kekId");
    }

    private static String normalizeSegment(String value, String label) {
        String cleaned = value == null ? "" : value.trim().replaceAll("^/+|/+$", "");
        if (cleaned.isEmpty() || !SAFE_SEGMENT.matcher(cleaned).matches()) {
            throw new IllegalArgumentException("Invalid Vault Transit " + label + " segment.");
        }
        return cleaned;
    }

    private void ensureEnabled() {
        if (!enabled) {
            throw new IllegalStateException("VaultTransitKmsProvider is disabled.");
        }
    }
}
