package com.vault.node.security;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.extern.slf4j.Slf4j;

import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Pure-JDK OIDC / Supabase JWT verifier supporting {@code RS256} and {@code ES256} tokens
 * validated against a remote JWKS document with TTL caching and unknown-{@code kid} refresh backoff.
 * Rejects {@code alg=none}, symmetric algorithms, missing/expired claims, and non-HTTPS JWKS URIs
 * unless explicitly opted in for local testing.
 */
@Slf4j
public class JwksJwtVerifier {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Base64.Decoder B64_URL = Base64.getUrlDecoder();
    private static final Duration MIN_REFRESH_BACKOFF = Duration.ofSeconds(10);

    public record VerifiedJwt(
            String subject,
            String issuer,
            Set<String> scopes,
            String tenantId,
            Instant expiresAt) {}

    private final boolean enabled;
    private final URI jwksUri;
    private final String expectedIssuer;
    private final String expectedAudience;
    private final Duration clockSkew;
    private final Duration cacheTtl;
    private final Clock clock;
    private final HttpClient httpClient;

    private volatile Map<String, PublicKey> cachedKeys = Collections.emptyMap();
    private volatile Instant cacheLoadedAt = Instant.EPOCH;
    private volatile Instant lastRefreshAttempt = Instant.EPOCH;

    public JwksJwtVerifier(
            boolean enabled,
            String jwksUriStr,
            String expectedIssuer,
            String expectedAudience,
            Duration clockSkew,
            Duration cacheTtl,
            boolean allowInsecureHttp,
            Clock clock) {
        this.enabled = enabled;
        this.expectedIssuer = normalizeBlank(expectedIssuer);
        this.expectedAudience = normalizeBlank(expectedAudience);
        this.clockSkew = clockSkew != null ? clockSkew : Duration.ofSeconds(60);
        this.cacheTtl = cacheTtl != null ? cacheTtl : Duration.ofMinutes(15);
        this.clock = clock != null ? clock : Clock.systemUTC();
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .build();

        if (!enabled) {
            this.jwksUri = null;
            return;
        }
        URI parsed = validateJwksUri(jwksUriStr, allowInsecureHttp);
        this.jwksUri = parsed;
    }

    public boolean isEnabled() {
        return enabled;
    }

    public static URI validateJwksUri(String jwksUriStr, boolean allowInsecureHttp) {
        if (jwksUriStr == null || jwksUriStr.isBlank()) {
            throw new IllegalStateException("vault.security.jwt.jwks-uri is required when JWT auth is enabled.");
        }
        URI uri;
        try {
            uri = URI.create(jwksUriStr.trim());
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("Invalid vault.security.jwt.jwks-uri: " + jwksUriStr, e);
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!"https".equals(scheme) && !(allowInsecureHttp && "http".equals(scheme))) {
            throw new IllegalStateException(
                    "vault.security.jwt.jwks-uri must use HTTPS (set allow-insecure-http=true only for local tests).");
        }
        if (uri.getHost() == null || uri.getHost().isBlank()) {
            throw new IllegalStateException("vault.security.jwt.jwks-uri must include a valid host.");
        }
        return uri;
    }

    public Optional<VerifiedJwt> verify(String rawToken) {
        if (!enabled || rawToken == null || rawToken.isBlank()) {
            return Optional.empty();
        }
        String[] parts = rawToken.trim().split("\\.");
        if (parts.length != 3) {
            return Optional.empty();
        }
        try {
            JsonNode header = MAPPER.readTree(B64_URL.decode(parts[0]));
            String alg = header.path("alg").asText("");
            if (!"RS256".equals(alg) && !"ES256".equals(alg)) {
                log.debug("Rejected JWT with unsupported alg={}", alg);
                return Optional.empty();
            }
            String kid = normalizeBlank(header.path("kid").asText(null));
            PublicKey key = resolveKey(kid);
            if (key == null) {
                log.debug("No JWKS key matched JWT kid={}", kid);
                return Optional.empty();
            }

            byte[] signingInput = (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII);
            byte[] signature = B64_URL.decode(parts[2]);
            if (!verifySignature(alg, key, signingInput, signature)) {
                return Optional.empty();
            }

            JsonNode claims = MAPPER.readTree(B64_URL.decode(parts[1]));
            Instant now = clock.instant();

            if (!claims.hasNonNull("exp")) {
                return Optional.empty();
            }
            Instant exp = Instant.ofEpochSecond(claims.get("exp").asLong());
            if (!exp.plus(clockSkew).isAfter(now)) {
                return Optional.empty();
            }
            if (claims.hasNonNull("nbf")) {
                Instant nbf = Instant.ofEpochSecond(claims.get("nbf").asLong());
                if (nbf.minus(clockSkew).isAfter(now)) {
                    return Optional.empty();
                }
            }

            String iss = normalizeBlank(claims.path("iss").asText(null));
            if (expectedIssuer != null && !expectedIssuer.equals(iss)) {
                return Optional.empty();
            }
            if (expectedAudience != null && !audienceMatches(claims.get("aud"), expectedAudience)) {
                return Optional.empty();
            }

            String subject = normalizeBlank(claims.path("sub").asText(null));
            if (subject == null) {
                return Optional.empty();
            }
            Set<String> scopes = extractScopes(claims);
            String tenantId = extractTenantId(claims);
            return Optional.of(new VerifiedJwt(subject, iss, scopes, tenantId, exp));
        } catch (Exception e) {
            log.debug("JWT verification failed: {}", e.getMessage());
            return Optional.empty();
        }
    }

    private PublicKey resolveKey(String kid) {
        Instant now = clock.instant();
        Map<String, PublicKey> keys = cachedKeys;
        boolean expired = keys.isEmpty() || Duration.between(cacheLoadedAt, now).compareTo(cacheTtl) >= 0;
        if (expired) {
            refreshKeys(now);
            keys = cachedKeys;
        }
        PublicKey matched = lookupKey(keys, kid);
        if (matched == null && Duration.between(lastRefreshAttempt, now).compareTo(MIN_REFRESH_BACKOFF) >= 0) {
            refreshKeys(now);
            matched = lookupKey(cachedKeys, kid);
        }
        return matched;
    }

    private static PublicKey lookupKey(Map<String, PublicKey> keys, String kid) {
        if (kid != null) {
            return keys.get(kid);
        }
        return keys.size() == 1 ? keys.values().iterator().next() : null;
    }

    private synchronized void refreshKeys(Instant now) {
        if (!cachedKeys.isEmpty()
                && Duration.between(cacheLoadedAt, now).compareTo(cacheTtl) < 0
                && Duration.between(lastRefreshAttempt, now).compareTo(MIN_REFRESH_BACKOFF) < 0) {
            return;
        }
        lastRefreshAttempt = now;
        try {
            HttpRequest req = HttpRequest.newBuilder(jwksUri)
                    .timeout(Duration.ofSeconds(5))
                    .header("Accept", "application/json")
                    .GET()
                    .build();
            HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (resp.statusCode() != 200) {
                log.warn("JWKS fetch from {} returned HTTP {}", jwksUri, resp.statusCode());
                return;
            }
            Map<String, PublicKey> parsed = parseJwks(resp.body());
            if (!parsed.isEmpty()) {
                this.cachedKeys = Collections.unmodifiableMap(parsed);
                this.cacheLoadedAt = now;
            }
        } catch (Exception e) {
            log.warn("Failed fetching JWKS from {}: {}", jwksUri, e.getMessage());
        }
    }

    static Map<String, PublicKey> parseJwks(String json) throws Exception {
        JsonNode root = MAPPER.readTree(json);
        JsonNode keysNode = root.path("keys");
        if (!keysNode.isArray()) {
            return Collections.emptyMap();
        }
        Map<String, PublicKey> out = new HashMap<>();
        for (JsonNode jwk : keysNode) {
            String kty = jwk.path("kty").asText("");
            String use = jwk.path("use").asText("sig");
            if (!"sig".equals(use)) {
                continue;
            }
            String kid = normalizeBlank(jwk.path("kid").asText(null));
            if (kid == null) {
                kid = "default";
            }
            if ("RSA".equals(kty)) {
                BigInteger n = new BigInteger(1, B64_URL.decode(jwk.get("n").asText()));
                BigInteger e = new BigInteger(1, B64_URL.decode(jwk.get("e").asText()));
                PublicKey pub = KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(n, e));
                out.put(kid, pub);
            } else if ("EC".equals(kty) && "P-256".equals(jwk.path("crv").asText(""))) {
                BigInteger x = new BigInteger(1, B64_URL.decode(jwk.get("x").asText()));
                BigInteger y = new BigInteger(1, B64_URL.decode(jwk.get("y").asText()));
                AlgorithmParameters params = AlgorithmParameters.getInstance("EC");
                params.init(new ECGenParameterSpec("secp256r1"));
                ECParameterSpec ecSpec = params.getParameterSpec(ECParameterSpec.class);
                PublicKey pub = KeyFactory.getInstance("EC").generatePublic(
                        new ECPublicKeySpec(new ECPoint(x, y), ecSpec));
                out.put(kid, pub);
            }
        }
        return out;
    }

    private static boolean verifySignature(String alg, PublicKey key, byte[] input, byte[] sigBytes) throws Exception {
        if ("RS256".equals(alg)) {
            if (!"RSA".equalsIgnoreCase(key.getAlgorithm())) {
                return false;
            }
            Signature sig = Signature.getInstance("SHA256withRSA");
            sig.initVerify(key);
            sig.update(input);
            return sig.verify(sigBytes);
        }
        if ("ES256".equals(alg)) {
            if (!"EC".equalsIgnoreCase(key.getAlgorithm()) || sigBytes.length != 64) {
                return false;
            }
            byte[] derSig = joseRsToDer(sigBytes);
            Signature sig = Signature.getInstance("SHA256withECDSA");
            sig.initVerify(key);
            sig.update(input);
            return sig.verify(derSig);
        }
        return false;
    }

    /** Converts IEEE P1363 64-byte raw (R||S) ES256 signature to ASN.1 DER format required by JCA. */
    private static byte[] joseRsToDer(byte[] joseSig) {
        byte[] r = trimAndPadUnsignedInt(joseSig, 0, 32);
        byte[] s = trimAndPadUnsignedInt(joseSig, 32, 32);
        int totalLen = 2 + r.length + 2 + s.length;
        byte[] der = new byte[2 + totalLen];
        int p = 0;
        der[p++] = 0x30;
        der[p++] = (byte) totalLen;
        der[p++] = 0x02;
        der[p++] = (byte) r.length;
        System.arraycopy(r, 0, der, p, r.length);
        p += r.length;
        der[p++] = 0x02;
        der[p++] = (byte) s.length;
        System.arraycopy(s, 0, der, p, s.length);
        return der;
    }

    private static byte[] trimAndPadUnsignedInt(byte[] src, int offset, int len) {
        int start = offset;
        int end = offset + len;
        while (start < end - 1 && src[start] == 0) {
            start++;
        }
        boolean needsSignPad = (src[start] & 0x80) != 0;
        byte[] out = new byte[(end - start) + (needsSignPad ? 1 : 0)];
        System.arraycopy(src, start, out, needsSignPad ? 1 : 0, end - start);
        return out;
    }

    private static boolean audienceMatches(JsonNode audNode, String expected) {
        if (audNode == null || audNode.isNull()) {
            return false;
        }
        if (audNode.isTextual()) {
            return expected.equals(audNode.asText());
        }
        if (audNode.isArray()) {
            for (JsonNode item : audNode) {
                if (expected.equals(item.asText())) {
                    return true;
                }
            }
        }
        return false;
    }

    private static Set<String> extractScopes(JsonNode claims) {
        Set<String> scopes = new LinkedHashSet<>();
        addSpaceDelimited(scopes, claims.path("scope").asText(null));
        addArray(scopes, claims.get("scp"));
        addArray(scopes, claims.get("vault_scopes"));
        JsonNode appMeta = claims.get("app_metadata");
        if (appMeta != null && appMeta.isObject()) {
            addArray(scopes, appMeta.get("vault_scopes"));
            String appRole = normalizeBlank(appMeta.path("role").asText(null));
            if ("vault_admin".equals(appRole) || "admin".equals(appRole)) {
                scopes.add("admin");
            }
        }
        if (scopes.isEmpty()) {
            String role = normalizeBlank(claims.path("role").asText(null));
            if ("authenticated".equals(role)) {
                scopes.add("read");
                scopes.add("write");
            } else if ("service_role".equals(role)) {
                scopes.add("admin");
            }
        }
        return Collections.unmodifiableSet(scopes);
    }

    private static String extractTenantId(JsonNode claims) {
        String direct = normalizeBlank(claims.path("tenant_id").asText(null));
        if (direct != null) {
            return direct;
        }
        JsonNode appMeta = claims.get("app_metadata");
        if (appMeta != null && appMeta.isObject()) {
            return normalizeBlank(appMeta.path("tenant_id").asText(null));
        }
        return null;
    }

    private static void addSpaceDelimited(Set<String> target, String value) {
        if (value == null || value.isBlank()) {
            return;
        }
        for (String token : value.trim().split("\\s+")) {
            if (!token.isBlank()) {
                target.add(token.trim());
            }
        }
    }

    private static void addArray(Set<String> target, JsonNode arrayNode) {
        if (arrayNode != null && arrayNode.isArray()) {
            for (JsonNode n : arrayNode) {
                String v = normalizeBlank(n.asText(null));
                if (v != null) {
                    target.add(v);
                }
            }
        }
    }

    private static String normalizeBlank(String v) {
        return (v == null || v.isBlank()) ? null : v.trim();
    }
}
