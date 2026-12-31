package com.vault.node.security;

import com.vault.common.util.ChecksumUtil;
import com.vault.node.service.ApiKeyService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

@Slf4j
public class ApiKeyFilter extends OncePerRequestFilter {

    public static final String REQUEST_API_KEY_ID_ATTR = "vault.auth.apiKeyId";
    public static final String REQUEST_API_KEY_SCOPES_ATTR = "vault.auth.scopes";
    public static final String REQUEST_JWT_SUBJECT_ATTR = "vault.auth.jwtSubject";
    public static final String REQUEST_TENANT_ID_ATTR = "vault.auth.tenantId";
    public static final String REQUEST_JWT_OWNER_ATTR = "vault.auth.jwtOwner";

    private final List<String> bootstrapAdminKeys;
    private final ApiKeyService apiKeyService;
    private final JwksJwtVerifier jwtVerifier;

    public ApiKeyFilter(List<String> bootstrapAdminKeys) {
        this(bootstrapAdminKeys, null, null);
    }

    public ApiKeyFilter(List<String> bootstrapAdminKeys, ApiKeyService apiKeyService) {
        this(bootstrapAdminKeys, apiKeyService, null);
    }

    public ApiKeyFilter(List<String> bootstrapAdminKeys, ApiKeyService apiKeyService, JwksJwtVerifier jwtVerifier) {
        this.bootstrapAdminKeys = bootstrapAdminKeys == null ? List.of() : bootstrapAdminKeys;
        this.apiKeyService = apiKeyService;
        this.jwtVerifier = jwtVerifier;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {

        String path = RequestPaths.normalized(request);

        // Protect external API paths (/s3 is guarded by S3AuthenticationFilter); allow CORS preflight OPTIONS
        if ("OPTIONS".equalsIgnoreCase(request.getMethod()) || !path.startsWith("/api/")) {
            filterChain.doFilter(request, response);
            return;
        }

        authenticateAndContinue(request, response, filterChain);
    }

    /**
     * Validates {@code X-API-Key} credentials and required scopes against {@code api_keys} and bootstrap keys,
     * used for {@code /api/**} and optionally delegated by {@link S3AuthenticationFilter} when legacy S3 API-key
     * auth is explicitly enabled.
     */
    public void authenticateAndContinue(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {
        String path = RequestPaths.normalized(request);

        boolean jwtEnabled = jwtVerifier != null && jwtVerifier.isEnabled();
        if (bootstrapAdminKeys.isEmpty() && apiKeyService == null && !jwtEnabled) {
            log.warn("API Key validation rejected - no API keys or JWT verifier configured (fail-closed)");
            ErrorResponses.writeFilterError(
                    request,
                    response,
                    HttpStatus.UNAUTHORIZED,
                    "UNAUTHORIZED",
                    "API access disabled: No valid API keys configured");
            return;
        }

        String authHeader = request.getHeader("Authorization");
        String requiredScope = requiredScopeFor(path, request.getMethod());
        if (jwtEnabled && authHeader != null && authHeader.regionMatches(true, 0, "Bearer ", 0, 7)) {
            String bearer = authHeader.substring(7).trim();
            Optional<JwksJwtVerifier.VerifiedJwt> verified = jwtVerifier.verify(bearer);
            if (verified.isEmpty()) {
                log.warn("Unauthorized Bearer JWT attempt to {}", path);
                ErrorResponses.writeFilterError(
                        request,
                        response,
                        HttpStatus.UNAUTHORIZED,
                        "UNAUTHORIZED",
                        "Invalid or expired Bearer JWT");
                return;
            }
            JwksJwtVerifier.VerifiedJwt jwt = verified.get();
            if (!hasScope(jwt.scopes(), requiredScope)) {
                log.warn("Forbidden JWT access to {} {} for sub={} (missing scope {})",
                        request.getMethod(), path, jwt.subject(), requiredScope);
                ErrorResponses.writeFilterError(
                        request,
                        response,
                        HttpStatus.FORBIDDEN,
                        "FORBIDDEN",
                        "Forbidden: insufficient scope (" + requiredScope + " required)");
                return;
            }
            request.setAttribute(REQUEST_API_KEY_ID_ATTR, "jwt:" + jwt.subject());
            request.setAttribute(REQUEST_JWT_SUBJECT_ATTR, jwt.subject());
            request.setAttribute(REQUEST_JWT_OWNER_ATTR,
                    jwt.tenantId() != null ? "tenant:" + jwt.tenantId() : "jwt:" + jwt.subject());
            request.setAttribute(REQUEST_API_KEY_SCOPES_ATTR, jwt.scopes());
            if (jwt.tenantId() != null) {
                request.setAttribute(REQUEST_TENANT_ID_ATTR, jwt.tenantId());
            }
            filterChain.doFilter(request, response);
            return;
        }

        String apiKey = request.getHeader("X-API-Key");
        Optional<ApiKeyService.AuthenticatedKey> authenticated = authenticate(apiKey);
        if (authenticated.isEmpty()) {
            String keyPresence = (apiKey == null || apiKey.isBlank()) ? "missing" : "<redacted>";
            log.warn("Unauthorized API access attempt to {} (key={})", path, keyPresence);
            ErrorResponses.writeFilterError(
                    request,
                    response,
                    HttpStatus.UNAUTHORIZED,
                    "UNAUTHORIZED",
                    "Invalid, revoked, or missing X-API-Key");
            return;
        }

        ApiKeyService.AuthenticatedKey auth = authenticated.get();
        if (!hasScope(auth.scopes(), requiredScope)) {
            log.warn("Forbidden API access to {} {} for apiKeyId={} (missing scope {})",
                    request.getMethod(), path, auth.apiKeyId(), requiredScope);
            ErrorResponses.writeFilterError(
                    request,
                    response,
                    HttpStatus.FORBIDDEN,
                    "FORBIDDEN",
                    "Forbidden: insufficient scope (" + requiredScope + " required)");
            return;
        }

        request.setAttribute(REQUEST_API_KEY_ID_ATTR, auth.apiKeyId());
        request.setAttribute(REQUEST_API_KEY_SCOPES_ATTR, auth.scopes());

        filterChain.doFilter(request, response);
    }

    private Optional<ApiKeyService.AuthenticatedKey> authenticate(String rawKey) {
        if (rawKey == null || rawKey.isBlank()) {
            return Optional.empty();
        }
        byte[] apiKeyBytes = rawKey.getBytes(StandardCharsets.UTF_8);
        for (String bootstrapKey : bootstrapAdminKeys) {
            if (bootstrapKey != null && !bootstrapKey.isBlank()) {
                byte[] bootstrapBytes = bootstrapKey.getBytes(StandardCharsets.UTF_8);
                if (MessageDigest.isEqual(bootstrapBytes, apiKeyBytes)) {
                    return Optional.of(new ApiKeyService.AuthenticatedKey(
                            ChecksumUtil.sha256(apiKeyBytes), Set.of("admin"), true));
                }
            }
        }
        if (apiKeyService != null) {
            return apiKeyService.authenticateStoredKey(rawKey);
        }
        return Optional.empty();
    }

    private static String requiredScopeFor(String path, String method) {
        if (path.startsWith("/api/v1/admin/")) {
            return "admin";
        }
        String upper = method == null ? "GET" : method.toUpperCase(Locale.ROOT);
        if ("GET".equals(upper) || "HEAD".equals(upper) || "OPTIONS".equals(upper)) {
            return "read";
        }
        return "write";
    }

    private static boolean hasScope(Set<String> grantedScopes, String requiredScope) {
        if (grantedScopes == null || grantedScopes.isEmpty()) {
            return false;
        }
        return grantedScopes.contains("admin") || grantedScopes.contains(requiredScope);
    }
}
