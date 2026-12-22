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

    private final List<String> bootstrapAdminKeys;
    private final ApiKeyService apiKeyService;

    public ApiKeyFilter(List<String> bootstrapAdminKeys) {
        this(bootstrapAdminKeys, null);
    }

    public ApiKeyFilter(List<String> bootstrapAdminKeys, ApiKeyService apiKeyService) {
        this.bootstrapAdminKeys = bootstrapAdminKeys == null ? List.of() : bootstrapAdminKeys;
        this.apiKeyService = apiKeyService;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {

        String path = request.getRequestURI();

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
        String path = request.getRequestURI();

        if (bootstrapAdminKeys.isEmpty() && apiKeyService == null) {
            log.warn("API Key validation rejected - no API keys configured (fail-closed)");
            ErrorResponses.writeFilterError(
                    request,
                    response,
                    HttpStatus.UNAUTHORIZED,
                    "UNAUTHORIZED",
                    "API access disabled: No valid API keys configured");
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
        String requiredScope = requiredScopeFor(path, request.getMethod());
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
