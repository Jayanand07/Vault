package com.vault.node.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Locale;
import java.util.Set;

/**
 * Authenticates {@code /s3} and {@code /s3/**} requests via AWS Signature Version 4
 * (Authorization header or presigned URL query parameters), with optional fallback to
 * legacy {@code X-API-Key} when {@code vault.s3.legacy-api-key-auth=true}.
 */
@Slf4j
public class S3AuthenticationFilter extends OncePerRequestFilter {

    private final AwsSigV4Verifier sigV4Verifier;
    private final ApiKeyFilter legacyApiKeyFilter;
    private final boolean legacyApiKeyAuthEnabled;

    public S3AuthenticationFilter(
            AwsSigV4Verifier sigV4Verifier,
            ApiKeyFilter legacyApiKeyFilter,
            boolean legacyApiKeyAuthEnabled) {
        this.sigV4Verifier = sigV4Verifier;
        this.legacyApiKeyFilter = legacyApiKeyFilter;
        this.legacyApiKeyAuthEnabled = legacyApiKeyAuthEnabled;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {

        String path = RequestPaths.normalized(request);
        if ("OPTIONS".equalsIgnoreCase(request.getMethod()) || (!"/s3".equals(path) && !path.startsWith("/s3/"))) {
            filterChain.doFilter(request, response);
            return;
        }

        String authHeader = request.getHeader("Authorization");
        boolean hasSigV4Query = request.getParameter("X-Amz-Algorithm") != null;
        boolean hasSigV4Header = authHeader != null && authHeader.trim().startsWith(AwsSigV4Verifier.ALGORITHM);

        if (hasSigV4Query || hasSigV4Header) {
            if (sigV4Verifier == null) {
                ErrorResponses.writeFilterError(
                        request,
                        response,
                        HttpStatus.SERVICE_UNAVAILABLE,
                        "ServiceUnavailable",
                        "S3 credential store is unavailable");
                return;
            }
            try {
                AwsSigV4Verifier.SigV4Context ctx = sigV4Verifier.verify(request);
                String requiredScope = requiredScopeForMethod(request.getMethod());
                if (!hasScope(ctx.scopes(), requiredScope)) {
                    log.warn("Forbidden S3 access to {} {} for accessKeyId={} (missing scope {})",
                            request.getMethod(), path, ctx.accessKeyId(), requiredScope);
                    ErrorResponses.writeFilterError(
                            request,
                            response,
                            HttpStatus.FORBIDDEN,
                            "AccessDenied",
                            "Access Denied: insufficient scope (" + requiredScope + " required)");
                    return;
                }
                request.setAttribute(ApiKeyFilter.REQUEST_API_KEY_ID_ATTR, "s3:" + ctx.accessKeyId());
                request.setAttribute(ApiKeyFilter.REQUEST_API_KEY_SCOPES_ATTR, ctx.scopes());
                request.setAttribute(AwsSigV4Verifier.REQUEST_SIGV4_CONTEXT_ATTR, ctx);
                filterChain.doFilter(request, response);
            } catch (AwsSigV4Verifier.SigV4Exception e) {
                log.warn("Rejected SigV4 request {} {}: code={} msg={}",
                        request.getMethod(), path, e.s3Code(), e.getMessage());
                ErrorResponses.writeFilterError(request, response, e.status(), e.s3Code(), e.getMessage());
            }
            return;
        }

        String legacyApiKey = request.getHeader("X-API-Key");
        if (legacyApiKey != null) {
            if (legacyApiKeyAuthEnabled && legacyApiKeyFilter != null) {
                legacyApiKeyFilter.authenticateAndContinue(request, response, filterChain);
            } else {
                log.warn("Rejected legacy X-API-Key on {} {} (vault.s3.legacy-api-key-auth=false)",
                        request.getMethod(), path);
                ErrorResponses.writeFilterError(
                        request,
                        response,
                        HttpStatus.FORBIDDEN,
                        "AccessDenied",
                        "Legacy X-API-Key authentication is disabled on /s3; use AWS Signature V4");
            }
            return;
        }

        ErrorResponses.writeFilterError(
                request,
                response,
                HttpStatus.FORBIDDEN,
                "AccessDenied",
                "Access Denied: AWS SigV4 credentials required");
    }

    private static String requiredScopeForMethod(String method) {
        String upper = method == null ? "GET" : method.toUpperCase(Locale.ROOT);
        if ("GET".equals(upper) || "HEAD".equals(upper) || "OPTIONS".equals(upper)) {
            return "read";
        }
        return "write";
    }

    private static boolean hasScope(Set<String> granted, String requiredScope) {
        if (granted == null || granted.isEmpty()) {
            return false;
        }
        return granted.contains("admin") || granted.contains(requiredScope);
    }
}
