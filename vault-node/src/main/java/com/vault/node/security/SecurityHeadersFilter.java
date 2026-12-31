package com.vault.node.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Adds standard HTTP browser-security response headers across all routes.
 */
public class SecurityHeadersFilter extends OncePerRequestFilter {

    private static final String USER_CONTENT_POLICY =
            "sandbox; default-src 'none'; img-src 'self' data:; media-src 'self'; style-src 'unsafe-inline'";

    private static final String CSP_POLICY_TEMPLATE =
            "default-src 'self'; "
                    + "img-src 'self' data: blob:; "
                    + "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
                    + "font-src 'self' https://fonts.gstatic.com; "
                    + "script-src 'self' 'unsafe-inline'; "
                    + "connect-src %s; "
                    + "frame-ancestors 'none'; "
                    + "base-uri 'self'";

    private final String cspPolicy;

    public SecurityHeadersFilter() {
        this("");
    }

    public SecurityHeadersFilter(String extraConnectSrc) {
        String connect = "'self'";
        if (extraConnectSrc != null && !extraConnectSrc.isBlank()) {
            StringBuilder sb = new StringBuilder(connect);
            for (String origin : extraConnectSrc.split("[,\\s]+")) {
                String trimmed = origin.trim();
                if (!trimmed.isEmpty() && trimmed.matches("^https?://[A-Za-z0-9._:\\-]+$")) {
                    sb.append(' ').append(trimmed);
                }
            }
            connect = sb.toString();
        }
        this.cspPolicy = String.format(CSP_POLICY_TEMPLATE, connect);
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {
        response.setHeader("X-Content-Type-Options", "nosniff");
        response.setHeader("X-Frame-Options", "DENY");
        response.setHeader("Referrer-Policy", "no-referrer");
        response.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
        String normalizedPath = RequestPaths.normalized(request);
        boolean userContent = normalizedPath.startsWith("/s/") || normalizedPath.startsWith("/s3/");
        response.setHeader("Content-Security-Policy", userContent ? USER_CONTENT_POLICY : cspPolicy);
        filterChain.doFilter(request, response);
    }
}
