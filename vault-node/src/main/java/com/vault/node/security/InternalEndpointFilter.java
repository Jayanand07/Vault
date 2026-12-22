package com.vault.node.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Blocks {@code /internal/*} and sensitive Actuator metrics routes ({@code /actuator/metrics},
 * {@code /actuator/prometheus}) on the published client connector whenever a dedicated
 * unpublished {@code vault.internal.port} is configured.
 */
public class InternalEndpointFilter extends OncePerRequestFilter {

    private final int internalPort;

    public InternalEndpointFilter(int internalPort) {
        this.internalPort = internalPort;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {
        if (internalPort > 0 && request.getLocalPort() != internalPort && isRestrictedPath(request)) {
            response.sendError(HttpServletResponse.SC_NOT_FOUND);
            return;
        }
        filterChain.doFilter(request, response);
    }

    private static boolean isRestrictedPath(HttpServletRequest request) {
        String raw = request.getRequestURI();
        if (raw == null) {
            return false;
        }
        // Strip matrix params and collapse duplicate slashes to prevent filter-bypass tricks
        String normalized = raw.replaceAll(";[^/]*", "").replaceAll("/{2,}", "/");
        return normalized.startsWith("/internal/")
                || normalized.equals("/internal")
                || normalized.equals("/actuator/prometheus")
                || normalized.startsWith("/actuator/prometheus/")
                || normalized.equals("/actuator/metrics")
                || normalized.startsWith("/actuator/metrics/");
    }
}
