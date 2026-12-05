package com.vault.node.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Blocks {@code /internal/*} endpoints on the published client connector whenever a dedicated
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
        if (internalPort > 0 && request.getRequestURI().startsWith("/internal/") && request.getLocalPort() != internalPort) {
            response.sendError(HttpServletResponse.SC_NOT_FOUND);
            return;
        }
        filterChain.doFilter(request, response);
    }
}
