package com.vault.node.security;

import com.vault.node.config.InternalTlsConfig;
import com.vault.node.metrics.VaultMetrics;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.security.cert.X509Certificate;

/**
 * Blocks {@code /internal/*} and sensitive Actuator metrics routes ({@code /actuator/metrics},
 * {@code /actuator/prometheus}) on the published client connector whenever a dedicated
 * unpublished {@code vault.internal.port} is configured, and records/enforces internal mTLS
 * client certificates when enabled.
 */
@Slf4j
public class InternalEndpointFilter extends OncePerRequestFilter {

    private final int internalPort;
    private final boolean mtlsEnabled;
    private final boolean clientAuthRequired;
    private final VaultMetrics vaultMetrics;

    public InternalEndpointFilter(int internalPort) {
        this(internalPort, false, false, null);
    }

    public InternalEndpointFilter(
            int internalPort,
            boolean mtlsEnabled,
            boolean clientAuthRequired,
            VaultMetrics vaultMetrics) {
        this.internalPort = internalPort;
        this.mtlsEnabled = mtlsEnabled;
        this.clientAuthRequired = clientAuthRequired;
        this.vaultMetrics = vaultMetrics;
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
        if (mtlsEnabled && isInternalPath(request)) {
            X509Certificate[] certs =
                    (X509Certificate[]) request.getAttribute("jakarta.servlet.request.X509Certificate");
            if (request.isSecure() && certs != null && certs.length > 0) {
                if (vaultMetrics != null) {
                    vaultMetrics.incrementInternalMtlsHandshakes();
                }
                if (log.isDebugEnabled()) {
                    log.debug("Verified internal mTLS peer: {}", InternalTlsConfig.extractPeerIdentity(certs[0]));
                }
            } else if (clientAuthRequired) {
                log.warn("Rejected internal request without verified mTLS client certificate on {}", request.getRequestURI());
                response.sendError(HttpServletResponse.SC_FORBIDDEN);
                return;
            }
        }
        filterChain.doFilter(request, response);
    }

    private static boolean isInternalPath(HttpServletRequest request) {
        String normalized = normalizePath(request);
        return normalized != null && (normalized.startsWith("/internal/") || normalized.equals("/internal"));
    }

    private static boolean isRestrictedPath(HttpServletRequest request) {
        String normalized = normalizePath(request);
        if (normalized == null) {
            return false;
        }
        return normalized.startsWith("/internal/")
                || normalized.equals("/internal")
                || normalized.equals("/actuator/prometheus")
                || normalized.startsWith("/actuator/prometheus/")
                || normalized.equals("/actuator/metrics")
                || normalized.startsWith("/actuator/metrics/");
    }

    private static String normalizePath(HttpServletRequest request) {
        String raw = request.getRequestURI();
        if (raw == null) {
            return null;
        }
        // Strip matrix params and collapse duplicate slashes to prevent filter-bypass tricks
        return raw.replaceAll(";[^/]*", "").replaceAll("/{2,}", "/");
    }
}
