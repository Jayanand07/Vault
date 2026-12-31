package com.vault.node.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Bucket ownership filter for {@code /api/v1} object, platform, bucket, and sync routes.
 * Runs after {@link ApiKeyFilter} and {@link RateLimitFilter}.
 */
public class BucketAclFilter extends OncePerRequestFilter {

    private static final String OBJECTS = "/api/v1/objects";
    private static final String BUCKETS = "/api/v1/buckets/";

    private final BucketAccessGuard guard;

    public BucketAclFilter(BucketAccessGuard guard) {
        this.guard = guard;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if ("OPTIONS".equalsIgnoreCase(request.getMethod()) || guard.isUnrestricted(request) || isAllowed(request)) {
            chain.doFilter(request, response);
            return;
        }
        ErrorResponses.writeFilterError(request, response, HttpStatus.FORBIDDEN, "FORBIDDEN",
                "Access denied: this bucket belongs to another credential, or the request spans buckets "
                        + "(pass prefix=<bucket>/)");
    }

    private boolean isAllowed(HttpServletRequest request) {
        String path = RequestPaths.normalized(request);
        if (path.startsWith("/api/v1/sync/")) {
            return false; // full change feed spans every bucket until PR #31 adds owner filtering
        }
        if (path.startsWith(BUCKETS)) {
            String rest = path.substring(BUCKETS.length());
            int slash = rest.indexOf('/');
            return guard.canAccessBucket(request, slash < 0 ? rest : rest.substring(0, slash));
        }
        boolean objects = path.equals(OBJECTS) || path.startsWith(OBJECTS + "/");
        if (!objects && !path.startsWith("/api/v1/platform/") && !path.startsWith("/api/v1/shares")) {
            return true;
        }
        String inPath = path.startsWith(OBJECTS + "/") ? path.substring(OBJECTS.length() + 1) : "";
        if (!inPath.isEmpty() && !inPath.equals("inspect") && !guard.canAccessObject(request, inPath)) {
            return false; // check path segment even if ?key= is also supplied
        }
        String key = request.getParameter("key");
        if (key != null) {
            return guard.canAccessObject(request, key.startsWith("/") ? key.substring(1) : key);
        }
        if (!inPath.isEmpty()) {
            return guard.canAccessObject(request, inPath);
        }
        if (path.startsWith("/api/v1/shares")) {
            return true;
        }
        String prefix = request.getParameter("prefix");
        return prefix != null && prefix.indexOf('/') > 0 && guard.canAccessObject(request, prefix);
    }
}
