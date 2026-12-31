package com.vault.node.security;

import com.vault.node.service.S3CatalogService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.Collection;

/**
 * Enforces {@code vault.security.enforce-bucket-acls} on native REST routes so {@code /api/v1}
 * and {@code /s3} share identical bucket ownership checks, and strictly isolates signed-in JWT
 * users to buckets owned by their tenant/subject even when the global flag is off.
 */
@Component
public class BucketAccessGuard {

    private static final int MAX_OWNER_LENGTH = 128;

    private final ObjectProvider<S3CatalogService> catalogProvider;
    private final boolean enforced;

    public BucketAccessGuard(
            ObjectProvider<S3CatalogService> catalogProvider,
            @Value("${vault.security.enforce-bucket-acls:false}") boolean enforced) {
        this.catalogProvider = catalogProvider;
        this.enforced = enforced;
    }

    public boolean isUnrestricted(HttpServletRequest request) {
        Object scopes = request.getAttribute(ApiKeyFilter.REQUEST_API_KEY_SCOPES_ATTR);
        if (scopes instanceof Collection<?> c && c.contains("admin")) {
            return true;
        }
        // Signed-in users must always be isolated to their own buckets regardless of the global flag.
        return !enforced && jwtOwner(request) == null;
    }

    public static String jwtOwner(HttpServletRequest request) {
        Object val = request.getAttribute(ApiKeyFilter.REQUEST_JWT_OWNER_ATTR);
        return val instanceof String s ? s : null;
    }

    public boolean canAccessObject(HttpServletRequest request, String objectId) {
        if (isUnrestricted(request)) {
            return true;
        }
        int slash = objectId == null ? -1 : objectId.indexOf('/');
        if (slash <= 0) {
            return jwtOwner(request) == null;
        }
        return canAccessBucket(request, objectId.substring(0, slash));
    }

    public boolean canAccessBucket(HttpServletRequest request, String bucket) {
        if (isUnrestricted(request)) {
            return true;
        }
        S3CatalogService catalog = catalogProvider.getIfAvailable();
        String owner = jwtOwner(request);
        if (owner != null) {
            return catalog != null && owner.length() <= MAX_OWNER_LENGTH
                    && catalog.isOwnedBy(bucket, owner, "PUT".equalsIgnoreCase(request.getMethod()));
        }
        Object actor = request.getAttribute(ApiKeyFilter.REQUEST_API_KEY_ID_ATTR);
        return catalog != null && catalog.canAccessBucket(bucket, actor == null ? null : actor.toString(), false);
    }
}
