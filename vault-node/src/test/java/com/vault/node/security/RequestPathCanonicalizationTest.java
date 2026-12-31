package com.vault.node.security;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import static org.junit.jupiter.api.Assertions.assertEquals;

class RequestPathCanonicalizationTest {

    private static String norm(String uri) {
        MockHttpServletRequest req = new MockHttpServletRequest("GET", uri);
        req.setRequestURI(uri);
        return RequestPaths.normalized(req);
    }

    @Test
    void percentEncodedAdminPathIsCanonicalized() {
        assertEquals("/api/v1/admin/keys", norm("/api/v1/%61dmin/keys"));
        assertEquals("/api/v1/admin/keys", norm("/api/v1/%61%64%6d%69%6e/keys"));
        assertEquals("/api/v1/admin/keys", norm("/api/v1/admin/keys"));
    }

    @Test
    void matrixParametersAreStripped() {
        assertEquals("/api/v1/admin/keys", norm("/api/v1/admin;x=1/keys"));
        assertEquals("/api/v1/admin/keys", norm("/api/v1/%61dmin;y/keys"));
    }

    @Test
    void apiInternalAndS3PrefixesCannotBeHiddenByEncoding() {
        assertEquals("/api/v1/admin/keys", norm("/%61pi/v1/admin/keys"));
        assertEquals("/internal/objects", norm("/%69nternal/objects"));
        assertEquals("/s3/bucket", norm("/%733/bucket"));
    }

    @Test
    void duplicateSlashesAreCollapsed() {
        assertEquals("/api/v1/admin/keys", norm("/api/v1//admin///keys"));
    }

    @Test
    void ordinaryPathsAreUnchanged() {
        assertEquals("/api/v1/objects", norm("/api/v1/objects"));
        assertEquals("/s/abc123", norm("/s/abc123"));
    }
}
