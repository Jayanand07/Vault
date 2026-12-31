package com.vault.node.security;

import com.vault.node.service.S3CatalogService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.support.StaticListableBeanFactory;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class SignedInUserIsolationTest {

    private final S3CatalogService catalog = mock(S3CatalogService.class);

    private int call(String method, String uri, String key, String owner, String scope) throws Exception {
        when(catalog.isOwnedBy(eq("alice"), eq("tenant:a"), anyBoolean())).thenReturn(true);
        when(catalog.isOwnedBy(eq("bob"), eq("tenant:b"), anyBoolean())).thenReturn(true);
        StaticListableBeanFactory beans = new StaticListableBeanFactory();
        beans.addBean("catalog", catalog);
        BucketAclFilter filter = new BucketAclFilter(
                new BucketAccessGuard(beans.getBeanProvider(S3CatalogService.class), false));
        MockHttpServletRequest request = new MockHttpServletRequest(method, uri);
        if (key != null) {
            request.setParameter("key", key);
        }
        request.setAttribute(ApiKeyFilter.REQUEST_JWT_OWNER_ATTR, owner);
        request.setAttribute(ApiKeyFilter.REQUEST_API_KEY_SCOPES_ATTR, Set.of(scope));
        MockHttpServletResponse response = new MockHttpServletResponse();
        filter.doFilter(request, response, new MockFilterChain());
        return response.getStatus();
    }

    @Test
    void ownerPassesAndStrangerIsRefused() throws Exception {
        assertEquals(200, call("GET", "/api/v1/objects", "alice/a.txt", "tenant:a", "read"));
        assertEquals(403, call("GET", "/api/v1/objects", "alice/a.txt", "tenant:b", "read"));
        assertEquals(403, call("DELETE", "/api/v1/objects/alice/a.txt", null, "tenant:b", "write"));
    }

    @Test
    void ownKeyParameterDoesNotUnlockSomeoneElsesPath() throws Exception {
        assertEquals(403, call("DELETE", "/api/v1/objects/alice/a.txt", "bob/b.txt", "tenant:b", "write"));
    }

    @Test
    void filesOutsideAnyBucketAreRefused() throws Exception {
        assertEquals(403, call("GET", "/api/v1/objects", "loose.txt", "tenant:a", "read"));
    }

    @Test
    void adminIsNotRestricted() throws Exception {
        assertEquals(200, call("GET", "/api/v1/objects", "alice/a.txt", "tenant:z", "admin"));
    }
}
