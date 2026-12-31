package com.vault.node.security;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.server.PathContainer;
import org.springframework.http.server.RequestPath;

/**
 * Normalizes the request path to match Spring MVC's router: each segment percent-decoded once
 * and {@code ;matrix} parameters stripped. Security filters must inspect this instead of raw
 * {@link HttpServletRequest#getRequestURI()} so filter decisions and controller routing cannot diverge.
 */
public final class RequestPaths {

    private RequestPaths() {}

    public static String normalized(HttpServletRequest request) {
        String raw = request.getRequestURI();
        if (raw == null || raw.isEmpty()) {
            return "/";
        }
        StringBuilder out = new StringBuilder(raw.length());
        for (PathContainer.Element e : RequestPath.parse(raw, request.getContextPath()).pathWithinApplication().elements()) {
            out.append(e instanceof PathContainer.PathSegment s ? s.valueToMatch() : e.value());
        }
        return out.isEmpty() ? "/" : out.toString().replaceAll("/{2,}", "/");
    }
}
