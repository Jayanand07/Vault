package com.vault.node.config;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.boot.web.servlet.filter.OrderedFormContentFilter;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class WebConfig {

    /**
     * Prevents Spring's FormContentFilter from consuming raw PUT/DELETE object streams
     * when HTTP clients (e.g. curl or urllib presigned PUT) omit Content-Type or default
     * it to application/x-www-form-urlencoded.
     */
    @Bean
    public OrderedFormContentFilter formContentFilter() {
        return new OrderedFormContentFilter() {
            @Override
            protected boolean shouldNotFilter(HttpServletRequest request) throws ServletException {
                String path = request.getRequestURI();
                if (path != null && (path.equals("/s3") || path.startsWith("/s3/")
                        || path.startsWith("/api/v1/objects")
                        || path.startsWith("/internal/"))) {
                    return true;
                }
                return super.shouldNotFilter(request);
            }
        };
    }
}
