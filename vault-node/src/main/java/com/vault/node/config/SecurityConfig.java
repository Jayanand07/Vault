package com.vault.node.config;

import com.vault.node.security.ApiKeyFilter;
import com.vault.node.security.AwsSigV4Verifier;
import com.vault.node.security.InternalEndpointFilter;
import com.vault.node.security.RateLimitFilter;
import com.vault.node.security.RequestCorrelationFilter;
import com.vault.node.security.S3AuthenticationFilter;
import com.vault.node.security.SecurityHeadersFilter;
import com.vault.node.service.ApiKeyService;
import com.vault.node.service.S3CredentialService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.util.StringUtils;

import java.time.Clock;
import java.time.Duration;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.stream.Collectors;

@Configuration
public class SecurityConfig {

    @Value("${vault.security.api-keys:}")
    private String apiKeysString;

    @Value("${vault.security.rate-limit-write-per-sec:100}")
    private int rateLimitWrite;

    @Value("${vault.security.rate-limit-read-per-sec:500}")
    private int rateLimitRead;

    @Value("${vault.internal.port:0}")
    private int internalPort;

    @Value("${vault.s3.region:us-east-1}")
    private String s3Region;

    @Value("${vault.s3.legacy-api-key-auth:false}")
    private boolean s3LegacyApiKeyAuth;

    @Bean
    public FilterRegistrationBean<RequestCorrelationFilter> requestCorrelationFilter() {
        FilterRegistrationBean<RequestCorrelationFilter> registrationBean = new FilterRegistrationBean<>();
        registrationBean.setFilter(new RequestCorrelationFilter());
        registrationBean.addUrlPatterns("/*");
        registrationBean.setOrder(Ordered.HIGHEST_PRECEDENCE);
        return registrationBean;
    }

    @Bean
    public FilterRegistrationBean<SecurityHeadersFilter> securityHeadersFilter() {
        FilterRegistrationBean<SecurityHeadersFilter> registrationBean = new FilterRegistrationBean<>();
        registrationBean.setFilter(new SecurityHeadersFilter());
        registrationBean.addUrlPatterns("/*");
        registrationBean.setOrder(Ordered.HIGHEST_PRECEDENCE + 1);
        return registrationBean;
    }

    @Bean
    public FilterRegistrationBean<InternalEndpointFilter> internalEndpointFilter() {
        FilterRegistrationBean<InternalEndpointFilter> registrationBean = new FilterRegistrationBean<>();
        registrationBean.setFilter(new InternalEndpointFilter(internalPort));
        registrationBean.addUrlPatterns(
                "/internal/*",
                "/actuator/metrics",
                "/actuator/metrics/*",
                "/actuator/prometheus",
                "/actuator/prometheus/*");
        registrationBean.setOrder(0);
        return registrationBean;
    }

    private ApiKeyFilter createApiKeyFilter(ObjectProvider<ApiKeyService> apiKeyServiceProvider) {
        List<String> keys = StringUtils.hasText(apiKeysString)
                ? Arrays.stream(apiKeysString.split(",")).map(String::trim).collect(Collectors.toList())
                : Collections.emptyList();
        return new ApiKeyFilter(keys, apiKeyServiceProvider.getIfAvailable());
    }

    @Bean
    public FilterRegistrationBean<ApiKeyFilter> apiKeyFilter(ObjectProvider<ApiKeyService> apiKeyServiceProvider) {
        FilterRegistrationBean<ApiKeyFilter> registrationBean = new FilterRegistrationBean<>();
        registrationBean.setFilter(createApiKeyFilter(apiKeyServiceProvider));
        registrationBean.addUrlPatterns("/api/*");
        registrationBean.setOrder(1);
        return registrationBean;
    }

    @Bean
    public FilterRegistrationBean<S3AuthenticationFilter> s3AuthenticationFilter(
            ObjectProvider<S3CredentialService> s3CredentialServiceProvider,
            ObjectProvider<ApiKeyService> apiKeyServiceProvider) {
        S3CredentialService credService = s3CredentialServiceProvider.getIfAvailable();
        AwsSigV4Verifier verifier = credService != null
                ? new AwsSigV4Verifier(credService::resolveActiveCredential, s3Region, Duration.ofMinutes(15), Clock.systemUTC())
                : null;
        FilterRegistrationBean<S3AuthenticationFilter> registrationBean = new FilterRegistrationBean<>();
        registrationBean.setFilter(new S3AuthenticationFilter(
                verifier, createApiKeyFilter(apiKeyServiceProvider), s3LegacyApiKeyAuth));
        registrationBean.addUrlPatterns("/s3", "/s3/*");
        registrationBean.setOrder(1);
        return registrationBean;
    }

    @Bean
    public FilterRegistrationBean<RateLimitFilter> rateLimitFilter() {
        FilterRegistrationBean<RateLimitFilter> registrationBean = new FilterRegistrationBean<>();
        registrationBean.setFilter(new RateLimitFilter(rateLimitWrite, rateLimitRead));
        registrationBean.addUrlPatterns("/api/*", "/s3", "/s3/*");
        registrationBean.setOrder(2); // Execute after auth
        return registrationBean;
    }
}
