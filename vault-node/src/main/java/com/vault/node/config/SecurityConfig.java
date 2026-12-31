package com.vault.node.config;

import com.vault.node.metrics.VaultMetrics;
import com.vault.node.security.ApiKeyFilter;
import com.vault.node.security.AwsSigV4Verifier;
import com.vault.node.security.InternalEndpointFilter;
import com.vault.node.security.JwksJwtVerifier;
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
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;
import org.springframework.web.filter.CorsFilter;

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

    @Value("${vault.cors.allowed-origins:}")
    private String corsAllowedOrigins;

    @Value("${vault.security.jwt.enabled:false}")
    private boolean jwtEnabled;

    @Value("${vault.security.jwt.jwks-uri:}")
    private String jwtJwksUri;

    @Value("${vault.security.jwt.issuer:}")
    private String jwtIssuer;

    @Value("${vault.security.jwt.audience:}")
    private String jwtAudience;

    @Value("${vault.security.jwt.clock-skew-seconds:60}")
    private long jwtClockSkewSeconds;

    @Value("${vault.security.jwt.cache-ttl-seconds:900}")
    private long jwtCacheTtlSeconds;

    @Value("${vault.security.jwt.allow-insecure-http:false}")
    private boolean jwtAllowInsecureHttp;

    @Value("${vault.security.csp-connect-src:}")
    private String cspConnectSrc;

    @Bean
    public JwksJwtVerifier jwksJwtVerifier() {
        return new JwksJwtVerifier(
                jwtEnabled,
                jwtJwksUri,
                jwtIssuer,
                jwtAudience,
                Duration.ofSeconds(jwtClockSkewSeconds),
                Duration.ofSeconds(jwtCacheTtlSeconds),
                jwtAllowInsecureHttp,
                Clock.systemUTC());
    }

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
        registrationBean.setFilter(new SecurityHeadersFilter(cspConnectSrc));
        registrationBean.addUrlPatterns("/*");
        registrationBean.setOrder(Ordered.HIGHEST_PRECEDENCE + 1);
        return registrationBean;
    }

    /**
     * Explicit servlet-level CORS filter executed BEFORE auth and rate-limit filters so browser
     * OPTIONS preflights work cleanly when {@code vault.cors.allowed-origins} is configured.
     * Defaults to same-origin only (empty allowlist) and never exposes {@code /internal/*} or {@code /api/v1/admin/*}.
     */
    @Bean
    public FilterRegistrationBean<CorsFilter> corsFilter() {
        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        if (StringUtils.hasText(corsAllowedOrigins)) {
            List<String> origins = Arrays.stream(corsAllowedOrigins.split(","))
                    .map(String::trim)
                    .filter(StringUtils::hasText)
                    .toList();
            if (!origins.isEmpty()) {
                CorsConfiguration config = new CorsConfiguration();
                config.setAllowedOrigins(origins);
                config.setAllowedMethods(List.of("GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"));
                config.setAllowedHeaders(List.of(
                        "X-API-Key", "X-Idempotency-Key", "X-Vault-Durability", "X-Request-Id",
                        "Content-Type", "Range", "Authorization", "x-amz-date", "x-amz-content-sha256",
                        "x-amz-checksum-crc32", "x-amz-checksum-crc32c", "x-amz-checksum-sha256"));
                config.setExposedHeaders(List.of(
                        "ETag", "Content-Range", "Accept-Ranges", "Content-Length",
                        "X-Idempotency-Replayed", "X-Request-Id", "X-Vault-Version",
                        "X-Vault-Checksum", "X-Vault-Consistency-Mode", "X-Vault-Leader-Address"));
                config.setAllowCredentials(false);
                config.setMaxAge(3600L);
                source.registerCorsConfiguration("/api/v1/objects", config);
                source.registerCorsConfiguration("/api/v1/objects/**", config);
                source.registerCorsConfiguration("/api/v1/cluster/**", config);
                source.registerCorsConfiguration("/s3", config);
                source.registerCorsConfiguration("/s3/**", config);
            }
        }
        FilterRegistrationBean<CorsFilter> registrationBean = new FilterRegistrationBean<>();
        registrationBean.setFilter(new CorsFilter(source));
        registrationBean.addUrlPatterns("/*");
        registrationBean.setOrder(Ordered.HIGHEST_PRECEDENCE + 2);
        return registrationBean;
    }

    @Bean
    public FilterRegistrationBean<InternalEndpointFilter> internalEndpointFilter(
            ObjectProvider<InternalTlsConfig> internalTlsConfigProvider,
            ObjectProvider<VaultMetrics> vaultMetricsProvider) {
        InternalTlsConfig tlsConfig = internalTlsConfigProvider.getIfAvailable();
        boolean mtlsEnabled = tlsConfig != null && tlsConfig.isEnabled();
        boolean clientAuthRequired = tlsConfig != null && tlsConfig.isClientAuthRequired();
        FilterRegistrationBean<InternalEndpointFilter> registrationBean = new FilterRegistrationBean<>();
        registrationBean.setFilter(new InternalEndpointFilter(
                internalPort, mtlsEnabled, clientAuthRequired, vaultMetricsProvider.getIfAvailable()));
        registrationBean.addUrlPatterns(
                "/internal/*",
                "/actuator/metrics",
                "/actuator/metrics/*",
                "/actuator/prometheus",
                "/actuator/prometheus/*");
        registrationBean.setOrder(0);
        return registrationBean;
    }

    private ApiKeyFilter createApiKeyFilter(
            ObjectProvider<ApiKeyService> apiKeyServiceProvider,
            JwksJwtVerifier jwksJwtVerifier) {
        List<String> keys = StringUtils.hasText(apiKeysString)
                ? Arrays.stream(apiKeysString.split(",")).map(String::trim).collect(Collectors.toList())
                : Collections.emptyList();
        return new ApiKeyFilter(keys, apiKeyServiceProvider.getIfAvailable(), jwksJwtVerifier);
    }

    @Bean
    public FilterRegistrationBean<ApiKeyFilter> apiKeyFilter(
            ObjectProvider<ApiKeyService> apiKeyServiceProvider,
            JwksJwtVerifier jwksJwtVerifier) {
        FilterRegistrationBean<ApiKeyFilter> registrationBean = new FilterRegistrationBean<>();
        registrationBean.setFilter(createApiKeyFilter(apiKeyServiceProvider, jwksJwtVerifier));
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
                verifier, createApiKeyFilter(apiKeyServiceProvider, null), s3LegacyApiKeyAuth));
        registrationBean.addUrlPatterns("/s3", "/s3/*");
        registrationBean.setOrder(1);
        return registrationBean;
    }

    @Bean
    public FilterRegistrationBean<com.vault.node.security.BucketAclFilter> bucketAclFilter(
            com.vault.node.security.BucketAccessGuard guard) {
        FilterRegistrationBean<com.vault.node.security.BucketAclFilter> registrationBean = new FilterRegistrationBean<>();
        registrationBean.setFilter(new com.vault.node.security.BucketAclFilter(guard));
        registrationBean.addUrlPatterns("/api/*");
        registrationBean.setOrder(3);
        return registrationBean;
    }

    @Bean
    public FilterRegistrationBean<RateLimitFilter> rateLimitFilter() {
        FilterRegistrationBean<RateLimitFilter> registrationBean = new FilterRegistrationBean<>();
        registrationBean.setFilter(new RateLimitFilter(rateLimitWrite, rateLimitRead));
        registrationBean.addUrlPatterns("/api/*", "/s3", "/s3/*", "/s/*");
        registrationBean.setOrder(2); // Execute after auth
        return registrationBean;
    }
}
