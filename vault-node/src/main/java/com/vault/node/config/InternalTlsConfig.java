package com.vault.node.config;

import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import lombok.Getter;
import lombok.Setter;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;

/**
 * Configuration and SSL context factory for optional mutual TLS (mTLS) on the dedicated
 * internal cluster connector ({@code vault.internal.port}).
 */
@Component
@Slf4j
@Getter
@Setter
public class InternalTlsConfig {

    @Value("${vault.internal.mtls.enabled:false}")
    private boolean enabled = false;

    @Value("${vault.internal.mtls.client-auth:need}")
    private String clientAuth = "need";

    @Value("${vault.internal.mtls.key-store:}")
    private String keyStore = "";

    @Value("${vault.internal.mtls.key-store-password:}")
    private String keyStorePassword = "";

    @Value("${vault.internal.mtls.key-store-type:PKCS12}")
    private String keyStoreType = "PKCS12";

    @Value("${vault.internal.mtls.trust-store:}")
    private String trustStore = "";

    @Value("${vault.internal.mtls.trust-store-password:}")
    private String trustStorePassword = "";

    @Value("${vault.internal.mtls.trust-store-type:PKCS12}")
    private String trustStoreType = "PKCS12";

    @Value("${vault.internal.mtls.require-mtls-outside-dev:false}")
    private boolean requireMtlsOutsideDev = false;

    private volatile SSLContext cachedJdkContext;
    private volatile SslContext cachedNettyClientContext;

    public boolean isClientAuthRequired() {
        return "need".equals(normalizeClientAuth(clientAuth));
    }

    public void validate() {
        validateConfiguration(enabled, clientAuth, keyStore, trustStore, keyStoreType, trustStoreType);
    }

    public static void validateConfiguration(
            boolean enabled,
            String clientAuth,
            String keyStore,
            String trustStore,
            String keyStoreType,
            String trustStoreType) {
        if (!enabled) {
            return;
        }
        normalizeClientAuth(clientAuth);
        if (!StringUtils.hasText(keyStore)) {
            throw new IllegalStateException(
                    "vault.internal.mtls.enabled=true requires vault.internal.mtls.key-store to be set.");
        }
        if (!StringUtils.hasText(trustStore)) {
            throw new IllegalStateException(
                    "vault.internal.mtls.enabled=true requires vault.internal.mtls.trust-store to be set.");
        }
        Path ksPath = Path.of(keyStore.trim());
        if (!Files.isRegularFile(ksPath) || !Files.isReadable(ksPath)) {
            throw new IllegalStateException(
                    "vault.internal.mtls.key-store is missing or unreadable: " + ksPath);
        }
        Path tsPath = Path.of(trustStore.trim());
        if (!Files.isRegularFile(tsPath) || !Files.isReadable(tsPath)) {
            throw new IllegalStateException(
                    "vault.internal.mtls.trust-store is missing or unreadable: " + tsPath);
        }
        validateStoreType(keyStoreType, "key-store-type");
        validateStoreType(trustStoreType, "trust-store-type");
    }

    private static String normalizeClientAuth(String value) {
        String norm = value == null ? "" : value.trim().toLowerCase(Locale.ROOT);
        if (!"need".equals(norm) && !"want".equals(norm)) {
            throw new IllegalStateException(
                    "Invalid vault.internal.mtls.client-auth value '" + value + "'; expected 'need' or 'want'.");
        }
        return norm;
    }

    private static void validateStoreType(String type, String propertyName) {
        String norm = type == null ? "" : type.trim().toUpperCase(Locale.ROOT);
        if (!"PKCS12".equals(norm) && !"JKS".equals(norm)) {
            throw new IllegalStateException(
                    "Invalid vault.internal.mtls." + propertyName + " '" + type + "'; expected PKCS12 or JKS.");
        }
    }

    public SSLContext getJdkSslContext() {
        SSLContext existing = cachedJdkContext;
        if (existing != null) {
            return existing;
        }
        synchronized (this) {
            if (cachedJdkContext == null) {
                validate();
                try {
                    KeyManagerFactory kmf = loadKeyManagerFactory();
                    TrustManagerFactory tmf = loadTrustManagerFactory();
                    SSLContext ctx = SSLContext.getInstance("TLS");
                    ctx.init(kmf.getKeyManagers(), tmf.getTrustManagers(), new SecureRandom());
                    cachedJdkContext = ctx;
                } catch (IOException | GeneralSecurityException e) {
                    throw new IllegalStateException("Failed initializing internal mTLS JDK SSLContext", e);
                }
            }
            return cachedJdkContext;
        }
    }

    public SslContext getNettyClientSslContext() {
        SslContext existing = cachedNettyClientContext;
        if (existing != null) {
            return existing;
        }
        synchronized (this) {
            if (cachedNettyClientContext == null) {
                validate();
                try {
                    KeyManagerFactory kmf = loadKeyManagerFactory();
                    TrustManagerFactory tmf = loadTrustManagerFactory();
                    cachedNettyClientContext = SslContextBuilder.forClient()
                            .protocols("TLSv1.3", "TLSv1.2")
                            .keyManager(kmf)
                            .trustManager(tmf)
                            .build();
                } catch (IOException | GeneralSecurityException e) {
                    throw new IllegalStateException("Failed initializing internal mTLS Netty SslContext", e);
                }
            }
            return cachedNettyClientContext;
        }
    }

    private KeyManagerFactory loadKeyManagerFactory() throws IOException, GeneralSecurityException {
        char[] password = keyStorePassword != null ? keyStorePassword.toCharArray() : new char[0];
        KeyStore ks = KeyStore.getInstance(keyStoreType.trim().toUpperCase(Locale.ROOT));
        try (InputStream in = Files.newInputStream(Path.of(keyStore.trim()))) {
            ks.load(in, password);
        }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, password);
        return kmf;
    }

    private TrustManagerFactory loadTrustManagerFactory() throws IOException, GeneralSecurityException {
        char[] password = trustStorePassword != null ? trustStorePassword.toCharArray() : new char[0];
        KeyStore ts = KeyStore.getInstance(trustStoreType.trim().toUpperCase(Locale.ROOT));
        try (InputStream in = Files.newInputStream(Path.of(trustStore.trim()))) {
            ts.load(in, password);
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ts);
        return tmf;
    }

    public static String extractPeerIdentity(X509Certificate cert) {
        if (cert == null) {
            return "unknown";
        }
        try {
            Collection<List<?>> sans = cert.getSubjectAlternativeNames();
            if (sans != null && !sans.isEmpty()) {
                List<String> entries = new ArrayList<>();
                for (List<?> san : sans) {
                    if (san.size() >= 2 && san.get(1) != null) {
                        entries.add(san.get(1).toString());
                    }
                }
                if (!entries.isEmpty()) {
                    return String.join(",", entries);
                }
            }
        } catch (Exception ignored) {
            // Fall back to subject DN
        }
        return cert.getSubjectX500Principal() != null ? cert.getSubjectX500Principal().getName() : "unknown";
    }
}
