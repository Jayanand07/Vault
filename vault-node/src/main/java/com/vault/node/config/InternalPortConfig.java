package com.vault.node.config;

import org.apache.catalina.connector.Connector;
import org.apache.coyote.http11.Http11NioProtocol;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.SSLHostConfigCertificate;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.web.embedded.tomcat.TomcatServletWebServerFactory;
import org.springframework.boot.web.server.WebServerFactoryCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Exposes an un-published internal connector when {@code vault.internal.port > 0}
 * so cluster-internal endpoints remain unreachable on the published client port.
 * Enables mutual TLS when {@code vault.internal.mtls.enabled=true}.
 */
@Configuration
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public class InternalPortConfig {

    @Bean
    public WebServerFactoryCustomizer<TomcatServletWebServerFactory> internalConnectorCustomizer(
            @Value("${vault.internal.port:0}") int internalPort,
            ObjectProvider<InternalTlsConfig> internalTlsConfigProvider) {
        return createCustomizer(internalPort, internalTlsConfigProvider.getIfAvailable());
    }

    public static WebServerFactoryCustomizer<TomcatServletWebServerFactory> createCustomizer(
            int internalPort, InternalTlsConfig tlsConfig) {
        return factory -> {
            if (internalPort > 0) {
                Connector connector = new Connector(TomcatServletWebServerFactory.DEFAULT_PROTOCOL);
                connector.setPort(internalPort);
                if (tlsConfig != null && tlsConfig.isEnabled()) {
                    configureMtlsConnector(connector, tlsConfig);
                }
                factory.addAdditionalTomcatConnectors(connector);
            }
        };
    }

    private static void configureMtlsConnector(Connector connector, InternalTlsConfig tlsConfig) {
        tlsConfig.validate();
        Http11NioProtocol protocol = (Http11NioProtocol) connector.getProtocolHandler();
        connector.setScheme("https");
        connector.setSecure(true);
        protocol.setSSLEnabled(true);

        SSLHostConfig hostConfig = new SSLHostConfig();
        hostConfig.setSslProtocol("TLS");
        hostConfig.setProtocols("TLSv1.2+TLSv1.3");
        hostConfig.setCertificateVerification(tlsConfig.isClientAuthRequired() ? "required" : "optional");
        hostConfig.setTruststoreFile(tlsConfig.getTrustStore().trim());
        hostConfig.setTruststorePassword(tlsConfig.getTrustStorePassword());
        hostConfig.setTruststoreType(tlsConfig.getTrustStoreType().trim().toUpperCase());

        SSLHostConfigCertificate certificate =
                new SSLHostConfigCertificate(hostConfig, SSLHostConfigCertificate.Type.UNDEFINED);
        certificate.setCertificateKeystoreFile(tlsConfig.getKeyStore().trim());
        certificate.setCertificateKeystorePassword(tlsConfig.getKeyStorePassword());
        certificate.setCertificateKeystoreType(tlsConfig.getKeyStoreType().trim().toUpperCase());
        hostConfig.addCertificate(certificate);

        protocol.addSslHostConfig(hostConfig);
    }
}
