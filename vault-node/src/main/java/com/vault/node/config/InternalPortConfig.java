package com.vault.node.config;

import org.apache.catalina.connector.Connector;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.web.embedded.tomcat.TomcatServletWebServerFactory;
import org.springframework.boot.web.server.WebServerFactoryCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Exposes an un-published internal HTTP connector when {@code vault.internal.port > 0}
 * so cluster-internal endpoints remain unreachable on the published client port.
 */
@Configuration
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public class InternalPortConfig {

    @Bean
    public WebServerFactoryCustomizer<TomcatServletWebServerFactory> internalConnectorCustomizer(
            @Value("${vault.internal.port:0}") int internalPort) {
        return factory -> {
            if (internalPort > 0) {
                Connector connector = new Connector(TomcatServletWebServerFactory.DEFAULT_PROTOCOL);
                connector.setPort(internalPort);
                factory.addAdditionalTomcatConnectors(connector);
            }
        };
    }
}
