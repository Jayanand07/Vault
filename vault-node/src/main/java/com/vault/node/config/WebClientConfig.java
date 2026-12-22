package com.vault.node.config;

import io.netty.channel.ChannelOption;
import io.netty.handler.ssl.SslContext;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import org.springframework.http.client.reactive.ReactorClientHttpConnector;
import org.springframework.web.reactive.function.client.ClientRequest;
import org.springframework.web.reactive.function.client.ExchangeFilterFunction;
import org.springframework.web.reactive.function.client.ExchangeStrategies;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.util.UriComponentsBuilder;
import reactor.netty.http.client.HttpClient;
import reactor.netty.resources.ConnectionProvider;

import java.net.URI;
import java.time.Duration;

@Configuration
public class WebClientConfig {

    @Value("${vault.internal.port:0}")
    private int internalPort = 0;

    private InternalTlsConfig internalTlsConfig;

    public WebClientConfig() {
    }

    public WebClientConfig(int internalPort, InternalTlsConfig internalTlsConfig) {
        this.internalPort = internalPort;
        this.internalTlsConfig = internalTlsConfig;
    }

    @Autowired(required = false)
    public void setInternalTlsConfig(InternalTlsConfig internalTlsConfig) {
        this.internalTlsConfig = internalTlsConfig;
    }

    @Bean
    @Primary
    public WebClient internalWebClient() {
        return buildWebClient("internal-pool", 50, Duration.ofSeconds(5), 5000, Duration.ofSeconds(120));
    }

    /**
     * Dedicated short-timeout HTTP pool for leader heartbeats so hung replication/GC
     * transfers can never starve failure detection or lease coordination.
     */
    @Bean("heartbeatWebClient")
    public WebClient heartbeatWebClient() {
        return buildWebClient("heartbeat-pool", 32, Duration.ofSeconds(1), 1500, Duration.ofSeconds(2));
    }

    public WebClient buildWebClient(
            String poolName,
            int maxConnections,
            Duration pendingAcquireTimeout,
            int connectTimeoutMillis,
            Duration responseTimeout) {
        ConnectionProvider provider = ConnectionProvider.builder(poolName)
                .maxConnections(maxConnections)
                .maxIdleTime(Duration.ofSeconds(20))
                .maxLifeTime(Duration.ofSeconds(60))
                .pendingAcquireTimeout(pendingAcquireTimeout)
                .build();

        HttpClient httpClient = HttpClient.create(provider)
                .option(ChannelOption.CONNECT_TIMEOUT_MILLIS, connectTimeoutMillis)
                .responseTimeout(responseTimeout);

        boolean mtlsEnabled = internalTlsConfig != null && internalTlsConfig.isEnabled();
        if (mtlsEnabled) {
            SslContext nettySslContext = internalTlsConfig.getNettyClientSslContext();
            httpClient = httpClient.secure(sslSpec -> sslSpec.sslContext(nettySslContext));
        }

        // Bounded 1 MiB strategy for control metadata; large object streams use Flux<DataBuffer>/FileSystemResource
        ExchangeStrategies strategies = ExchangeStrategies.builder()
                .codecs(configurer -> configurer.defaultCodecs().maxInMemorySize(1024 * 1024))
                .build();

        WebClient.Builder builder = WebClient.builder()
                .clientConnector(new ReactorClientHttpConnector(httpClient))
                .exchangeStrategies(strategies);

        if (internalPort > 0 || mtlsEnabled) {
            ExchangeFilterFunction rewriteInternalTarget = (request, next) -> {
                URI url = request.url();
                if (url.getPath() != null && url.getPath().startsWith("/internal/")) {
                    UriComponentsBuilder uriBuilder = UriComponentsBuilder.fromUri(url);
                    if (mtlsEnabled) {
                        uriBuilder.scheme("https");
                    }
                    if (internalPort > 0) {
                        uriBuilder.port(internalPort);
                    }
                    return next.exchange(ClientRequest.from(request).url(uriBuilder.build(true).toUri()).build());
                }
                return next.exchange(request);
            };
            builder.filter(rewriteInternalTarget);
        }

        return builder.build();
    }
}
