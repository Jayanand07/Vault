package com.vault.node.config;

import io.netty.channel.ChannelOption;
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

    private WebClient buildWebClient(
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

        // Bounded 1 MiB strategy for control metadata; large object streams use Flux<DataBuffer>/FileSystemResource
        ExchangeStrategies strategies = ExchangeStrategies.builder()
                .codecs(configurer -> configurer.defaultCodecs().maxInMemorySize(1024 * 1024))
                .build();

        WebClient.Builder builder = WebClient.builder()
                .clientConnector(new ReactorClientHttpConnector(httpClient))
                .exchangeStrategies(strategies);

        if (internalPort > 0) {
            ExchangeFilterFunction rewriteInternalPort = (request, next) -> {
                URI url = request.url();
                if (url.getPath() != null && url.getPath().startsWith("/internal/")) {
                    URI target = UriComponentsBuilder.fromUri(url).port(internalPort).build(true).toUri();
                    return next.exchange(ClientRequest.from(request).url(target).build());
                }
                return next.exchange(request);
            };
            builder.filter(rewriteInternalPort);
        }

        return builder.build();
    }
}
