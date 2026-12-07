package com.vault.node.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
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
    public WebClient internalWebClient() {
        ConnectionProvider provider = ConnectionProvider.builder("internal-pool")
                .maxConnections(50)
                .maxIdleTime(Duration.ofSeconds(20))
                .maxLifeTime(Duration.ofSeconds(60))
                .pendingAcquireTimeout(Duration.ofSeconds(5))
                .build();

        HttpClient httpClient = HttpClient.create(provider)
                .responseTimeout(Duration.ofSeconds(120));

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
