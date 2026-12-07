package com.vault.node.service;

import com.vault.node.election.NodeState;
import com.vault.node.security.ErrorResponses;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.FileSystemResource;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.BodyInserters;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.reactive.function.client.WebClientResponseException;

import jakarta.servlet.http.HttpServletRequest;
import java.nio.file.Path;

/**
 * Transparently forwards S3 mutating calls to the elected cluster leader over
 * {@code /internal/s3-*} so single-endpoint S3 SDKs work against any node without 307 redirects.
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class S3LeaderForwarder {

    private final NodeState nodeState;
    private final WebClient internalWebClient;

    @Value("${vault.cluster.node-secret}")
    private String nodeSecret;

    public boolean isLeader() {
        return nodeState.isLeader();
    }

    public ResponseEntity<?> forwardPut(
            HttpServletRequest request,
            String objectId,
            Path tempFile,
            String contentType,
            String etag) {
        String leaderAddr = nodeState.getLeaderAddress();
        if (leaderAddr == null || leaderAddr.isBlank()) {
            return ErrorResponses.entity(
                    request, HttpStatus.SERVICE_UNAVAILABLE, "ServiceUnavailable", "No leader - retry later");
        }
        String url = "http://" + leaderAddr + "/internal/s3-put";
        try {
            var reqSpec = internalWebClient.post()
                    .uri(url)
                    .header("X-Vault-Node-Secret", nodeSecret)
                    .header("X-Vault-Object-Id", objectId);
            if (contentType != null && !contentType.isBlank()) {
                reqSpec = reqSpec.header("X-Vault-S3-Content-Type", contentType);
            }
            if (etag != null && !etag.isBlank()) {
                reqSpec = reqSpec.header("X-Vault-S3-Etag", etag);
            }
            reqSpec.body(BodyInserters.fromResource(new FileSystemResource(tempFile)))
                    .retrieve()
                    .toBodilessEntity()
                    .block();
            return ResponseEntity.ok().build();
        } catch (WebClientResponseException e) {
            return mapForwardedError(request, e);
        } catch (Exception e) {
            log.error("Failed forwarding S3 PUT for {} to leader {}", objectId, leaderAddr, e);
            return ErrorResponses.entity(
                    request, HttpStatus.SERVICE_UNAVAILABLE, "ServiceUnavailable", "Leader forwarding failed");
        }
    }

    public ResponseEntity<?> forwardDelete(HttpServletRequest request, String objectId) {
        String leaderAddr = nodeState.getLeaderAddress();
        if (leaderAddr == null || leaderAddr.isBlank()) {
            return ErrorResponses.entity(
                    request, HttpStatus.SERVICE_UNAVAILABLE, "ServiceUnavailable", "No leader - retry later");
        }
        String url = "http://" + leaderAddr + "/internal/s3-delete";
        try {
            internalWebClient.delete()
                    .uri(url)
                    .header("X-Vault-Node-Secret", nodeSecret)
                    .header("X-Vault-Object-Id", objectId)
                    .retrieve()
                    .toBodilessEntity()
                    .block();
            return ResponseEntity.noContent().build();
        } catch (WebClientResponseException e) {
            return mapForwardedError(request, e);
        } catch (Exception e) {
            log.error("Failed forwarding S3 DELETE for {} to leader {}", objectId, leaderAddr, e);
            return ErrorResponses.entity(
                    request, HttpStatus.SERVICE_UNAVAILABLE, "ServiceUnavailable", "Leader forwarding failed");
        }
    }

    private static ResponseEntity<?> mapForwardedError(HttpServletRequest request, WebClientResponseException e) {
        HttpStatus status = HttpStatus.resolve(e.getStatusCode().value());
        if (status == null) {
            status = HttpStatus.INTERNAL_SERVER_ERROR;
        }
        String msg = e.getResponseBodyAsString();
        if (msg == null || msg.isBlank()) {
            msg = status.getReasonPhrase();
        }
        return ErrorResponses.entity(request, status, status.name(), msg);
    }
}
