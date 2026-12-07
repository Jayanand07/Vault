package com.vault.node.service;

import com.vault.node.election.NodeState;
import com.vault.node.security.ErrorResponses;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.core.io.FileSystemResource;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.BodyInserters;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.reactive.function.client.WebClientResponseException;

import java.nio.file.Path;
import java.util.Map;

/**
 * Transparently forwards S3 mutating calls (PutObject, DeleteObject, Multipart)
 * to the elected cluster leader over {@code /internal/s3-*} so single-endpoint S3 SDKs
 * work against any node without 307 redirects.
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class S3LeaderForwarder {

    private static final ParameterizedTypeReference<Map<String, Object>> MAP_TYPE =
            new ParameterizedTypeReference<>() {};

    private final NodeState nodeState;
    private final WebClient internalWebClient;

    @Value("${vault.cluster.node-secret}")
    private String nodeSecret;

    public boolean isLeader() {
        return nodeState.isLeader();
    }

    public ResponseEntity<?> forwardPut(
            HttpServletRequest request, String objectId, Path tempFile, String contentType, String etag) {
        String leaderAddr = nodeState.getLeaderAddress();
        if (leaderAddr == null || leaderAddr.isBlank()) {
            return noLeaderResponse(request);
        }
        try {
            var reqSpec = internalWebClient.post()
                    .uri("http://" + leaderAddr + "/internal/s3-put")
                    .header("X-Vault-Node-Secret", nodeSecret)
                    .header("X-Vault-Object-Id", objectId);
            if (contentType != null && !contentType.isBlank()) {
                reqSpec = reqSpec.header("X-Vault-S3-Content-Type", contentType);
            }
            if (etag != null && !etag.isBlank()) {
                reqSpec = reqSpec.header("X-Vault-S3-Etag", etag);
            }
            reqSpec.body(BodyInserters.fromResource(PeerObjectClient.resourceForFile(tempFile)))
                    .retrieve()
                    .toBodilessEntity()
                    .block();
            return ResponseEntity.ok().build();
        } catch (WebClientResponseException e) {
            return mapForwardedError(request, e);
        } catch (Exception e) {
            log.error("Failed forwarding S3 PUT for {} to leader {}", objectId, leaderAddr, e);
            return forwardFailureResponse(request);
        }
    }

    public ResponseEntity<?> forwardDelete(HttpServletRequest request, String objectId) {
        String leaderAddr = nodeState.getLeaderAddress();
        if (leaderAddr == null || leaderAddr.isBlank()) {
            return noLeaderResponse(request);
        }
        try {
            internalWebClient.delete()
                    .uri("http://" + leaderAddr + "/internal/s3-delete")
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
            return forwardFailureResponse(request);
        }
    }

    public String forwardMultipartCreate(
            HttpServletRequest request, String bucket, String objectId, String contentType) {
        String leaderAddr = requireLeaderAddress();
        var reqSpec = internalWebClient.post()
                .uri("http://" + leaderAddr + "/internal/s3-multipart/create")
                .header("X-Vault-Node-Secret", nodeSecret)
                .header("X-Vault-S3-Bucket", bucket)
                .header("X-Vault-Object-Id", objectId);
        if (contentType != null && !contentType.isBlank()) {
            reqSpec = reqSpec.header("X-Vault-S3-Content-Type", contentType);
        }
        Map<String, Object> resp = reqSpec.retrieve().bodyToMono(MAP_TYPE).block();
        return resp != null ? String.valueOf(resp.get("uploadId")) : null;
    }

    public String forwardMultipartPart(
            String objectId, String uploadId, int partNumber, Path tempFile, String md5Hex, String sha256Hex) {
        String leaderAddr = requireLeaderAddress();
        try {
            Map<String, Object> resp = internalWebClient.post()
                    .uri("http://" + leaderAddr + "/internal/s3-multipart/part")
                    .header("X-Vault-Node-Secret", nodeSecret)
                    .header("X-Vault-Object-Id", objectId)
                    .header("X-Vault-S3-Upload-Id", uploadId)
                    .header("X-Vault-S3-Part-Number", String.valueOf(partNumber))
                    .header("X-Vault-S3-Etag", md5Hex)
                    .header("X-Vault-S3-Sha256", sha256Hex)
                    .body(BodyInserters.fromResource(PeerObjectClient.resourceForFile(tempFile)))
                    .retrieve()
                    .bodyToMono(MAP_TYPE)
                    .block();
            return resp != null ? String.valueOf(resp.get("etag")) : md5Hex;
        } catch (WebClientResponseException e) {
            throw translateMultipartWebClientError(e);
        }
    }

    public String forwardMultipartComplete(
            String bucket, String key, String objectId, String uploadId, byte[] xmlBody) {
        String leaderAddr = requireLeaderAddress();
        try {
            Map<String, Object> resp = internalWebClient.post()
                    .uri("http://" + leaderAddr + "/internal/s3-multipart/complete")
                    .header("X-Vault-Node-Secret", nodeSecret)
                    .header("X-Vault-S3-Bucket", bucket)
                    .header("X-Vault-S3-Key", key)
                    .header("X-Vault-Object-Id", objectId)
                    .header("X-Vault-S3-Upload-Id", uploadId)
                    .contentType(MediaType.APPLICATION_XML)
                    .bodyValue(xmlBody != null ? xmlBody : new byte[0])
                    .retrieve()
                    .bodyToMono(MAP_TYPE)
                    .block();
            return resp != null ? String.valueOf(resp.get("etag")) : null;
        } catch (WebClientResponseException e) {
            throw translateMultipartWebClientError(e);
        }
    }

    public void forwardMultipartAbort(String objectId, String uploadId) {
        String leaderAddr = requireLeaderAddress();
        try {
            internalWebClient.delete()
                    .uri("http://" + leaderAddr + "/internal/s3-multipart/abort")
                    .header("X-Vault-Node-Secret", nodeSecret)
                    .header("X-Vault-Object-Id", objectId)
                    .header("X-Vault-S3-Upload-Id", uploadId)
                    .retrieve()
                    .toBodilessEntity()
                    .block();
        } catch (WebClientResponseException e) {
            throw translateMultipartWebClientError(e);
        }
    }

    private static RuntimeException translateMultipartWebClientError(WebClientResponseException e) {
        HttpStatus status = HttpStatus.resolve(e.getStatusCode().value());
        if (status == null) {
            status = HttpStatus.INTERNAL_SERVER_ERROR;
        }
        String code = status.is4xxClientError() ? "InvalidRequest" : "InternalError";
        String msg = e.getResponseBodyAsString();
        try {
            Map<String, Object> body = new com.fasterxml.jackson.databind.ObjectMapper().readValue(
                    msg, new com.fasterxml.jackson.core.type.TypeReference<>() {});
            if (body.get("code") != null) {
                code = String.valueOf(body.get("code"));
            }
            if (body.get("error") != null) {
                msg = String.valueOf(body.get("error"));
            }
        } catch (Exception ignored) {}
        return new S3MultipartService.MultipartException(status, code, msg);
    }

    private String requireLeaderAddress() {
        String leaderAddr = nodeState.getLeaderAddress();
        if (leaderAddr == null || leaderAddr.isBlank()) {
            throw new IllegalStateException("No leader - retry later");
        }
        return leaderAddr;
    }

    private static ResponseEntity<?> noLeaderResponse(HttpServletRequest request) {
        return ErrorResponses.entity(
                request, HttpStatus.SERVICE_UNAVAILABLE, "ServiceUnavailable", "No leader - retry later");
    }

    private static ResponseEntity<?> forwardFailureResponse(HttpServletRequest request) {
        return ErrorResponses.entity(
                request, HttpStatus.SERVICE_UNAVAILABLE, "ServiceUnavailable", "Leader forwarding failed");
    }

    private static ResponseEntity<?> mapForwardedError(HttpServletRequest request, WebClientResponseException e) {
        HttpStatus status = HttpStatus.resolve(e.getStatusCode().value());
        if (status == null) {
            status = HttpStatus.INTERNAL_SERVER_ERROR;
        }
        String code = status.name();
        String msg = e.getResponseBodyAsString();
        if (msg == null || msg.isBlank()) {
            msg = status.getReasonPhrase();
        }
        return ErrorResponses.entity(request, status, code, msg);
    }
}
