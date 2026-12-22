package com.vault.node.service;

import com.vault.node.config.InternalTlsConfig;
import com.vault.node.election.NodeState;
import com.vault.node.security.ErrorResponses;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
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

import javax.net.ssl.HttpsURLConnection;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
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

    private static final com.fasterxml.jackson.databind.ObjectMapper OBJECT_MAPPER =
            new com.fasterxml.jackson.databind.ObjectMapper();
    private static final ParameterizedTypeReference<Map<String, Object>> MAP_TYPE =
            new ParameterizedTypeReference<>() {};

    private final NodeState nodeState;
    private final WebClient internalWebClient;

    @Value("${vault.cluster.node-secret}")
    private String nodeSecret;

    @Value("${vault.internal.port:0}")
    private int internalPort = 0;

    @Value("${vault.cluster.forward-read-timeout-ms:120000}")
    private int readTimeoutMs = 120000;

    private InternalTlsConfig internalTlsConfig;

    @Autowired(required = false)
    public void setInternalTlsConfig(InternalTlsConfig internalTlsConfig) {
        this.internalTlsConfig = internalTlsConfig;
    }

    public boolean isLeader() {
        return nodeState.isLeader();
    }

    private URL resolveInternalUrl(String leaderAddr, String path) throws IOException {
        boolean mtlsEnabled = internalTlsConfig != null && internalTlsConfig.isEnabled();
        String scheme = mtlsEnabled ? "https://" : "http://";
        org.springframework.web.util.UriComponentsBuilder builder =
                org.springframework.web.util.UriComponentsBuilder.fromHttpUrl(scheme + leaderAddr + path);
        if (internalPort > 0) {
            builder.port(internalPort);
        }
        return builder.build(true).toUri().toURL();
    }

    private HttpURLConnection openInternalConnection(URL url) throws IOException {
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        if (conn instanceof HttpsURLConnection https && internalTlsConfig != null && internalTlsConfig.isEnabled()) {
            https.setSSLSocketFactory(internalTlsConfig.getJdkSslContext().getSocketFactory());
        }
        return conn;
    }

    public ResponseEntity<?> forwardPut(
            HttpServletRequest request, String objectId, Path tempFile, String contentType, String etag) {
        try (InputStream is = Files.newInputStream(tempFile)) {
            return forwardStreamingPut(request, objectId, is, contentType, etag);
        } catch (IOException e) {
            log.error("Failed opening spooled file for S3 PUT forwarding for {}", objectId, e);
            return forwardFailureResponse(request);
        }
    }

    public ResponseEntity<?> forwardStreamingPut(
            HttpServletRequest request, String objectId, InputStream decodedStream, String contentType, String etag) {
        String leaderAddr = nodeState.getLeaderAddress();
        if (leaderAddr == null || leaderAddr.isBlank()) {
            return noLeaderResponse(request);
        }
        HttpURLConnection conn = null;
        try {
            URL url = resolveInternalUrl(leaderAddr, "/internal/s3-put");
            conn = openInternalConnection(url);
            conn.setRequestMethod("POST");
            conn.setDoOutput(true);
            conn.setChunkedStreamingMode(UploadSpooler.STREAM_BUFFER_BYTES);
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(readTimeoutMs);
            conn.setRequestProperty("X-Vault-Node-Secret", nodeSecret);
            conn.setRequestProperty("X-Vault-Object-Id", objectId);
            if (contentType != null && !contentType.isBlank()) {
                conn.setRequestProperty("X-Vault-S3-Content-Type", contentType);
            }
            if (etag != null && !etag.isBlank()) {
                conn.setRequestProperty("X-Vault-S3-Etag", etag);
            }
            Object credAttr = request != null
                    ? request.getAttribute(com.vault.node.security.ApiKeyFilter.REQUEST_API_KEY_ID_ATTR)
                    : null;
            if (credAttr != null && !credAttr.toString().isBlank()) {
                conn.setRequestProperty("X-Vault-Credential-Id", credAttr.toString());
            }

            byte[] buf = new byte[UploadSpooler.STREAM_BUFFER_BYTES];
            // Only close the chunked OutputStream after clean EOF so mid-stream verification errors
            // abort the socket instead of writing a terminating 0-length chunk that lets the leader commit.
            OutputStream out = conn.getOutputStream();
            boolean streamCompleted = false;
            try {
                int read;
                while ((read = decodedStream.read(buf)) != -1) {
                    out.write(buf, 0, read);
                }
                out.flush();
                streamCompleted = true;
            } finally {
                if (streamCompleted) {
                    out.close();
                }
            }

            int status = conn.getResponseCode();
            if (status >= 200 && status < 300) {
                return ResponseEntity.ok().build();
            }
            String errBody = readResponseStream(conn.getErrorStream());
            HttpStatus httpStatus = HttpStatus.resolve(status);
            if (httpStatus == null) {
                httpStatus = HttpStatus.INTERNAL_SERVER_ERROR;
            }
            return ErrorResponses.entity(request, httpStatus, httpStatus.name(),
                    errBody != null && !errBody.isBlank() ? errBody : httpStatus.getReasonPhrase());
        } catch (S3PayloadDecoder.S3PayloadException | com.vault.node.security.AwsSigV4Verifier.SigV4Exception e) {
            if (conn != null) conn.disconnect();
            throw e;
        } catch (UploadSpooler.PayloadTooLargeException | UploadSpooler.UnsupportedUploadMediaTypeException
                 | UploadSpooler.StorageQuotaExceededException e) {
            if (conn != null) conn.disconnect();
            throw e;
        } catch (Exception e) {
            log.error("Failed forwarding streaming S3 PUT for {} to leader {}", objectId, leaderAddr, e);
            return forwardFailureResponse(request);
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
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
        Object credAttr = request != null
                ? request.getAttribute(com.vault.node.security.ApiKeyFilter.REQUEST_API_KEY_ID_ATTR)
                : null;
        return forwardMultipartCreate(request, bucket, objectId, contentType,
                credAttr != null ? credAttr.toString() : null);
    }

    public String forwardMultipartCreate(
            HttpServletRequest request, String bucket, String objectId, String contentType, String ownerCredentialId) {
        String leaderAddr = requireLeaderAddress();
        var reqSpec = internalWebClient.post()
                .uri("http://" + leaderAddr + "/internal/s3-multipart/create")
                .header("X-Vault-Node-Secret", nodeSecret)
                .header("X-Vault-S3-Bucket", bucket)
                .header("X-Vault-Object-Id", objectId);
        if (contentType != null && !contentType.isBlank()) {
            reqSpec = reqSpec.header("X-Vault-S3-Content-Type", contentType);
        }
        if (ownerCredentialId != null && !ownerCredentialId.isBlank()) {
            reqSpec = reqSpec.header("X-Vault-Credential-Id", ownerCredentialId);
        }
        Map<String, Object> resp = reqSpec.retrieve().bodyToMono(MAP_TYPE).block();
        return resp != null ? String.valueOf(resp.get("uploadId")) : null;
    }

    public String forwardMultipartPart(
            String objectId, String uploadId, int partNumber, Path tempFile, String md5Hex, String sha256Hex) {
        try (InputStream is = Files.newInputStream(tempFile)) {
            return forwardStreamingMultipartPart(objectId, uploadId, partNumber, is);
        } catch (IOException e) {
            throw new S3MultipartService.MultipartException(
                    HttpStatus.INTERNAL_SERVER_ERROR, "InternalError", "Failed reading staged part for forwarding");
        }
    }

    public String forwardStreamingMultipartPart(
            String objectId, String uploadId, int partNumber, InputStream decodedStream) {
        String leaderAddr = requireLeaderAddress();
        HttpURLConnection conn = null;
        try {
            URL url = resolveInternalUrl(leaderAddr, "/internal/s3-multipart/part");
            conn = openInternalConnection(url);
            conn.setRequestMethod("POST");
            conn.setDoOutput(true);
            conn.setChunkedStreamingMode(UploadSpooler.STREAM_BUFFER_BYTES);
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(readTimeoutMs);
            conn.setRequestProperty("X-Vault-Node-Secret", nodeSecret);
            conn.setRequestProperty("X-Vault-Object-Id", objectId);
            conn.setRequestProperty("X-Vault-S3-Upload-Id", uploadId);
            conn.setRequestProperty("X-Vault-S3-Part-Number", String.valueOf(partNumber));

            byte[] buf = new byte[UploadSpooler.STREAM_BUFFER_BYTES];
            // Only close the chunked OutputStream after clean EOF so mid-stream verification errors
            // abort the socket instead of writing a terminating 0-length chunk that lets the leader commit.
            OutputStream out = conn.getOutputStream();
            boolean streamCompleted = false;
            try {
                int read;
                while ((read = decodedStream.read(buf)) != -1) {
                    out.write(buf, 0, read);
                }
                out.flush();
                streamCompleted = true;
            } finally {
                if (streamCompleted) {
                    out.close();
                }
            }

            int status = conn.getResponseCode();
            if (status >= 200 && status < 300) {
                String okBody = readResponseStream(conn.getInputStream());
                Map<String, Object> resp = OBJECT_MAPPER.readValue(
                        okBody, new com.fasterxml.jackson.core.type.TypeReference<>() {});
                return resp != null ? String.valueOf(resp.get("etag")) : null;
            }
            String errBody = readResponseStream(conn.getErrorStream());
            HttpStatus httpStatus = HttpStatus.resolve(status);
            if (httpStatus == null) httpStatus = HttpStatus.INTERNAL_SERVER_ERROR;
            throw translateMultipartErrorPayload(httpStatus, errBody);
        } catch (S3MultipartService.MultipartException | S3PayloadDecoder.S3PayloadException
                 | com.vault.node.security.AwsSigV4Verifier.SigV4Exception e) {
            if (conn != null) conn.disconnect();
            throw e;
        } catch (UploadSpooler.PayloadTooLargeException | UploadSpooler.StorageQuotaExceededException e) {
            if (conn != null) conn.disconnect();
            throw e;
        } catch (Exception e) {
            log.error("Failed forwarding streaming multipart part {} for {} to leader {}", partNumber, uploadId, leaderAddr, e);
            throw new S3MultipartService.MultipartException(
                    HttpStatus.SERVICE_UNAVAILABLE, "ServiceUnavailable", "Leader forwarding failed");
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
        }
    }

    private static String readResponseStream(InputStream is) throws IOException {
        if (is == null) return "";
        try (InputStream in = is) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private static RuntimeException translateMultipartErrorPayload(HttpStatus status, String msg) {
        String code = status.is4xxClientError() ? "InvalidRequest" : "InternalError";
        String outMsg = msg;
        try {
            Map<String, Object> body = OBJECT_MAPPER.readValue(
                    msg, new com.fasterxml.jackson.core.type.TypeReference<>() {});
            if (body.get("code") != null) code = String.valueOf(body.get("code"));
            if (body.get("error") != null) outMsg = String.valueOf(body.get("error"));
        } catch (Exception ignored) {}
        return new S3MultipartService.MultipartException(status, code, outMsg);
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
            Map<String, Object> body = OBJECT_MAPPER.readValue(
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
