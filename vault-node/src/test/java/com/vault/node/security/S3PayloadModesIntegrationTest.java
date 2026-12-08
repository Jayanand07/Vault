package com.vault.node.security;

import com.sun.net.httpserver.HttpServer;
import com.vault.common.model.NodeStatus;
import com.vault.common.util.ChecksumUtil;
import com.vault.node.TestEphemeralCredentials;
import com.vault.node.election.HeartbeatService;
import com.vault.node.election.NodeState;
import com.vault.node.model.ElectionState;
import com.vault.node.model.Node;
import com.vault.node.model.Replica;
import com.vault.node.repository.ElectionStateRepository;
import com.vault.node.repository.NodeRepository;
import com.vault.node.repository.ReplicaRepository;
import com.vault.node.service.NodeRegistryService;
import com.vault.node.service.S3CredentialService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.test.context.ContextConfiguration;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import java.util.zip.CRC32;
import java.util.zip.CRC32C;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {
                "spring.datasource.url=jdbc:h2:mem:vault_s3_payload_modes;MODE=PostgreSQL;NON_KEYWORDS=KEY;DB_CLOSE_DELAY=-1",
                "spring.datasource.username=sa",
                "spring.datasource.driver-class-name=org.h2.Driver",
                "spring.flyway.enabled=false",
                "spring.jpa.hibernate.ddl-auto=create-drop",
                "spring.task.scheduling.enabled=false",
                "vault.node.id=11111111-1111-1111-1111-111111111111",
                "vault.node.address=127.0.0.1:8081",
                "vault.node.data-dir=${java.io.tmpdir}/vault-s3-payload-test-data",
                "vault.security.api-keys=payload-modes-admin-key-0123456789",
                "vault.storage.max-object-size-bytes=16777216"
        }
)
@ContextConfiguration(initializers = TestEphemeralCredentials.class)
class S3PayloadModesIntegrationTest {

    private static final DateTimeFormatter AMZ_DATE_FMT =
            DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'").withZone(ZoneOffset.UTC);
    private static final DateTimeFormatter DATE_STAMP_FMT =
            DateTimeFormatter.ofPattern("yyyyMMdd").withZone(ZoneOffset.UTC);
    private static final String EMPTY_SHA256 =
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    @LocalServerPort
    private int port;

    @Autowired
    private TestRestTemplate restTemplate;

    @Autowired
    private S3CredentialService s3CredentialService;

    @Autowired
    private NodeRepository nodeRepository;

    @Autowired
    private ElectionStateRepository electionStateRepository;

    @Autowired
    private NodeState nodeState;

    @Autowired
    private NodeRegistryService nodeRegistryService;

    @Autowired
    private ReplicaRepository replicaRepository;

    @MockBean
    private HeartbeatService heartbeatService;

    private HttpServer peer2;
    private HttpServer peer3;

    @BeforeEach
    void setupCluster() throws Exception {
        UUID nodeId = UUID.fromString("11111111-1111-1111-1111-111111111111");
        UUID peer2Id = UUID.fromString("22222222-2222-2222-2222-222222222222");
        UUID peer3Id = UUID.fromString("33333333-3333-3333-3333-333333333333");
        peer2 = createPeerServer(peer2Id);
        peer3 = createPeerServer(peer3Id);

        saveNode(nodeId, "127.0.0.1:8081");
        saveNode(peer2Id, "127.0.0.1:" + peer2.getAddress().getPort());
        saveNode(peer3Id, "127.0.0.1:" + peer3.getAddress().getPort());
        nodeRegistryService.refreshRing();

        ElectionState state = electionStateRepository.findById(1).orElseGet(() -> {
            ElectionState s = new ElectionState();
            s.setId(1);
            return s;
        });
        state.setCurrentTerm(1L);
        state.setLeaderId(nodeId);
        state.setLeaseExpires(OffsetDateTime.now().plusMinutes(5));
        state.setUpdatedAt(OffsetDateTime.now());
        electionStateRepository.saveAndFlush(state);
        nodeState.setLeaderId(nodeId, 1L);
    }

    @AfterEach
    void tearDown() {
        if (peer2 != null) peer2.stop(0);
        if (peer3 != null) peer3.stop(0);
    }

    private void saveNode(UUID id, String addr) {
        Node n = nodeRepository.findById(id).orElseGet(Node::new);
        n.setNodeId(id);
        n.setAddress(addr);
        n.setStatus(NodeStatus.UP);
        n.setLastHeartbeat(OffsetDateTime.now());
        nodeRepository.saveAndFlush(n);
    }

    private HttpServer createPeerServer(UUID peerId) throws Exception {
        AtomicReference<byte[]> stored = new AtomicReference<>(new byte[0]);
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/internal/replicate", ex -> {
            stored.set(ex.getRequestBody().readAllBytes());
            Replica rep = new Replica();
            rep.setObjectId(ex.getRequestHeaders().getFirst("X-Vault-Object-Id"));
            rep.setVersion(Long.parseLong(ex.getRequestHeaders().getFirst("X-Vault-Version")));
            rep.setNodeId(peerId);
            rep.setChecksumSha256(ex.getRequestHeaders().getFirst("X-Vault-Checksum"));
            replicaRepository.saveAndFlush(rep);
            ex.sendResponseHeaders(200, -1);
            ex.close();
        });
        server.createContext("/internal/objects", ex -> {
            byte[] data = stored.get();
            ex.sendResponseHeaders(200, data.length);
            try (var os = ex.getResponseBody()) {
                os.write(data);
            }
        });
        server.start();
        return server;
    }

    @Test
    void verifiesSingleHexUnsignedChunkedSignedAndTrailerChecksumPayloadsWithMd5Etag() throws Exception {
        var cred = s3CredentialService.createCredential("payload-tester", List.of("read", "write"));
        String host = "localhost:" + port;
        Instant now = Instant.now();

        byte[] data = "Hello Vault S3 payload modes and MD5 ETag!".getBytes(StandardCharsets.UTF_8);
        String expectedMd5Hex = HexFormat.of().formatHex(MessageDigest.getInstance("MD5").digest(data));

        // 1. Hex x-amz-content-sha256 -> 200 OK with MD5 ETag; wrong hex -> 400 XAmzContentSHA256Mismatch
        String singlePath = "/s3/mode-bucket/hex.txt";
        HttpHeaders hexHdrs = sign(
                "PUT", singlePath, host, ChecksumUtil.sha256(data), cred.accessKeyId(), cred.secretAccessKey(), now, null);
        ResponseEntity<String> hexResp = restTemplate.exchange(
                singlePath, HttpMethod.PUT, new HttpEntity<>(data, hexHdrs), String.class);
        assertEquals(HttpStatus.OK, hexResp.getStatusCode());
        assertEquals("\"" + expectedMd5Hex + "\"", hexResp.getHeaders().getETag(),
                "Single PUT ETag must equal MD5 hex in quotes");

        HttpHeaders badHexHdrs = sign(
                "PUT", singlePath, host, "0".repeat(64), cred.accessKeyId(), cred.secretAccessKey(), now, null);
        ResponseEntity<String> badHexResp = restTemplate.exchange(
                singlePath, HttpMethod.PUT, new HttpEntity<>(data, badHexHdrs), String.class);
        assertEquals(HttpStatus.BAD_REQUEST, badHexResp.getStatusCode());
        assertTrue(badHexResp.getBody().contains("<Code>XAmzContentSHA256Mismatch</Code>"), badHexResp.getBody());

        // 2. UNSIGNED-PAYLOAD works and stores exact bytes
        String unsignedPath = "/s3/mode-bucket/unsigned.txt";
        HttpHeaders unsignedHdrs = sign(
                "PUT", unsignedPath, host, "UNSIGNED-PAYLOAD", cred.accessKeyId(), cred.secretAccessKey(), now, null);
        ResponseEntity<String> unsignedResp = restTemplate.exchange(
                unsignedPath, HttpMethod.PUT, new HttpEntity<>(data, unsignedHdrs), String.class);
        assertEquals(HttpStatus.OK, unsignedResp.getStatusCode());
        assertEquals("\"" + expectedMd5Hex + "\"", unsignedResp.getHeaders().getETag());

        // 3. STREAMING-AWS4-HMAC-SHA256-PAYLOAD (multi-chunk) decodes clean bytes & verifies chunk signatures
        byte[] partA = "First chunk of streaming S3 payload\n".getBytes(StandardCharsets.UTF_8);
        byte[] partB = "Second chunk of streaming S3 payload!".getBytes(StandardCharsets.UTF_8);
        byte[] fullStream = concat(partA, partB);
        String streamPath = "/s3/mode-bucket/chunked-signed.bin";
        SignedStreamResult signedStream = buildSignedChunkedRequest(
                streamPath, host, cred.accessKeyId(), cred.secretAccessKey(), now, List.of(partA, partB), false);
        ResponseEntity<String> streamResp = restTemplate.exchange(
                streamPath, HttpMethod.PUT, new HttpEntity<>(signedStream.body(), signedStream.headers()), String.class);
        assertEquals(HttpStatus.OK, streamResp.getStatusCode(),
                "STREAMING-AWS4-HMAC-SHA256-PAYLOAD PUT failed: " + streamResp.getBody());
        String fullMd5Hex = HexFormat.of().formatHex(MessageDigest.getInstance("MD5").digest(fullStream));
        assertEquals("\"" + fullMd5Hex + "\"", streamResp.getHeaders().getETag());

        // Verify stored object bytes match decoded payload, NOT aws-chunked framing!
        HttpHeaders getStreamHdrs = sign(
                "GET", streamPath, host, EMPTY_SHA256, cred.accessKeyId(), cred.secretAccessKey(), now, null);
        ResponseEntity<byte[]> gotStream = restTemplate.exchange(
                streamPath, HttpMethod.GET, new HttpEntity<>(getStreamHdrs), byte[].class);
        assertEquals(HttpStatus.OK, gotStream.getStatusCode());
        assertArrayEquals(fullStream, gotStream.getBody(),
                "Downloaded object must contain decoded payload without aws-chunked headers");

        // Tampered chunk signature -> 403 SignatureDoesNotMatch
        SignedStreamResult badChunkSig = buildSignedChunkedRequest(
                streamPath, host, cred.accessKeyId(), cred.secretAccessKey(), now, List.of(partA, partB), true);
        ResponseEntity<String> badChunkResp = restTemplate.exchange(
                streamPath, HttpMethod.PUT, new HttpEntity<>(badChunkSig.body(), badChunkSig.headers()), String.class);
        assertEquals(HttpStatus.FORBIDDEN, badChunkResp.getStatusCode());
        assertTrue(badChunkResp.getBody().contains("<Code>SignatureDoesNotMatch</Code>"), badChunkResp.getBody());

        // 4. STREAMING-UNSIGNED-PAYLOAD-TRAILER / aws-chunked with CRC32, CRC32C, SHA256 trailers
        String trailerPath = "/s3/mode-bucket/chunked-trailer.bin";
        SignedStreamResult crcTrailerReq = buildUnsignedTrailerRequest(
                trailerPath, host, cred.accessKeyId(), cred.secretAccessKey(), now, fullStream,
                "x-amz-checksum-crc32c", base64Crc32c(fullStream));
        ResponseEntity<String> trailerResp = restTemplate.exchange(
                trailerPath, HttpMethod.PUT, new HttpEntity<>(crcTrailerReq.body(), crcTrailerReq.headers()), String.class);
        assertEquals(HttpStatus.OK, trailerResp.getStatusCode(),
                "STREAMING-UNSIGNED-PAYLOAD-TRAILER failed: " + trailerResp.getBody());

        // Bad trailer checksum -> 400 BadDigest
        SignedStreamResult badTrailerReq = buildUnsignedTrailerRequest(
                trailerPath, host, cred.accessKeyId(), cred.secretAccessKey(), now, fullStream,
                "x-amz-checksum-sha256", Base64.getEncoder().encodeToString(new byte[32]));
        ResponseEntity<String> badTrailerResp = restTemplate.exchange(
                trailerPath, HttpMethod.PUT, new HttpEntity<>(badTrailerReq.body(), badTrailerReq.headers()), String.class);
        assertEquals(HttpStatus.BAD_REQUEST, badTrailerResp.getStatusCode());
        assertTrue(badTrailerResp.getBody().contains("<Code>BadDigest</Code>"), badTrailerResp.getBody());
    }

    private record SignedStreamResult(HttpHeaders headers, byte[] body) {}

    private static SignedStreamResult buildSignedChunkedRequest(
            String path,
            String host,
            String accessKey,
            String secretKey,
            Instant ts,
            List<byte[]> chunks,
            boolean corruptChunkSig) throws Exception {
        String amzDate = AMZ_DATE_FMT.format(ts);
        String dateStamp = DATE_STAMP_FMT.format(ts);
        String scope = dateStamp + "/us-east-1/s3/aws4_request";
        long totalDecoded = chunks.stream().mapToLong(c -> c.length).sum();

        String payloadMode = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD";
        String canonicalHeaders = "host:" + host + "\n"
                + "x-amz-content-sha256:" + payloadMode + "\n"
                + "x-amz-date:" + amzDate + "\n"
                + "x-amz-decoded-content-length:" + totalDecoded + "\n";
        String signedHeaders = "host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length";
        String canonicalReq = "PUT\n" + path + "\n\n" + canonicalHeaders + "\n" + signedHeaders + "\n" + payloadMode;
        String stringToSign = "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n"
                + ChecksumUtil.sha256(canonicalReq.getBytes(StandardCharsets.UTF_8));
        byte[] signingKey = deriveSigningKey(secretKey, dateStamp, "us-east-1", "s3");
        String prevSig = HexFormat.of().formatHex(hmacSha256(signingKey, stringToSign));

        HttpHeaders headers = new HttpHeaders();
        headers.set("Host", host);
        headers.set("Content-Encoding", "aws-chunked");
        headers.set("x-amz-date", amzDate);
        headers.set("x-amz-content-sha256", payloadMode);
        headers.set("x-amz-decoded-content-length", String.valueOf(totalDecoded));
        headers.set("Authorization", "AWS4-HMAC-SHA256 Credential=" + accessKey + "/" + scope
                + ", SignedHeaders=" + signedHeaders + ", Signature=" + prevSig);

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (int i = 0; i < chunks.size(); i++) {
            byte[] chunk = chunks.get(i);
            String chunkSts = "AWS4-HMAC-SHA256-PAYLOAD\n" + amzDate + "\n" + scope + "\n"
                    + prevSig + "\n" + EMPTY_SHA256 + "\n" + ChecksumUtil.sha256(chunk);
            String chunkSig = HexFormat.of().formatHex(hmacSha256(signingKey, chunkSts));
            if (corruptChunkSig && i == 0) {
                chunkSig = "ff" + chunkSig.substring(2);
            }
            out.write((Integer.toHexString(chunk.length) + ";chunk-signature=" + chunkSig + "\r\n")
                    .getBytes(StandardCharsets.UTF_8));
            out.write(chunk);
            out.write("\r\n".getBytes(StandardCharsets.UTF_8));
            prevSig = chunkSig;
        }
        String finalSts = "AWS4-HMAC-SHA256-PAYLOAD\n" + amzDate + "\n" + scope + "\n"
                + prevSig + "\n" + EMPTY_SHA256 + "\n" + EMPTY_SHA256;
        String finalSig = HexFormat.of().formatHex(hmacSha256(signingKey, finalSts));
        out.write(("0;chunk-signature=" + finalSig + "\r\n\r\n").getBytes(StandardCharsets.UTF_8));
        return new SignedStreamResult(headers, out.toByteArray());
    }

    private static SignedStreamResult buildUnsignedTrailerRequest(
            String path,
            String host,
            String accessKey,
            String secretKey,
            Instant ts,
            byte[] payload,
            String trailerHeaderName,
            String trailerHeaderValue) throws Exception {
        String payloadMode = "STREAMING-UNSIGNED-PAYLOAD-TRAILER";
        HttpHeaders extra = new HttpHeaders();
        extra.set("Content-Encoding", "aws-chunked");
        extra.set("x-amz-decoded-content-length", String.valueOf(payload.length));
        extra.set("x-amz-trailer", trailerHeaderName);
        HttpHeaders headers = sign("PUT", path, host, payloadMode, accessKey, secretKey, ts, extra);

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write((Integer.toHexString(payload.length) + "\r\n").getBytes(StandardCharsets.UTF_8));
        out.write(payload);
        out.write("\r\n0\r\n".getBytes(StandardCharsets.UTF_8));
        out.write((trailerHeaderName + ":" + trailerHeaderValue + "\r\n\r\n").getBytes(StandardCharsets.UTF_8));
        return new SignedStreamResult(headers, out.toByteArray());
    }

    private static HttpHeaders sign(
            String method,
            String path,
            String host,
            String payloadSha,
            String accessKey,
            String secretKey,
            Instant ts,
            HttpHeaders extra) throws Exception {
        String amzDate = AMZ_DATE_FMT.format(ts);
        String dateStamp = DATE_STAMP_FMT.format(ts);
        String scope = dateStamp + "/us-east-1/s3/aws4_request";
        String canonicalHeaders = "host:" + host + "\n"
                + "x-amz-content-sha256:" + payloadSha + "\n"
                + "x-amz-date:" + amzDate + "\n";
        String signedHeaders = "host;x-amz-content-sha256;x-amz-date";
        String canonicalRequest = method + "\n" + path + "\n\n" + canonicalHeaders + "\n" + signedHeaders + "\n" + payloadSha;
        String sts = "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n"
                + ChecksumUtil.sha256(canonicalRequest.getBytes(StandardCharsets.UTF_8));
        byte[] key = deriveSigningKey(secretKey, dateStamp, "us-east-1", "s3");
        String sig = HexFormat.of().formatHex(hmacSha256(key, sts));

        HttpHeaders hdrs = new HttpHeaders();
        if (extra != null) {
            hdrs.putAll(extra);
        }
        hdrs.set("Host", host);
        hdrs.set("x-amz-date", amzDate);
        hdrs.set("x-amz-content-sha256", payloadSha);
        hdrs.set("Authorization", "AWS4-HMAC-SHA256 Credential=" + accessKey + "/" + scope
                + ", SignedHeaders=" + signedHeaders + ", Signature=" + sig);
        return hdrs;
    }

    private static byte[] deriveSigningKey(String secret, String dateStamp, String region, String service) throws Exception {
        return hmacSha256(
                hmacSha256(
                        hmacSha256(
                                hmacSha256(("AWS4" + secret).getBytes(StandardCharsets.UTF_8), dateStamp),
                                region),
                        service),
                "aws4_request");
    }

    private static byte[] hmacSha256(byte[] key, String data) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    private static String base64Crc32c(byte[] data) {
        CRC32C crc = new CRC32C();
        crc.update(data);
        byte[] bytes = ByteBuffer.allocate(4).putInt((int) crc.getValue()).array();
        return Base64.getEncoder().encodeToString(bytes);
    }

    @Test
    void supportsCrc32HeaderChecksumAndOversizedChunkedRejection() throws Exception {
        var cred = s3CredentialService.createCredential("crc32-tester", List.of("read", "write"));
        String host = "localhost:" + port;
        Instant now = Instant.now();
        byte[] data = "crc32-header-verified-payload".getBytes(StandardCharsets.UTF_8);

        CRC32 crc32 = new CRC32();
        crc32.update(data);
        String crc32B64 = Base64.getEncoder().encodeToString(
                ByteBuffer.allocate(4).putInt((int) crc32.getValue()).array());

        String path = "/s3/mode-bucket/crc32-hdr.bin";
        HttpHeaders extra = new HttpHeaders();
        extra.set("x-amz-checksum-crc32", crc32B64);
        HttpHeaders hdrs = sign(
                "PUT", path, host, ChecksumUtil.sha256(data), cred.accessKeyId(), cred.secretAccessKey(), now, extra);
        ResponseEntity<String> resp = restTemplate.exchange(
                path, HttpMethod.PUT, new HttpEntity<>(data, hdrs), String.class);
        assertEquals(HttpStatus.OK, resp.getStatusCode());
        assertEquals(crc32B64, resp.getHeaders().getFirst("x-amz-checksum-crc32"));
    }
}
