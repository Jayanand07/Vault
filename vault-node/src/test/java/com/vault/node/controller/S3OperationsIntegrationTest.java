package com.vault.node.controller;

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
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {
                "spring.datasource.url=jdbc:h2:mem:vault_s3_ops_test;MODE=PostgreSQL;NON_KEYWORDS=KEY;DB_CLOSE_DELAY=-1",
                "spring.datasource.username=sa",
                "spring.datasource.driver-class-name=org.h2.Driver",
                "spring.flyway.enabled=false",
                "spring.jpa.hibernate.ddl-auto=create-drop",
                "spring.task.scheduling.enabled=false",
                "vault.node.id=11111111-1111-1111-1111-111111111111",
                "vault.node.address=127.0.0.1:8081",
                "vault.node.data-dir=${java.io.tmpdir}/vault-s3-ops-test-data",
                "vault.security.api-keys=s3-ops-admin-key-0123456789abcdef"
        }
)
@ContextConfiguration(initializers = TestEphemeralCredentials.class)
class S3OperationsIntegrationTest {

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
        ConcurrentHashMap<String, byte[]> store = new ConcurrentHashMap<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/internal/replicate", ex -> {
            byte[] body = ex.getRequestBody().readAllBytes();
            if ("DELETE".equals(ex.getRequestMethod())) {
                ex.sendResponseHeaders(200, -1);
                ex.close();
                return;
            }
            String objectId = ex.getRequestHeaders().getFirst("X-Vault-Object-Id");
            long version = Long.parseLong(ex.getRequestHeaders().getFirst("X-Vault-Version"));
            store.put(objectId + ":v" + version, body);
            Replica rep = new Replica();
            rep.setObjectId(objectId);
            rep.setVersion(version);
            rep.setNodeId(peerId);
            rep.setChecksumSha256(ex.getRequestHeaders().getFirst("X-Vault-Checksum"));
            replicaRepository.saveAndFlush(rep);
            ex.sendResponseHeaders(200, -1);
            ex.close();
        });
        server.createContext("/internal/objects", ex -> {
            String query = ex.getRequestURI().getQuery();
            String key = null;
            String ver = null;
            if (query != null) {
                for (String p : query.split("&")) {
                    int eq = p.indexOf('=');
                    if (eq > 0) {
                        String k = p.substring(0, eq);
                        String v = java.net.URLDecoder.decode(p.substring(eq + 1), StandardCharsets.UTF_8);
                        if ("key".equals(k)) key = v;
                        if ("version".equals(k)) ver = v;
                    }
                }
            }
            byte[] data = store.getOrDefault(key + ":v" + ver, new byte[0]);
            ex.sendResponseHeaders(200, data.length);
            try (var os = ex.getResponseBody()) {
                os.write(data);
            }
        });
        server.createContext("/internal/tombstone", ex -> {
            ex.getRequestBody().readAllBytes();
            ex.sendResponseHeaders(200, -1);
            ex.close();
        });
        server.start();
        return server;
    }

    @Test
    void supportsPutRangeGetHeadCopyDeleteListV2WithDelimiterPaginationAndBuckets() throws Exception {
        var cred = s3CredentialService.createCredential("s3-ops", List.of("read", "write"));
        String host = "localhost:" + port;
        Instant now = Instant.now();

        // 1. Unknown bucket -> HEAD 404; create bucket -> 200 & ListBuckets lists it
        ResponseEntity<Void> missingBucketHead = restTemplate.exchange(
                "/s3/missing-bucket",
                HttpMethod.HEAD,
                new HttpEntity<>(sign("HEAD", "/s3/missing-bucket", "", host, EMPTY_SHA256,
                        cred.accessKeyId(), cred.secretAccessKey(), now, null)),
                Void.class);
        assertEquals(HttpStatus.NOT_FOUND, missingBucketHead.getStatusCode());

        ResponseEntity<String> createBucketResp = restTemplate.exchange(
                "/s3/ops-bucket",
                HttpMethod.PUT,
                new HttpEntity<>(sign("PUT", "/s3/ops-bucket", "", host, EMPTY_SHA256,
                        cred.accessKeyId(), cred.secretAccessKey(), now, null)),
                String.class);
        assertEquals(HttpStatus.OK, createBucketResp.getStatusCode());

        ResponseEntity<Void> headBucketResp = restTemplate.exchange(
                "/s3/ops-bucket",
                HttpMethod.HEAD,
                new HttpEntity<>(sign("HEAD", "/s3/ops-bucket", "", host, EMPTY_SHA256,
                        cred.accessKeyId(), cred.secretAccessKey(), now, null)),
                Void.class);
        assertEquals(HttpStatus.OK, headBucketResp.getStatusCode());

        ResponseEntity<String> listBucketsResp = restTemplate.exchange(
                "/s3",
                HttpMethod.GET,
                new HttpEntity<>(sign("GET", "/s3", "", host, EMPTY_SHA256,
                        cred.accessKeyId(), cred.secretAccessKey(), now, null)),
                String.class);
        assertEquals(HttpStatus.OK, listBucketsResp.getStatusCode());
        assertTrue(listBucketsResp.getBody().contains("<Name>ops-bucket</Name>"), listBucketsResp.getBody());

        // 2. PutObject & HeadObject & Range GET (206 + Content-Range + 416 InvalidRange)
        byte[] alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ".getBytes(StandardCharsets.US_ASCII);
        String alphaMd5 = HexFormat.of().formatHex(MessageDigest.getInstance("MD5").digest(alpha));
        String alphaPath = "/s3/ops-bucket/data/alpha.txt";
        HttpHeaders putHdrs = sign("PUT", alphaPath, "", host, ChecksumUtil.sha256(alpha),
                cred.accessKeyId(), cred.secretAccessKey(), now, "text/plain");
        ResponseEntity<String> putResp = restTemplate.exchange(
                alphaPath, HttpMethod.PUT, new HttpEntity<>(alpha, putHdrs), String.class);
        assertEquals(HttpStatus.OK, putResp.getStatusCode());
        assertEquals("\"" + alphaMd5 + "\"", putResp.getHeaders().getETag());

        ResponseEntity<Void> headObj = restTemplate.exchange(
                alphaPath,
                HttpMethod.HEAD,
                new HttpEntity<>(sign("HEAD", alphaPath, "", host, EMPTY_SHA256,
                        cred.accessKeyId(), cred.secretAccessKey(), now, null)),
                Void.class);
        assertEquals(HttpStatus.OK, headObj.getStatusCode());
        assertEquals(26L, headObj.getHeaders().getContentLength());
        assertEquals("\"" + alphaMd5 + "\"", headObj.getHeaders().getETag());
        assertEquals("bytes", headObj.getHeaders().getFirst("Accept-Ranges"));

        // Byte range 0-4 -> "ABCDE" (206)
        HttpHeaders rangeHdr = sign("GET", alphaPath, "", host, EMPTY_SHA256,
                cred.accessKeyId(), cred.secretAccessKey(), now, null);
        rangeHdr.set("Range", "bytes=0-4");
        ResponseEntity<String> rangeResp = restTemplate.exchange(
                alphaPath, HttpMethod.GET, new HttpEntity<>(rangeHdr), String.class);
        assertEquals(HttpStatus.PARTIAL_CONTENT, rangeResp.getStatusCode());
        assertEquals("bytes 0-4/26", rangeResp.getHeaders().getFirst("Content-Range"));
        assertEquals("ABCDE", rangeResp.getBody());

        // Suffix range -3 -> "XYZ" (206)
        HttpHeaders suffixHdr = sign("GET", alphaPath, "", host, EMPTY_SHA256,
                cred.accessKeyId(), cred.secretAccessKey(), now, null);
        suffixHdr.set("Range", "bytes=-3");
        ResponseEntity<String> suffixResp = restTemplate.exchange(
                alphaPath, HttpMethod.GET, new HttpEntity<>(suffixHdr), String.class);
        assertEquals(HttpStatus.PARTIAL_CONTENT, suffixResp.getStatusCode());
        assertEquals("bytes 23-25/26", suffixResp.getHeaders().getFirst("Content-Range"));
        assertEquals("XYZ", suffixResp.getBody());

        // Unsatisfiable range -> 416 InvalidRange
        HttpHeaders badRangeHdr = sign("GET", alphaPath, "", host, EMPTY_SHA256,
                cred.accessKeyId(), cred.secretAccessKey(), now, null);
        badRangeHdr.set("Range", "bytes=100-200");
        ResponseEntity<String> badRangeResp = restTemplate.exchange(
                alphaPath, HttpMethod.GET, new HttpEntity<>(badRangeHdr), String.class);
        assertEquals(HttpStatus.REQUESTED_RANGE_NOT_SATISFIABLE, badRangeResp.getStatusCode());
        assertTrue(badRangeResp.getBody().contains("<Code>InvalidRange</Code>"), badRangeResp.getBody());

        // 3. CopyObject -> XML CopyObjectResult + readable copied object
        String copyPath = "/s3/ops-bucket/data/alpha-copy.txt";
        HttpHeaders copyHdr = sign("PUT", copyPath, "", host, EMPTY_SHA256,
                cred.accessKeyId(), cred.secretAccessKey(), now, null,
                Map.of("x-amz-copy-source", "/ops-bucket/data/alpha.txt"));
        ResponseEntity<String> copyResp = restTemplate.exchange(
                copyPath, HttpMethod.PUT, new HttpEntity<>(copyHdr), String.class);
        assertEquals(HttpStatus.OK, copyResp.getStatusCode(), "CopyObject failed: " + copyResp.getBody());
        assertTrue(copyResp.getBody().contains("<CopyObjectResult"), copyResp.getBody());
        assertTrue(copyResp.getBody().contains(alphaMd5), copyResp.getBody());

        ResponseEntity<String> copiedGet = restTemplate.exchange(
                copyPath,
                HttpMethod.GET,
                new HttpEntity<>(sign("GET", copyPath, "", host, EMPTY_SHA256,
                        cred.accessKeyId(), cred.secretAccessKey(), now, null)),
                String.class);
        assertEquals(HttpStatus.OK, copiedGet.getStatusCode());
        assertEquals("ABCDEFGHIJKLMNOPQRSTUVWXYZ", copiedGet.getBody());

        // 4. Populate more keys for ListObjectsV2 (prefix, delimiter, max-keys, continuation-token)
        for (String extraKey : List.of("a.txt", "b.txt", "dir1/sub1.txt", "dir1/sub2.txt", "dir2/x.txt")) {
            byte[] b = extraKey.getBytes(StandardCharsets.UTF_8);
            String p = "/s3/ops-bucket/" + extraKey;
            ResponseEntity<String> r = restTemplate.exchange(
                    p, HttpMethod.PUT,
                    new HttpEntity<>(b, sign("PUT", p, "", host, ChecksumUtil.sha256(b),
                            cred.accessKeyId(), cred.secretAccessKey(), now, "text/plain")),
                    String.class);
            assertEquals(HttpStatus.OK, r.getStatusCode());
        }

        // Delimiter=/ on root of ops-bucket -> top-level files a.txt, b.txt + CommonPrefixes data/, dir1/, dir2/
        // Paginate with max-keys=2!
        List<String> allEntries = new ArrayList<>();
        String token = null;
        int pages = 0;
        do {
            String query = token == null
                    ? "delimiter=%2F&list-type=2&max-keys=2"
                    : "continuation-token=" + urlEncode(token) + "&delimiter=%2F&list-type=2&max-keys=2";
            HttpHeaders listHdr = sign("GET", "/s3/ops-bucket", query, host, EMPTY_SHA256,
                    cred.accessKeyId(), cred.secretAccessKey(), now, null);
            ResponseEntity<String> listResp = restTemplate.exchange(
                    URI.create("http://localhost:" + port + "/s3/ops-bucket?" + query),
                    HttpMethod.GET, new HttpEntity<>(listHdr), String.class);
            assertEquals(HttpStatus.OK, listResp.getStatusCode(), listResp.getBody());
            String xml = listResp.getBody();
            assertNotNull(xml);
            allEntries.addAll(extractTags(xml, "Key"));
            allEntries.addAll(extractTags(xml, "Prefix"));
            boolean truncated = xml.contains("<IsTruncated>true</IsTruncated>");
            token = truncated ? extractFirstTag(xml, "NextContinuationToken") : null;
            pages++;
        } while (token != null && pages < 10);

        assertTrue(pages >= 3, "Expected multi-page ListObjectsV2 with max-keys=2, got pages=" + pages);
        assertTrue(allEntries.contains("a.txt"), "Missing a.txt in " + allEntries);
        assertTrue(allEntries.contains("b.txt"), "Missing b.txt in " + allEntries);
        assertTrue(allEntries.contains("data/"), "Missing CommonPrefix data/ in " + allEntries);
        assertTrue(allEntries.contains("dir1/"), "Missing CommonPrefix dir1/ in " + allEntries);
        assertTrue(allEntries.contains("dir2/"), "Missing CommonPrefix dir2/ in " + allEntries);
        assertFalse(allEntries.contains("dir1/sub1.txt"), "Delimiter should collapse dir1/sub1.txt into dir1/");

        // 5. DeleteObject & BucketNotEmpty check
        ResponseEntity<String> nonEmptyDel = restTemplate.exchange(
                "/s3/ops-bucket",
                HttpMethod.DELETE,
                new HttpEntity<>(sign("DELETE", "/s3/ops-bucket", "", host, EMPTY_SHA256,
                        cred.accessKeyId(), cred.secretAccessKey(), now, null)),
                String.class);
        assertEquals(HttpStatus.CONFLICT, nonEmptyDel.getStatusCode());
        assertTrue(nonEmptyDel.getBody().contains("<Code>BucketNotEmpty</Code>"), nonEmptyDel.getBody());

        ResponseEntity<Void> delObj = restTemplate.exchange(
                alphaPath,
                HttpMethod.DELETE,
                new HttpEntity<>(sign("DELETE", alphaPath, "", host, EMPTY_SHA256,
                        cred.accessKeyId(), cred.secretAccessKey(), now, null)),
                Void.class);
        assertEquals(HttpStatus.NO_CONTENT, delObj.getStatusCode());

        ResponseEntity<Void> headDeleted = restTemplate.exchange(
                alphaPath,
                HttpMethod.HEAD,
                new HttpEntity<>(sign("HEAD", alphaPath, "", host, EMPTY_SHA256,
                        cred.accessKeyId(), cred.secretAccessKey(), now, null)),
                Void.class);
        assertEquals(HttpStatus.NOT_FOUND, headDeleted.getStatusCode());
    }

    private static List<String> extractTags(String xml, String tag) {
        Matcher m = Pattern.compile("<" + tag + ">([^<]+)</" + tag + ">").matcher(xml);
        List<String> res = new ArrayList<>();
        while (m.find()) {
            // Skip top-level <Prefix> in ListBucketResult if empty or matching container
            res.add(m.group(1));
        }
        return res;
    }

    private static String extractFirstTag(String xml, String tag) {
        Matcher m = Pattern.compile("<" + tag + ">([^<]+)</" + tag + ">").matcher(xml);
        return m.find() ? m.group(1) : null;
    }

    private static HttpHeaders sign(
            String method, String path, String query, String host, String payloadSha,
            String accessKey, String secretKey, Instant ts, String contentType) throws Exception {
        return sign(method, path, query, host, payloadSha, accessKey, secretKey, ts, contentType, null);
    }

    private static HttpHeaders sign(
            String method, String path, String query, String host, String payloadSha,
            String accessKey, String secretKey, Instant ts, String contentType,
            java.util.Map<String, String> extraHeaders) throws Exception {
        String amzDate = AMZ_DATE_FMT.format(ts);
        String dateStamp = DATE_STAMP_FMT.format(ts);
        String scope = dateStamp + "/us-east-1/s3/aws4_request";
        String canonicalHeaders = "host:" + host + "\n"
                + "x-amz-content-sha256:" + payloadSha + "\n"
                + "x-amz-date:" + amzDate + "\n";
        String signedHeaders = "host;x-amz-content-sha256;x-amz-date";
        String canonicalQuery = canonicalizeSortedQuery(query);
        String canonicalReq = method + "\n" + path + "\n" + canonicalQuery + "\n"
                + canonicalHeaders + "\n" + signedHeaders + "\n" + payloadSha;
        String sts = "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n"
                + ChecksumUtil.sha256(canonicalReq.getBytes(StandardCharsets.UTF_8));
        byte[] key = deriveSigningKey(secretKey, dateStamp, "us-east-1", "s3");
        String sig = HexFormat.of().formatHex(hmacSha256(key, sts));

        HttpHeaders h = new HttpHeaders();
        h.set("Host", host);
        h.set("x-amz-date", amzDate);
        h.set("x-amz-content-sha256", payloadSha);
        if (contentType != null) {
            h.set("Content-Type", contentType);
        }
        if (extraHeaders != null) {
            extraHeaders.forEach(h::set);
        }
        h.set("Authorization", "AWS4-HMAC-SHA256 Credential=" + accessKey + "/" + scope
                + ", SignedHeaders=" + signedHeaders + ", Signature=" + sig);
        return h;
    }

    private static String canonicalizeSortedQuery(String query) {
        if (query == null || query.isEmpty()) return "";
        List<String> parts = new ArrayList<>();
        for (String p : query.split("&")) {
            parts.add(p.contains("=") ? p : p + "=");
        }
        parts.sort(String::compareTo);
        return String.join("&", parts);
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

    private static String urlEncode(String v) {
        return java.net.URLEncoder.encode(v, StandardCharsets.UTF_8)
                .replace("+", "%20")
                .replace("*", "%2A")
                .replace("%7E", "~");
    }
}
