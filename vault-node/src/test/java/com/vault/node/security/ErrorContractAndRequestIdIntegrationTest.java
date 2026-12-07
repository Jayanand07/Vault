package com.vault.node.security;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.vault.node.TestEphemeralCredentials;
import com.vault.node.election.HeartbeatService;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.test.context.ContextConfiguration;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {
                "spring.datasource.url=jdbc:h2:mem:vault_error_contract_test;MODE=PostgreSQL;NON_KEYWORDS=KEY;DB_CLOSE_DELAY=-1",
                "spring.datasource.username=sa",
                "spring.datasource.driver-class-name=org.h2.Driver",
                "spring.flyway.enabled=false",
                "spring.jpa.hibernate.ddl-auto=create-drop",
                "spring.task.scheduling.enabled=false",
                "vault.node.id=11111111-1111-1111-1111-111111111111",
                "vault.node.address=127.0.0.1:8081",
                "vault.node.data-dir=${java.io.tmpdir}/vault-err-contract-data",
                "vault.security.api-keys=err-contract-admin-key-0123456789",
                "vault.s3.legacy-api-key-auth=true"
        }
)
@ContextConfiguration(initializers = TestEphemeralCredentials.class)
class ErrorContractAndRequestIdIntegrationTest {

    private static final String API_KEY = "err-contract-admin-key-0123456789";

    @Autowired
    private TestRestTemplate restTemplate;

    @MockBean
    private HeartbeatService heartbeatService;

    @Test
    @SuppressWarnings("unchecked")
    void nativeApiReturnsJsonErrorContractAndEchoesRequestId() {
        HttpHeaders headers = new HttpHeaders();
        headers.set("X-API-Key", API_KEY);
        headers.set("X-Request-Id", "req-native-404");

        ResponseEntity<Map> resp = restTemplate.exchange(
                "/api/v1/objects?key=does/not/exist.txt",
                HttpMethod.GET,
                new HttpEntity<>(headers),
                Map.class);

        assertEquals(HttpStatus.NOT_FOUND, resp.getStatusCode());
        assertEquals("req-native-404", resp.getHeaders().getFirst("X-Request-Id"));
        assertTrue(MediaType.APPLICATION_JSON.isCompatibleWith(resp.getHeaders().getContentType()));
        assertEquals("NOT_FOUND", resp.getBody().get("code"));
        assertNotNull(resp.getBody().get("message"));
        assertEquals("req-native-404", resp.getBody().get("requestId"));
    }

    @Test
    void s3ApiReturnsXmlErrorContractWithRequestId() {
        HttpHeaders headers = new HttpHeaders();
        headers.set("X-API-Key", API_KEY);
        headers.set("X-Request-Id", "req-s3-404");

        ResponseEntity<String> resp = restTemplate.exchange(
                "/s3/my-bucket/missing-key.txt",
                HttpMethod.GET,
                new HttpEntity<>(headers),
                String.class);

        assertEquals(HttpStatus.NOT_FOUND, resp.getStatusCode());
        assertEquals("req-s3-404", resp.getHeaders().getFirst("X-Request-Id"));
        assertEquals("req-s3-404", resp.getHeaders().getFirst("x-amz-request-id"));
        assertTrue(MediaType.APPLICATION_XML.isCompatibleWith(resp.getHeaders().getContentType()));
        String body = resp.getBody();
        assertNotNull(body);
        assertTrue(body.contains("<Error>"), body);
        assertTrue(body.contains("<Code>NoSuchKey</Code>"), body);
        assertTrue(body.contains("<RequestId>req-s3-404</RequestId>"), body);
        assertTrue(body.contains("<Resource>/s3/my-bucket/missing-key.txt</Resource>"), body);
    }

    @Test
    @SuppressWarnings("unchecked")
    void filterAuthErrorsMatchNativeJsonAndS3XmlContractsAndPopulateLogMdc() {
        Logger logger = (Logger) LoggerFactory.getLogger(ApiKeyFilter.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            HttpHeaders badNative = new HttpHeaders();
            badNative.set("X-API-Key", "wrong-key");
            badNative.set("X-Request-Id", "req-auth-native");

            ResponseEntity<Map> nativeUnauth = restTemplate.exchange(
                    "/api/v1/cluster/status",
                    HttpMethod.GET,
                    new HttpEntity<>(badNative),
                    Map.class);
            assertEquals(HttpStatus.UNAUTHORIZED, nativeUnauth.getStatusCode());
            assertEquals("req-auth-native", nativeUnauth.getHeaders().getFirst("X-Request-Id"));
            assertEquals("UNAUTHORIZED", nativeUnauth.getBody().get("code"));
            assertEquals("req-auth-native", nativeUnauth.getBody().get("requestId"));

            HttpHeaders badS3 = new HttpHeaders();
            badS3.set("X-API-Key", "wrong-key");
            badS3.set("X-Request-Id", "req-auth-s3");

            ResponseEntity<String> s3Unauth = restTemplate.exchange(
                    "/s3/bucket/object.bin",
                    HttpMethod.GET,
                    new HttpEntity<>(badS3),
                    String.class);
            assertEquals(HttpStatus.UNAUTHORIZED, s3Unauth.getStatusCode());
            assertEquals("req-auth-s3", s3Unauth.getHeaders().getFirst("X-Request-Id"));
            assertTrue(s3Unauth.getBody().contains("<Code>InvalidAccessKeyId</Code>"), s3Unauth.getBody());
            assertTrue(s3Unauth.getBody().contains("<RequestId>req-auth-s3</RequestId>"), s3Unauth.getBody());

            List<String> loggedReqIds = appender.list.stream()
                    .map(e -> e.getMDCPropertyMap().get("requestId"))
                    .toList();
            assertTrue(loggedReqIds.contains("req-auth-native"),
                    "MDC requestId must be populated for structured logs: " + loggedReqIds);
            assertTrue(loggedReqIds.contains("req-auth-s3"),
                    "MDC requestId must be populated for S3 logs: " + loggedReqIds);
        } finally {
            logger.detachAppender(appender);
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void generatesXRequestIdAutomaticallyOnSuccessWhenAbsent() {
        HttpHeaders headers = new HttpHeaders();
        headers.set("X-API-Key", API_KEY);

        ResponseEntity<Map> okResp = restTemplate.exchange(
                "/api/v1/cluster/status",
                HttpMethod.GET,
                new HttpEntity<>(headers),
                Map.class);
        assertEquals(HttpStatus.OK, okResp.getStatusCode());
        String reqId = okResp.getHeaders().getFirst("X-Request-Id");
        assertNotNull(reqId);
        assertFalse(reqId.isBlank());
    }
}
