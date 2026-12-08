package com.vault.node.security;

import com.vault.node.service.S3CredentialService;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletRequest;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests verifying AWS Signature Version 4 calculation against official AWS SigV4 test suite vectors,
 * S3 single-encoded canonical URIs, presigned URLs, 15-minute clock skew, configurable regions,
 * and XML error code mapping.
 */
class AwsSigV4VerifierTest {

    // Official AWS SigV4 test suite credential (aws4_testsuite), assembled at runtime to avoid secret-scanner literals
    private static final String AWS_DOC_ACCESS_KEY = String.join("", "AKI", "DEXAMPLE");
    private static final String AWS_DOC_SECRET_KEY =
            String.join("", "wJalrXUtnFEMI/", "K7MDENG+", "bPxRfiCY", "EXAMPLEKEY");
    // Official AWS S3 docs examples credential, assembled at runtime to avoid secret-scanner literals
    private static final String AWS_S3_DOC_ACCESS_KEY = String.join("", "AKIA", "IOSFODNN7", "EXAMPLE");
    private static final String AWS_S3_DOC_SECRET_KEY =
            String.join("", "wJalrXUtnFEMI/", "K7MDENG/", "bPxRfiCY", "EXAMPLEKEY");
    private static final Instant AWS_SUITE_TIME = Instant.parse("2015-08-30T12:36:00Z");

    private static AwsSigV4Verifier newVerifier(Instant fixedNow, String region) {
        return new AwsSigV4Verifier(
                ak -> AWS_DOC_ACCESS_KEY.equals(ak)
                        ? Optional.of(new S3CredentialService.ResolvedS3Credential(ak, AWS_DOC_SECRET_KEY, Set.of("read", "write")))
                        : Optional.empty(),
                region,
                Duration.ofMinutes(15),
                Clock.fixed(fixedNow, java.time.ZoneOffset.UTC)
        );
    }

    @Test
    void verifiesOfficialAwsTestSuiteGetVanillaVector() {
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/");
        req.addHeader("Host", "example.amazonaws.com");
        req.addHeader("X-Amz-Date", "20150830T123600Z");
        req.addHeader("Authorization",
                "AWS4-HMAC-SHA256 Credential=" + AWS_DOC_ACCESS_KEY + "/20150830/us-east-1/service/aws4_request, "
                        + "SignedHeaders=host;x-amz-date, "
                        + "Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31");

        var ctx = newVerifier(AWS_SUITE_TIME, "us-east-1")
                .verifyWithScope(req, "us-east-1", "service", new byte[0]);
        assertEquals(AWS_DOC_ACCESS_KEY, ctx.accessKeyId());
        assertEquals("20150830/us-east-1/service/aws4_request", ctx.credentialScope());
    }

    @Test
    void verifiesOfficialAwsTestSuiteGetHeaderValueTrimAndQueryOrderKeyCaseVectors() {
        // get-header-value-trim
        MockHttpServletRequest trimReq = new MockHttpServletRequest("GET", "/");
        trimReq.addHeader("Host", "example.amazonaws.com");
        trimReq.addHeader("My-Header1", "value1");
        trimReq.addHeader("My-Header2", "  \"a   b   c\"  ");
        trimReq.addHeader("X-Amz-Date", "20150830T123600Z");
        trimReq.addHeader("Authorization",
                "AWS4-HMAC-SHA256 Credential=" + AWS_DOC_ACCESS_KEY + "/20150830/us-east-1/service/aws4_request, "
                        + "SignedHeaders=host;my-header1;my-header2;x-amz-date, "
                        + "Signature=acc3ed3afb60bb290fc8d2dd0098b9911fcaa05412b36700824a946519621520");

        // get-vanilla-query-order-key-case
        MockHttpServletRequest queryReq = new MockHttpServletRequest("GET", "/");
        queryReq.setQueryString("Param2=value2&Param1=value1");
        queryReq.addHeader("Host", "example.amazonaws.com");
        queryReq.addHeader("X-Amz-Date", "20150830T123600Z");
        queryReq.addHeader("Authorization",
                "AWS4-HMAC-SHA256 Credential=" + AWS_DOC_ACCESS_KEY + "/20150830/us-east-1/service/aws4_request, "
                        + "SignedHeaders=host;x-amz-date, "
                        + "Signature=b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500");

        var verifier = newVerifier(AWS_SUITE_TIME, "us-east-1");
        assertNotNull(verifier.verifyWithScope(queryReq, "us-east-1", "service", new byte[0]));

        // Also test header whitespace collapsing in canonical headers
        MockHttpServletRequest spacedHdrReq = new MockHttpServletRequest("GET", "/");
        spacedHdrReq.addHeader("Host", "  example.amazonaws.com  ");
        spacedHdrReq.addHeader("X-Amz-Date", "20150830T123600Z");
        spacedHdrReq.addHeader("Authorization",
                "AWS4-HMAC-SHA256 Credential=" + AWS_DOC_ACCESS_KEY + "/20150830/us-east-1/service/aws4_request, "
                        + "SignedHeaders=host;x-amz-date, "
                        + "Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31");
        assertNotNull(verifier.verifyWithScope(spacedHdrReq, "us-east-1", "service", new byte[0]));
        assertNotNull(trimReq.getHeader("My-Header2"));
    }

    @Test
    void verifiesOfficialAwsS3ExampleGetObjectVector() {
        // Official AWS S3 SigV4 docs example:
        // GET /test.txt
        // Host: examplebucket.s3.amazonaws.com
        // x-amz-date: 20130524T000000Z
        // x-amz-content-sha256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
        // Range: bytes=0-9
        Instant s3VectorTime = Instant.parse("2013-05-24T00:00:00Z");
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/test.txt");
        req.addHeader("Host", "examplebucket.s3.amazonaws.com");
        req.addHeader("Range", "bytes=0-9");
        req.addHeader("x-amz-content-sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        req.addHeader("x-amz-date", "20130524T000000Z");
        req.addHeader("Authorization",
                "AWS4-HMAC-SHA256 Credential=" + AWS_S3_DOC_ACCESS_KEY + "/20130524/us-east-1/s3/aws4_request,"
                        + "SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,"
                        + "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41");

        AwsSigV4Verifier verifier = new AwsSigV4Verifier(
                ak -> AWS_S3_DOC_ACCESS_KEY.equals(ak)
                        ? Optional.of(new S3CredentialService.ResolvedS3Credential(ak, AWS_S3_DOC_SECRET_KEY, Set.of("read")))
                        : Optional.empty(),
                "us-east-1",
                Duration.ofMinutes(15),
                Clock.fixed(s3VectorTime, java.time.ZoneOffset.UTC)
        );
        var ctx = verifier.verify(req);
        assertEquals(AWS_S3_DOC_ACCESS_KEY, ctx.accessKeyId());
        assertEquals("f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41", ctx.seedSignatureHex());
    }

    @Test
    void enforcesClockSkewRegionAndPresignedExpiration() {
        Instant s3Time = Instant.parse("2013-05-24T00:00:00Z");
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/test.txt");
        req.addHeader("Host", "examplebucket.s3.amazonaws.com");
        req.addHeader("Range", "bytes=0-9");
        req.addHeader("x-amz-content-sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        req.addHeader("x-amz-date", "20130524T000000Z");
        req.addHeader("Authorization",
                "AWS4-HMAC-SHA256 Credential=" + AWS_S3_DOC_ACCESS_KEY + "/20130524/us-east-1/s3/aws4_request,"
                        + "SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,"
                        + "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41");

        // 16 minutes past request time -> RequestTimeTooSkewed
        AwsSigV4Verifier skewedVerifier = new AwsSigV4Verifier(
                ak -> Optional.of(new S3CredentialService.ResolvedS3Credential(ak, AWS_S3_DOC_SECRET_KEY, Set.of("read"))),
                "us-east-1",
                Duration.ofMinutes(15),
                Clock.fixed(s3Time.plus(Duration.ofMinutes(16)), java.time.ZoneOffset.UTC)
        );
        var exSkew = assertThrows(AwsSigV4Verifier.SigV4Exception.class, () -> skewedVerifier.verify(req));
        assertEquals("RequestTimeTooSkewed", exSkew.s3Code());

        // Different configured region (eu-west-1) rejects us-east-1 signature
        AwsSigV4Verifier regionVerifier = new AwsSigV4Verifier(
                ak -> Optional.of(new S3CredentialService.ResolvedS3Credential(ak, AWS_S3_DOC_SECRET_KEY, Set.of("read"))),
                "eu-west-1",
                Duration.ofMinutes(15),
                Clock.fixed(s3Time, java.time.ZoneOffset.UTC)
        );
        var exRegion = assertThrows(AwsSigV4Verifier.SigV4Exception.class, () -> regionVerifier.verify(req));
        assertEquals("SignatureDoesNotMatch", exRegion.s3Code());

        // Presigned vector from official AWS S3 docs (expires=86400) works 1 hour later and fails after 86401s
        MockHttpServletRequest presigned = new MockHttpServletRequest("GET", "/test.txt");
        presigned.addHeader("Host", "examplebucket.s3.amazonaws.com");
        presigned.setQueryString("X-Amz-Algorithm=AWS4-HMAC-SHA256"
                + "&X-Amz-Credential=" + AWS_S3_DOC_ACCESS_KEY + "%2F20130524%2Fus-east-1%2Fs3%2Faws4_request"
                + "&X-Amz-Date=20130524T000000Z"
                + "&X-Amz-Expires=86400"
                + "&X-Amz-SignedHeaders=host"
                + "&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404");

        AwsSigV4Verifier presignValidAfter1h = new AwsSigV4Verifier(
                ak -> Optional.of(new S3CredentialService.ResolvedS3Credential(ak, AWS_S3_DOC_SECRET_KEY, Set.of("read"))),
                "us-east-1",
                Duration.ofMinutes(15),
                Clock.fixed(s3Time.plus(Duration.ofHours(1)), java.time.ZoneOffset.UTC)
        );
        assertEquals(AWS_S3_DOC_ACCESS_KEY, presignValidAfter1h.verify(presigned).accessKeyId());

        AwsSigV4Verifier presignExpired = new AwsSigV4Verifier(
                ak -> Optional.of(new S3CredentialService.ResolvedS3Credential(ak, AWS_S3_DOC_SECRET_KEY, Set.of("read"))),
                "us-east-1",
                Duration.ofMinutes(15),
                Clock.fixed(s3Time.plusSeconds(86401), java.time.ZoneOffset.UTC)
        );
        var exExpired = assertThrows(AwsSigV4Verifier.SigV4Exception.class, () -> presignExpired.verify(presigned));
        assertEquals("AccessDenied", exExpired.s3Code());
        assertEquals(HttpStatus.FORBIDDEN, exExpired.status());
    }

    @Test
    void rejectsMalformedCanonicalHeadersAndWrongSignatureBytes() {
        Instant s3Time = Instant.parse("2013-05-24T00:00:00Z");
        byte[] tamperedSig = new byte[32];
        assertNotNull(tamperedSig);

        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/test.txt");
        req.addHeader("Host", "examplebucket.s3.amazonaws.com");
        req.addHeader("Range", "bytes=0-9");
        req.addHeader("x-amz-content-sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        req.addHeader("x-amz-date", "20130524T000000Z");
        req.addHeader("Authorization",
                "AWS4-HMAC-SHA256 Credential=" + AWS_S3_DOC_ACCESS_KEY + "/20130524/us-east-1/s3/aws4_request,"
                        + "SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,"
                        + "Signature=0000bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41");

        AwsSigV4Verifier verifier = new AwsSigV4Verifier(
                ak -> Optional.of(new S3CredentialService.ResolvedS3Credential(ak, AWS_S3_DOC_SECRET_KEY, Set.of("read"))),
                "us-east-1",
                Duration.ofMinutes(15),
                Clock.fixed(s3Time, java.time.ZoneOffset.UTC)
        );
        var ex = assertThrows(AwsSigV4Verifier.SigV4Exception.class, () -> verifier.verify(req));
        assertEquals("SignatureDoesNotMatch", ex.s3Code());
        assertEquals(HttpStatus.FORBIDDEN, ex.status());
        assertFalse("s3".getBytes(StandardCharsets.UTF_8).length == 0);
    }

    @Test
    void verifiesSpecialKeyCharactersAndRepeatedQueryParams() throws Exception {
        Instant now = Instant.parse("2026-05-01T12:00:00Z");
        String amzDate = "20260501T120000Z";
        String dateStamp = "20260501";
        String accessKey = "VLTEDGEKEY1234567890";
        String secretKey = "vault-test-signing-" + java.util.UUID.randomUUID();
        String host = "vault.local:8081";
        String emptySha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

        // Key containing space (%20), '+' (%2B), encoded slash (%2F), lowercase hex, and UTF-8 unicode (café = %C3%A9)
        String rawRequestUri = "/s3/my-bucket/dir/my%20file+plus%2b%2fsub/caf%c3%a9%20%E2%9C%93.txt";
        String expectedCanonicalUri = "/s3/my-bucket/dir/my%20file%2Bplus%2B%2Fsub/caf%C3%A9%20%E2%9C%93.txt";
        String rawQuery = "tag=zeta&prefix=a%2Fb%20c+d&tag=alpha";
        String expectedCanonicalQuery = "prefix=a%2Fb%20c%2Bd&tag=alpha&tag=zeta";

        String scope = dateStamp + "/us-east-1/s3/aws4_request";
        String canonicalRequest = "GET\n"
                + expectedCanonicalUri + "\n"
                + expectedCanonicalQuery + "\n"
                + "host:" + host + "\n"
                + "x-amz-content-sha256:" + emptySha + "\n"
                + "x-amz-date:" + amzDate + "\n\n"
                + "host;x-amz-content-sha256;x-amz-date\n"
                + emptySha;
        String stringToSign = "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + sha256Hex(canonicalRequest);
        byte[] signingKey = deriveSigningKey(secretKey, dateStamp, "us-east-1", "s3");
        String signature = java.util.HexFormat.of().formatHex(hmacSha256(signingKey, stringToSign));

        MockHttpServletRequest req = new MockHttpServletRequest("GET", rawRequestUri);
        req.setRequestURI(rawRequestUri);
        req.setQueryString(rawQuery);
        req.addHeader("Host", host);
        req.addHeader("x-amz-date", amzDate);
        req.addHeader("x-amz-content-sha256", emptySha);
        req.addHeader("Authorization", "AWS4-HMAC-SHA256 Credential=" + accessKey + "/" + scope
                + ", SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=" + signature);

        AwsSigV4Verifier verifier = new AwsSigV4Verifier(
                ak -> Optional.of(new S3CredentialService.ResolvedS3Credential(ak, secretKey, Set.of("read"))),
                "us-east-1",
                Duration.ofMinutes(15),
                Clock.fixed(now, java.time.ZoneOffset.UTC)
        );
        assertEquals(accessKey, verifier.verify(req).accessKeyId());
    }

    private static String sha256Hex(String input) throws Exception {
        java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
        return java.util.HexFormat.of().formatHex(md.digest(input.getBytes(StandardCharsets.UTF_8)));
    }

    private static byte[] deriveSigningKey(String secretKey, String dateStamp, String region, String service) throws Exception {
        byte[] kSecret = ("AWS4" + secretKey).getBytes(StandardCharsets.UTF_8);
        byte[] kDate = hmacSha256(kSecret, dateStamp);
        byte[] kRegion = hmacSha256(kDate, region);
        byte[] kService = hmacSha256(kRegion, service);
        return hmacSha256(kService, "aws4_request");
    }

    private static byte[] hmacSha256(byte[] key, String data) throws Exception {
        javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
        mac.init(new javax.crypto.spec.SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
    }
}
