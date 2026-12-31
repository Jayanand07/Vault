package com.vault.node.security;

import com.sun.net.httpserver.HttpServer;
import com.vault.common.model.DurabilityTier;
import com.vault.common.model.ObjectStatus;
import com.vault.node.TestEphemeralCredentials;
import com.vault.node.model.ObjectMeta;
import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.*;

class JwksJwtVerifierTest {

    private static final Base64.Encoder B64_URL = Base64.getUrlEncoder().withoutPadding();
    private HttpServer jwksServer;
    private KeyPair rsaPair;
    private KeyPair ecPair;
    private String jwksUri;

    @BeforeEach
    void setUp() throws Exception {
        KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
        rsaGen.initialize(2048);
        rsaPair = rsaGen.generateKeyPair();

        KeyPairGenerator ecGen = KeyPairGenerator.getInstance("EC");
        ecGen.initialize(new ECGenParameterSpec("secp256r1"));
        ecPair = ecGen.generateKeyPair();

        RSAPublicKey rsaPub = (RSAPublicKey) rsaPair.getPublic();
        ECPublicKey ecPub = (ECPublicKey) ecPair.getPublic();

        String jwksJson = "{\"keys\":["
                + "{\"kty\":\"RSA\",\"use\":\"sig\",\"kid\":\"rsa-1\",\"alg\":\"RS256\","
                + "\"n\":\"" + toUnsignedB64(rsaPub.getModulus()) + "\","
                + "\"e\":\"" + toUnsignedB64(rsaPub.getPublicExponent()) + "\"},"
                + "{\"kty\":\"EC\",\"use\":\"sig\",\"kid\":\"ec-1\",\"crv\":\"P-256\",\"alg\":\"ES256\","
                + "\"x\":\"" + toFixedUnsignedB64(ecPub.getW().getAffineX(), 32) + "\","
                + "\"y\":\"" + toFixedUnsignedB64(ecPub.getW().getAffineY(), 32) + "\"}"
                + "]}";

        jwksServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        jwksServer.createContext("/jwks.json", ex -> {
            byte[] bytes = jwksJson.getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().set("Content-Type", "application/json");
            ex.sendResponseHeaders(200, bytes.length);
            ex.getResponseBody().write(bytes);
            ex.close();
        });
        jwksServer.start();
        jwksUri = "http://127.0.0.1:" + jwksServer.getAddress().getPort() + "/jwks.json";
    }

    @AfterEach
    void tearDown() {
        if (jwksServer != null) {
            jwksServer.stop(0);
        }
    }

    @Test
    void rejectsInsecureHttpJwksUriByDefault() {
        assertThrows(IllegalStateException.class,
                () -> new JwksJwtVerifier(true, jwksUri, "https://auth.example", null,
                        Duration.ofSeconds(60), Duration.ofMinutes(5), false, Clock.systemUTC()));
    }

    @Test
    void verifiesRsaAndEcTokensAndRejectsTamperedExpiredAndAlgNone() throws Exception {
        Instant now = Instant.parse("2026-12-31T12:00:00Z");
        Clock fixedClock = Clock.fixed(now, ZoneOffset.UTC);
        JwksJwtVerifier verifier = new JwksJwtVerifier(
                true, jwksUri, "https://auth.example", "vault-api",
                Duration.ofSeconds(30), Duration.ofMinutes(5), true, fixedClock);

        long exp = now.plusSeconds(300).getEpochSecond();
        String tenantId = UUID.randomUUID().toString();
        String rsaClaims = "{\"iss\":\"https://auth.example\",\"aud\":\"vault-api\",\"sub\":\"user-1\","
                + "\"exp\":" + exp + ",\"role\":\"authenticated\","
                + "\"app_metadata\":{\"tenant_id\":\"" + tenantId + "\"}}";
        String rsaToken = signRsa("rsa-1", rsaClaims, rsaPair);
        JwksJwtVerifier.VerifiedJwt verifiedRsa = verifier.verify(rsaToken).orElseThrow();
        assertEquals("user-1", verifiedRsa.subject());
        assertEquals(tenantId, verifiedRsa.tenantId());
        assertEquals(Set.of("read", "write"), verifiedRsa.scopes());

        String ecClaims = "{\"iss\":\"https://auth.example\",\"aud\":[\"vault-api\",\"other\"],\"sub\":\"admin-1\","
                + "\"exp\":" + exp + ",\"vault_scopes\":[\"admin\"]}";
        String ecToken = signEc("ec-1", ecClaims, ecPair);
        JwksJwtVerifier.VerifiedJwt verifiedEc = verifier.verify(ecToken).orElseThrow();
        assertEquals("admin-1", verifiedEc.subject());
        assertTrue(verifiedEc.scopes().contains("admin"));

        // Reject expired
        String expiredClaims = "{\"iss\":\"https://auth.example\",\"aud\":\"vault-api\",\"sub\":\"user-1\","
                + "\"exp\":" + now.minusSeconds(120).getEpochSecond() + "}";
        assertTrue(verifier.verify(signRsa("rsa-1", expiredClaims, rsaPair)).isEmpty());

        // Reject wrong issuer / audience
        assertTrue(verifier.verify(signRsa("rsa-1",
                "{\"iss\":\"https://evil.example\",\"aud\":\"vault-api\",\"sub\":\"u\",\"exp\":" + exp + "}",
                rsaPair)).isEmpty());
        assertTrue(verifier.verify(signRsa("rsa-1",
                "{\"iss\":\"https://auth.example\",\"aud\":\"wrong-aud\",\"sub\":\"u\",\"exp\":" + exp + "}",
                rsaPair)).isEmpty());

        // Reject alg=none
        String noneHeader = B64_URL.encodeToString("{\"alg\":\"none\"}".getBytes(StandardCharsets.UTF_8));
        String noneBody = B64_URL.encodeToString(rsaClaims.getBytes(StandardCharsets.UTF_8));
        assertTrue(verifier.verify(noneHeader + "." + noneBody + ".").isEmpty());

        // Reject tampered payload
        String[] parts = rsaToken.split("\\.");
        assertTrue(verifier.verify(parts[0] + "." + noneBody + "A." + parts[2]).isEmpty());

        // ApiKeyFilter accepts valid Bearer JWT and enforces scopes on /api/v1/admin/*
        ApiKeyFilter filter = new ApiKeyFilter(List.of(), null, verifier);
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/v1/admin/tenants");
        req.addHeader("Authorization", "Bearer " + rsaToken);
        MockHttpServletResponse resp = new MockHttpServletResponse();
        AtomicBoolean passed = new AtomicBoolean(false);
        FilterChain chain = (r, s) -> passed.set(true);
        filter.doFilter(req, resp, chain);
        assertFalse(passed.get());
        assertEquals(403, resp.getStatus());

        MockHttpServletRequest adminReq = new MockHttpServletRequest("GET", "/api/v1/admin/tenants");
        adminReq.addHeader("Authorization", "Bearer " + ecToken);
        MockHttpServletResponse adminResp = new MockHttpServletResponse();
        filter.doFilter(adminReq, adminResp, chain);
        assertTrue(passed.get());
        assertEquals("jwt:admin-1", adminReq.getAttribute(ApiKeyFilter.REQUEST_API_KEY_ID_ATTR));
    }

    @Test
    void metadataHmacV2BindsWormFieldsAndRemainsCompatibleWithV1Rows() throws Exception {
        String keyHex = TestEphemeralCredentials.freshHex32();
        MetadataIntegrityService svc = new MetadataIntegrityService(true, "k1", "hex:" + keyHex, "", false, null);
        svc.init();

        ObjectMeta meta = new ObjectMeta();
        meta.setObjectId("finance/tax.pdf");
        meta.setVersion(1L);
        meta.setSizeBytes(42L);
        meta.setChecksumSha256("a".repeat(64));
        meta.setContentType("application/pdf");
        meta.setDurabilityTier(DurabilityTier.STANDARD);
        meta.setTerm(1L);
        meta.setStatus(ObjectStatus.ACTIVE);
        meta.setRetentionUntil(OffsetDateTime.now(ZoneOffset.UTC).plusDays(30));
        meta.setLegalHold(true);
        meta.setCustomMetadata("{\"dept\":\"finance\"}");
        meta.setTenantId(UUID.randomUUID());

        svc.sign(meta);
        assertTrue(meta.getMetadataHmacKeyId().startsWith(MetadataIntegrityService.V2_KEY_ID_PREFIX));
        svc.verifyOrThrow(meta);

        // Tampering legal_hold, retention_until, custom_metadata, or stripping v2: prefix must fail
        meta.setLegalHold(false);
        assertThrows(MetadataIntegrityException.class, () -> svc.verifyOrThrow(meta));
        meta.setLegalHold(true);

        String savedHmac = meta.getMetadataHmac();
        meta.setMetadataHmacKeyId("k1");
        assertThrows(MetadataIntegrityException.class, () -> svc.verifyOrThrow(meta));
        meta.setMetadataHmacKeyId("v2:k1");
        meta.setMetadataHmac(savedHmac);

        meta.setCustomMetadata("{\"dept\":\"evil\"}");
        assertThrows(MetadataIntegrityException.class, () -> svc.verifyOrThrow(meta));

        // Legacy v1 signed row verifies cleanly without v2: prefix
        ObjectMeta legacy = new ObjectMeta();
        legacy.setObjectId("legacy/doc.txt");
        legacy.setVersion(1L);
        legacy.setSizeBytes(10L);
        legacy.setChecksumSha256("b".repeat(64));
        legacy.setContentType("text/plain");
        legacy.setDurabilityTier(DurabilityTier.STANDARD);
        legacy.setTerm(1L);
        legacy.setStatus(ObjectStatus.ACTIVE);
        legacy.normalizeCreatedAt();
        byte[] v1Payload = svc.canonicalPayload(legacy, "k1");
        javax.crypto.Mac mac = javax.crypto.Mac.getInstance(MetadataIntegrityService.HMAC_ALGORITHM);
        mac.init(MetadataIntegrityService.parseAndValidateSecretKey("hex:" + keyHex, "test"));
        legacy.setMetadataHmacKeyId("k1");
        legacy.setMetadataHmac(java.util.HexFormat.of().formatHex(mac.doFinal(v1Payload)));
        svc.verifyOrThrow(legacy);
    }

    private static String signRsa(String kid, String claimsJson, KeyPair pair) throws Exception {
        String hdr = B64_URL.encodeToString(
                ("{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"" + kid + "\"}").getBytes(StandardCharsets.UTF_8));
        String body = B64_URL.encodeToString(claimsJson.getBytes(StandardCharsets.UTF_8));
        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(pair.getPrivate());
        sig.update((hdr + "." + body).getBytes(StandardCharsets.US_ASCII));
        return hdr + "." + body + "." + B64_URL.encodeToString(sig.sign());
    }

    private static String signEc(String kid, String claimsJson, KeyPair pair) throws Exception {
        String hdr = B64_URL.encodeToString(
                ("{\"alg\":\"ES256\",\"typ\":\"JWT\",\"kid\":\"" + kid + "\"}").getBytes(StandardCharsets.UTF_8));
        String body = B64_URL.encodeToString(claimsJson.getBytes(StandardCharsets.UTF_8));
        Signature sig = Signature.getInstance("SHA256withECDSA");
        sig.initSign(pair.getPrivate());
        sig.update((hdr + "." + body).getBytes(StandardCharsets.US_ASCII));
        byte[] der = sig.sign();
        return hdr + "." + body + "." + B64_URL.encodeToString(derToJoseRs(der));
    }

    private static byte[] derToJoseRs(byte[] der) {
        int rLen = der[3] & 0xFF;
        int rStart = 4;
        int sLen = der[rStart + rLen + 1] & 0xFF;
        int sStart = rStart + rLen + 2;
        byte[] out = new byte[64];
        copyUnsignedFixed(der, rStart, rLen, out, 0, 32);
        copyUnsignedFixed(der, sStart, sLen, out, 32, 32);
        return out;
    }

    private static void copyUnsignedFixed(byte[] src, int srcOff, int srcLen, byte[] dst, int dstOff, int dstLen) {
        int start = srcOff;
        int len = srcLen;
        while (len > dstLen && src[start] == 0) {
            start++;
            len--;
        }
        System.arraycopy(src, start, dst, dstOff + (dstLen - len), len);
    }

    private static String toUnsignedB64(BigInteger val) {
        byte[] raw = val.toByteArray();
        if (raw.length > 1 && raw[0] == 0) {
            byte[] trimmed = new byte[raw.length - 1];
            System.arraycopy(raw, 1, trimmed, 0, trimmed.length);
            raw = trimmed;
        }
        return B64_URL.encodeToString(raw);
    }

    private static String toFixedUnsignedB64(BigInteger val, int size) {
        byte[] raw = val.toByteArray();
        byte[] fixed = new byte[size];
        copyUnsignedFixed(raw, 0, raw.length, fixed, 0, size);
        return B64_URL.encodeToString(fixed);
    }
}
