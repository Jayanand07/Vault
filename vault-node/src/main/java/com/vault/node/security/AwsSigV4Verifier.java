package com.vault.node.security;

import com.vault.common.util.ChecksumUtil;
import com.vault.node.service.S3CredentialService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Verifies AWS Signature Version 4 (header Authorization and presigned URL query auth)
 * for path-style S3 requests using credentials stored in {@link S3CredentialService}.
 */
public class AwsSigV4Verifier {

    public static final String REQUEST_SIGV4_CONTEXT_ATTR = "vault.s3.sigv4.context";
    public static final String ALGORITHM = "AWS4-HMAC-SHA256";
    public static final String SERVICE_S3 = "s3";
    private static final String TERMINATION = "aws4_request";
    private static final long MAX_PRESIGN_EXPIRES_SECONDS = 7 * 24 * 3600L; // 604800

    private static final DateTimeFormatter AMZ_DATE_FORMAT =
            DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'").withZone(ZoneOffset.UTC);
    private static final DateTimeFormatter COMPACT_DATE_FORMAT =
            DateTimeFormatter.ofPattern("yyyyMMdd").withZone(ZoneOffset.UTC);
    private static final Pattern HEX_64 = Pattern.compile("^[0-9a-fA-F]{64}$");
    private static final Pattern DATE_8 = Pattern.compile("^[0-9]{8}$");

    @FunctionalInterface
    public interface CredentialLookup {
        Optional<S3CredentialService.ResolvedS3Credential> findActive(String accessKeyId);
    }

    public record SigV4Context(
            String accessKeyId,
            Set<String> scopes,
            String amzDate,
            String credentialScope,
            String seedSignatureHex,
            byte[] signingKey,
            String payloadSha256Header,
            boolean presigned) {}

    public static final class SigV4Exception extends RuntimeException {
        private final HttpStatus status;
        private final String s3Code;

        public SigV4Exception(HttpStatus status, String s3Code, String message) {
            super(message);
            this.status = status;
            this.s3Code = s3Code;
        }

        public HttpStatus status() {
            return status;
        }

        public String s3Code() {
            return s3Code;
        }
    }

    private final CredentialLookup credentialLookup;
    private final String expectedRegion;
    private final Duration maxClockSkew;
    private final Clock clock;

    public AwsSigV4Verifier(
            CredentialLookup credentialLookup,
            String expectedRegion,
            Duration maxClockSkew,
            Clock clock) {
        this.credentialLookup = credentialLookup;
        this.expectedRegion = (expectedRegion == null || expectedRegion.isBlank())
                ? "us-east-1"
                : expectedRegion.trim();
        this.maxClockSkew = maxClockSkew != null ? maxClockSkew : Duration.ofMinutes(15);
        this.clock = clock != null ? clock : Clock.systemUTC();
    }

    public SigV4Context verify(HttpServletRequest request) {
        return verifyWithScope(request, expectedRegion, SERVICE_S3, null);
    }

    /**
     * Verifies a request with explicit expected region/service and optional body override
     * (useful for testing standard AWS SigV4 test suite vectors).
     */
    SigV4Context verifyWithScope(
            HttpServletRequest request,
            String targetRegion,
            String targetService,
            byte[] unhashedFallbackBody) {
        String queryString = request.getQueryString();
        Map<String, List<String>> rawQueryParams = parseRawQueryParams(queryString);

        boolean hasQueryAuth = rawQueryParams.containsKey("X-Amz-Algorithm");
        String authHeader = request.getHeader("Authorization");
        boolean hasHeaderAuth = authHeader != null && !authHeader.isBlank();

        if (hasQueryAuth && hasHeaderAuth) {
            throw new SigV4Exception(
                    HttpStatus.BAD_REQUEST,
                    "InvalidRequest",
                    "Only one auth mechanism allowed; cannot combine query params and Authorization header");
        }
        if (hasQueryAuth) {
            return verifyPresigned(request, rawQueryParams, targetRegion, targetService);
        }
        if (hasHeaderAuth) {
            return verifyHeaderAuth(request, rawQueryParams, authHeader, targetRegion, targetService, unhashedFallbackBody);
        }
        throw new SigV4Exception(HttpStatus.FORBIDDEN, "AccessDenied", "Access Denied");
    }

    private SigV4Context verifyHeaderAuth(
            HttpServletRequest request,
            Map<String, List<String>> rawQueryParams,
            String authHeader,
            String targetRegion,
            String targetService,
            byte[] unhashedFallbackBody) {
        String trimmedAuth = authHeader.trim();
        if (!trimmedAuth.startsWith(ALGORITHM)) {
            throw new SigV4Exception(
                    HttpStatus.FORBIDDEN,
                    "AccessDenied",
                    "Unsupported Authorization algorithm; expected " + ALGORITHM);
        }
        String remainder = trimmedAuth.substring(ALGORITHM.length()).trim();
        Map<String, String> authFields = parseAuthHeaderFields(remainder);

        String credential = authFields.get("Credential");
        String signedHeadersRaw = authFields.get("SignedHeaders");
        String signatureHex = authFields.get("Signature");
        if (credential == null || signedHeadersRaw == null || signatureHex == null) {
            throw new SigV4Exception(
                    HttpStatus.BAD_REQUEST,
                    "AuthorizationHeaderMalformed",
                    "Authorization header missing Credential, SignedHeaders, or Signature");
        }

        ParsedCredentialScope scope = parseCredentialScope(credential);
        List<String> signedHeaders = parseAndValidateSignedHeaders(signedHeadersRaw);
        byte[] providedSig = parseSignatureHex(signatureHex);

        Instant requestTime = resolveHeaderRequestTime(request);
        Instant now = Instant.now(clock);
        if (Math.abs(Duration.between(requestTime, now).toMillis()) > maxClockSkew.toMillis()) {
            throw new SigV4Exception(
                    HttpStatus.FORBIDDEN,
                    "RequestTimeTooSkewed",
                    "The difference between the request time and the current time is too large.");
        }
        String amzDate = AMZ_DATE_FORMAT.format(requestTime);
        String expectedDateStamp = COMPACT_DATE_FORMAT.format(requestTime);
        if (!scope.dateStamp().equals(expectedDateStamp)) {
            throw new SigV4Exception(
                    HttpStatus.FORBIDDEN,
                    "SignatureDoesNotMatch",
                    "Credential date stamp does not match request timestamp.");
        }

        String payloadHash = request.getHeader("x-amz-content-sha256");
        if (payloadHash == null || payloadHash.isBlank()) {
            if (SERVICE_S3.equals(targetService)) {
                throw new SigV4Exception(
                        HttpStatus.BAD_REQUEST,
                        "InvalidRequest",
                        "Missing required header for this request: x-amz-content-sha256");
            }
            payloadHash = ChecksumUtil.sha256(unhashedFallbackBody != null ? unhashedFallbackBody : new byte[0]);
        } else {
            payloadHash = payloadHash.trim();
        }

        return verifyCommon(
                request,
                rawQueryParams,
                scope,
                signedHeaders,
                amzDate,
                payloadHash,
                providedSig,
                signatureHex.toLowerCase(Locale.ROOT),
                targetRegion,
                targetService,
                false,
                false);
    }

    private SigV4Context verifyPresigned(
            HttpServletRequest request,
            Map<String, List<String>> rawQueryParams,
            String targetRegion,
            String targetService) {
        String alg = singleQueryParam(rawQueryParams, "X-Amz-Algorithm");
        if (!ALGORITHM.equals(alg)) {
            throw new SigV4Exception(
                    HttpStatus.BAD_REQUEST,
                    "AuthorizationQueryParametersError",
                    "X-Amz-Algorithm must be " + ALGORITHM);
        }
        String credential = singleQueryParam(rawQueryParams, "X-Amz-Credential");
        String amzDateRaw = singleQueryParam(rawQueryParams, "X-Amz-Date");
        String expiresRaw = singleQueryParam(rawQueryParams, "X-Amz-Expires");
        String signedHeadersRaw = singleQueryParam(rawQueryParams, "X-Amz-SignedHeaders");
        String signatureHex = singleQueryParam(rawQueryParams, "X-Amz-Signature");

        if (credential == null || amzDateRaw == null || expiresRaw == null
                || signedHeadersRaw == null || signatureHex == null) {
            throw new SigV4Exception(
                    HttpStatus.BAD_REQUEST,
                    "AuthorizationQueryParametersError",
                    "Missing required SigV4 query authentication parameters");
        }

        ParsedCredentialScope scope = parseCredentialScope(credential);
        List<String> signedHeaders = parseAndValidateSignedHeaders(signedHeadersRaw);
        byte[] providedSig = parseSignatureHex(signatureHex);

        Instant requestTime = parseAmzDate(amzDateRaw);
        long expiresSeconds;
        try {
            expiresSeconds = Long.parseLong(expiresRaw.trim());
        } catch (NumberFormatException e) {
            throw new SigV4Exception(
                    HttpStatus.BAD_REQUEST,
                    "AuthorizationQueryParametersError",
                    "X-Amz-Expires must be a positive integer");
        }
        if (expiresSeconds <= 0 || expiresSeconds > MAX_PRESIGN_EXPIRES_SECONDS) {
            throw new SigV4Exception(
                    HttpStatus.BAD_REQUEST,
                    "AuthorizationQueryParametersError",
                    "X-Amz-Expires must be between 1 and " + MAX_PRESIGN_EXPIRES_SECONDS + " seconds");
        }

        Instant now = Instant.now(clock);
        if (requestTime.isAfter(now.plus(maxClockSkew))) {
            throw new SigV4Exception(
                    HttpStatus.FORBIDDEN,
                    "RequestTimeTooSkewed",
                    "The difference between the request time and the current time is too large.");
        }
        if (now.isAfter(requestTime.plusSeconds(expiresSeconds))) {
            throw new SigV4Exception(
                    HttpStatus.FORBIDDEN,
                    "AccessDenied",
                    "Request has expired");
        }

        String expectedDateStamp = COMPACT_DATE_FORMAT.format(requestTime);
        if (!scope.dateStamp().equals(expectedDateStamp)) {
            throw new SigV4Exception(
                    HttpStatus.FORBIDDEN,
                    "SignatureDoesNotMatch",
                    "Credential date stamp does not match X-Amz-Date.");
        }

        String payloadHash = "UNSIGNED-PAYLOAD";
        if (signedHeaders.contains("x-amz-content-sha256")) {
            String hdrVal = request.getHeader("x-amz-content-sha256");
            if (hdrVal != null && !hdrVal.isBlank()) {
                payloadHash = hdrVal.trim();
            }
        }

        return verifyCommon(
                request,
                rawQueryParams,
                scope,
                signedHeaders,
                AMZ_DATE_FORMAT.format(requestTime),
                payloadHash,
                providedSig,
                signatureHex.toLowerCase(Locale.ROOT),
                targetRegion,
                targetService,
                true,
                true);
    }

    private SigV4Context verifyCommon(
            HttpServletRequest request,
            Map<String, List<String>> rawQueryParams,
            ParsedCredentialScope scope,
            List<String> signedHeaders,
            String amzDate,
            String payloadHash,
            byte[] providedSigBytes,
            String providedSigHexLower,
            String targetRegion,
            String targetService,
            boolean presigned,
            boolean excludeAmzSignatureFromQuery) {

        S3CredentialService.ResolvedS3Credential cred = credentialLookup.findActive(scope.accessKeyId())
                .orElseThrow(() -> new SigV4Exception(
                        HttpStatus.FORBIDDEN,
                        "InvalidAccessKeyId",
                        "The AWS Access Key Id you provided does not exist in our records or has been revoked."));

        if (!scope.region().equals(targetRegion) || !scope.service().equals(targetService)) {
            throw new SigV4Exception(
                    HttpStatus.FORBIDDEN,
                    "SignatureDoesNotMatch",
                    "Credential scope region/service mismatch; expected " + targetRegion + "/" + targetService);
        }

        String canonicalUri = canonicalizeUri(request.getRequestURI(), SERVICE_S3.equals(targetService));
        String canonicalQuery = canonicalizeQuery(rawQueryParams, excludeAmzSignatureFromQuery);
        String canonicalHeaders = canonicalizeHeaders(request, signedHeaders);
        String signedHeadersStr = String.join(";", signedHeaders);

        String canonicalRequest = (request.getMethod() == null ? "GET" : request.getMethod().toUpperCase(Locale.ROOT))
                + "\n" + canonicalUri
                + "\n" + canonicalQuery
                + "\n" + canonicalHeaders
                + "\n" + signedHeadersStr
                + "\n" + payloadHash;

        String credentialScope = scope.dateStamp() + "/" + scope.region() + "/" + scope.service() + "/" + TERMINATION;
        String stringToSign = ALGORITHM
                + "\n" + amzDate
                + "\n" + credentialScope
                + "\n" + ChecksumUtil.sha256(canonicalRequest.getBytes(StandardCharsets.UTF_8));

        byte[] signingKey = deriveSigningKey(cred.secretAccessKey(), scope.dateStamp(), scope.region(), scope.service());
        byte[] expectedSigBytes = hmacSha256(signingKey, stringToSign.getBytes(StandardCharsets.UTF_8));

        if (!MessageDigest.isEqual(expectedSigBytes, providedSigBytes)) {
            throw new SigV4Exception(
                    HttpStatus.FORBIDDEN,
                    "SignatureDoesNotMatch",
                    "The request signature we calculated does not match the signature you provided.");
        }

        return new SigV4Context(
                cred.accessKeyId(),
                cred.scopes(),
                amzDate,
                credentialScope,
                providedSigHexLower,
                signingKey,
                payloadHash,
                presigned);
    }

    static byte[] deriveSigningKey(String secretAccessKey, String dateStamp, String region, String service) {
        byte[] kSecret = ("AWS4" + secretAccessKey).getBytes(StandardCharsets.UTF_8);
        byte[] kDate = hmacSha256(kSecret, dateStamp.getBytes(StandardCharsets.UTF_8));
        byte[] kRegion = hmacSha256(kDate, region.getBytes(StandardCharsets.UTF_8));
        byte[] kService = hmacSha256(kRegion, service.getBytes(StandardCharsets.UTF_8));
        return hmacSha256(kService, TERMINATION.getBytes(StandardCharsets.UTF_8));
    }

    public static byte[] hmacSha256(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(data);
        } catch (Exception e) {
            throw new IllegalStateException("HmacSHA256 failure", e);
        }
    }

    private static Instant resolveHeaderRequestTime(HttpServletRequest request) {
        String xAmzDate = request.getHeader("x-amz-date");
        if (xAmzDate != null && !xAmzDate.isBlank()) {
            return parseAmzDate(xAmzDate);
        }
        String dateHeader = request.getHeader("Date");
        if (dateHeader != null && !dateHeader.isBlank()) {
            try {
                return ZonedDateTime.parse(dateHeader.trim(), DateTimeFormatter.RFC_1123_DATE_TIME).toInstant();
            } catch (DateTimeParseException e) {
                throw new SigV4Exception(
                        HttpStatus.FORBIDDEN,
                        "AccessDenied",
                        "Invalid Date header format");
            }
        }
        throw new SigV4Exception(
                HttpStatus.FORBIDDEN,
                "AccessDenied",
                "AWS authentication requires a valid Date or x-amz-date header");
    }

    private static Instant parseAmzDate(String raw) {
        try {
            return ZonedDateTime.parse(raw.trim(), AMZ_DATE_FORMAT).toInstant();
        } catch (DateTimeParseException e) {
            throw new SigV4Exception(
                    HttpStatus.BAD_REQUEST,
                    "InvalidRequest",
                    "Invalid X-Amz-Date format; expected yyyyMMddTHHmmssZ");
        }
    }

    private record ParsedCredentialScope(String accessKeyId, String dateStamp, String region, String service) {}

    private static ParsedCredentialScope parseCredentialScope(String credential) {
        String[] parts = credential.trim().split("/");
        if (parts.length != 5 || !TERMINATION.equals(parts[4])) {
            throw new SigV4Exception(
                    HttpStatus.BAD_REQUEST,
                    "AuthorizationHeaderMalformed",
                    "Malformed Credential scope");
        }
        String accessKeyId = parts[0].trim();
        String dateStamp = parts[1].trim();
        String region = parts[2].trim();
        String service = parts[3].trim();
        if (accessKeyId.isEmpty() || !DATE_8.matcher(dateStamp).matches() || region.isEmpty() || service.isEmpty()) {
            throw new SigV4Exception(
                    HttpStatus.BAD_REQUEST,
                    "AuthorizationHeaderMalformed",
                    "Malformed Credential scope components");
        }
        return new ParsedCredentialScope(accessKeyId, dateStamp, region, service);
    }

    private static Map<String, String> parseAuthHeaderFields(String remainder) {
        Map<String, String> map = new LinkedHashMap<>();
        for (String token : remainder.split(",")) {
            String trimmed = token.trim();
            int eq = trimmed.indexOf('=');
            if (eq > 0 && eq < trimmed.length() - 1) {
                map.put(trimmed.substring(0, eq).trim(), trimmed.substring(eq + 1).trim());
            }
        }
        return map;
    }

    private static List<String> parseAndValidateSignedHeaders(String raw) {
        String[] parts = raw.trim().split(";");
        List<String> list = new ArrayList<>(parts.length);
        for (String p : parts) {
            String lower = p.trim().toLowerCase(Locale.ROOT);
            if (!lower.isEmpty()) {
                list.add(lower);
            }
        }
        if (list.isEmpty()) {
            throw new SigV4Exception(
                    HttpStatus.BAD_REQUEST,
                    "AuthorizationHeaderMalformed",
                    "SignedHeaders must not be empty");
        }
        if (!list.contains("host")) {
            throw new SigV4Exception(
                    HttpStatus.FORBIDDEN,
                    "AccessDenied",
                    "Host header must be included in SignedHeaders");
        }
        return list;
    }

    private static byte[] parseSignatureHex(String hex) {
        String trimmed = hex.trim();
        if (!HEX_64.matcher(trimmed).matches()) {
            throw new SigV4Exception(
                    HttpStatus.BAD_REQUEST,
                    "AuthorizationHeaderMalformed",
                    "Signature must be 64 hexadecimal characters");
        }
        return HexFormat.of().parseHex(trimmed);
    }

    private static Map<String, List<String>> parseRawQueryParams(String queryString) {
        if (queryString == null || queryString.isEmpty()) {
            return Map.of();
        }
        Map<String, List<String>> params = new LinkedHashMap<>();
        for (String pair : queryString.split("&", -1)) {
            if (pair.isEmpty()) {
                continue;
            }
            int eq = pair.indexOf('=');
            String rawKey = eq >= 0 ? pair.substring(0, eq) : pair;
            String rawVal = eq >= 0 ? pair.substring(eq + 1) : "";
            String key = percentDecode(rawKey);
            String val = percentDecode(rawVal);
            params.computeIfAbsent(key, k -> new ArrayList<>()).add(val);
        }
        return params;
    }

    private static String singleQueryParam(Map<String, List<String>> params, String key) {
        List<String> values = params.get(key);
        if (values == null || values.size() != 1) {
            return null;
        }
        return values.get(0);
    }

    static String canonicalizeUri(String rawUri, boolean s3SingleEncode) {
        if (rawUri == null || rawUri.isEmpty()) {
            return "/";
        }
        if (s3SingleEncode) {
            return preservePercentOrEncodePath(rawUri);
        }
        String normalized = normalizeDotSegments(rawUri);
        String decoded = percentDecode(normalized);
        return uriEncode(decoded, false);
    }

    private static String preservePercentOrEncodePath(String rawPath) {
        // S3 keeps already-encoded %XX sequences intact and single-encodes any raw non-unreserved chars
        StringBuilder sb = new StringBuilder(rawPath.length());
        byte[] utf8 = rawPath.getBytes(StandardCharsets.UTF_8);
        int i = 0;
        while (i < utf8.length) {
            int b = utf8[i] & 0xFF;
            if (b == '%' && i + 2 < utf8.length
                    && isHexDigit(utf8[i + 1]) && isHexDigit(utf8[i + 2])) {
                sb.append('%')
                        .append(Character.toUpperCase((char) utf8[i + 1]))
                        .append(Character.toUpperCase((char) utf8[i + 2]));
                i += 3;
            } else if (b == '/' || isUnreserved(b)) {
                sb.append((char) b);
                i++;
            } else {
                appendPercentEncodedByte(sb, b);
                i++;
            }
        }
        return sb.length() == 0 ? "/" : sb.toString();
    }

    private static String normalizeDotSegments(String path) {
        boolean leadingSlash = path.startsWith("/");
        boolean trailingSlash = path.endsWith("/");
        String[] rawSegments = path.split("/", -1);
        List<String> out = new ArrayList<>(rawSegments.length);
        for (String seg : rawSegments) {
            if (seg.isEmpty() || ".".equals(seg)) {
                continue;
            }
            if ("..".equals(seg)) {
                if (!out.isEmpty()) {
                    out.remove(out.size() - 1);
                }
            } else {
                out.add(seg);
            }
        }
        if (out.isEmpty()) {
            return "/";
        }
        String joined = String.join("/", out);
        StringBuilder result = new StringBuilder();
        if (leadingSlash) {
            result.append('/');
        }
        result.append(joined);
        if (trailingSlash && result.charAt(result.length() - 1) != '/') {
            result.append('/');
        }
        return result.toString();
    }

    private static String canonicalizeQuery(
            Map<String, List<String>> rawQueryParams, boolean excludeAmzSignature) {
        if (rawQueryParams.isEmpty()) {
            return "";
        }
        List<Map.Entry<String, String>> encoded = new ArrayList<>();
        for (Map.Entry<String, List<String>> entry : rawQueryParams.entrySet()) {
            if (excludeAmzSignature && "X-Amz-Signature".equals(entry.getKey())) {
                continue;
            }
            String encKey = uriEncode(entry.getKey(), true);
            for (String val : entry.getValue()) {
                encoded.add(Map.entry(encKey, uriEncode(val, true)));
            }
        }
        encoded.sort(Comparator.<Map.Entry<String, String>, String>comparing(Map.Entry::getKey)
                .thenComparing(Map.Entry::getValue));
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < encoded.size(); i++) {
            if (i > 0) {
                sb.append('&');
            }
            sb.append(encoded.get(i).getKey()).append('=').append(encoded.get(i).getValue());
        }
        return sb.toString();
    }

    private static String canonicalizeHeaders(HttpServletRequest request, List<String> signedHeaders) {
        StringBuilder sb = new StringBuilder();
        for (String headerName : signedHeaders) {
            Enumeration<String> values = request.getHeaders(headerName);
            List<String> normalizedVals = new ArrayList<>();
            if (values != null) {
                while (values.hasMoreElements()) {
                    String val = values.nextElement();
                    if (val != null) {
                        normalizedVals.add(collapseSpacesAndTrim(val));
                    }
                }
            }
            if (normalizedVals.isEmpty()) {
                throw new SigV4Exception(
                        HttpStatus.FORBIDDEN,
                        "SignatureDoesNotMatch",
                        "Signed header '" + headerName + "' missing from request");
            }
            sb.append(headerName).append(':').append(String.join(",", normalizedVals)).append('\n');
        }
        return sb.toString();
    }

    private static String collapseSpacesAndTrim(String value) {
        String trimmed = value.trim();
        StringBuilder sb = new StringBuilder(trimmed.length());
        boolean inWhitespace = false;
        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                if (!inWhitespace) {
                    sb.append(' ');
                    inWhitespace = true;
                }
            } else {
                sb.append(c);
                inWhitespace = false;
            }
        }
        return sb.toString();
    }

    public static String uriEncode(String input, boolean encodeSlash) {
        if (input == null || input.isEmpty()) {
            return "";
        }
        byte[] bytes = input.getBytes(StandardCharsets.UTF_8);
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte raw : bytes) {
            int b = raw & 0xFF;
            if (isUnreserved(b) || (b == '/' && !encodeSlash)) {
                sb.append((char) b);
            } else {
                appendPercentEncodedByte(sb, b);
            }
        }
        return sb.toString();
    }

    private static String percentDecode(String input) {
        if (input == null || input.isEmpty()) {
            return "";
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(input.length());
        int i = 0;
        while (i < input.length()) {
            char c = input.charAt(i);
            if (c == '%' && i + 2 < input.length()) {
                int hi = Character.digit(input.charAt(i + 1), 16);
                int lo = Character.digit(input.charAt(i + 2), 16);
                if (hi >= 0 && lo >= 0) {
                    out.write((hi << 4) | lo);
                    i += 3;
                    continue;
                }
            }
            byte[] utf8 = String.valueOf(c).getBytes(StandardCharsets.UTF_8);
            out.writeBytes(utf8);
            i++;
        }
        return out.toString(StandardCharsets.UTF_8);
    }

    private static boolean isUnreserved(int b) {
        return (b >= 'A' && b <= 'Z')
                || (b >= 'a' && b <= 'z')
                || (b >= '0' && b <= '9')
                || b == '-' || b == '.' || b == '_' || b == '~';
    }

    private static boolean isHexDigit(byte b) {
        return (b >= '0' && b <= '9')
                || (b >= 'A' && b <= 'F')
                || (b >= 'a' && b <= 'f');
    }

    private static void appendPercentEncodedByte(StringBuilder sb, int b) {
        final char[] hex = "0123456789ABCDEF".toCharArray();
        sb.append('%').append(hex[(b >> 4) & 0x0F]).append(hex[b & 0x0F]);
    }
}
