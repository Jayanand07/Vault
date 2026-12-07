package com.vault.node.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.UUID;

/**
 * Produces consistent JSON errors ({@code {code, message, requestId}}) for native API routes
 * and S3 XML {@code <Error>} payloads for {@code /s3/**} routes.
 */
public final class ErrorResponses {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    public record ApiError(String code, String message, String requestId) {}

    private ErrorResponses() {}

    public static boolean isS3Path(HttpServletRequest request) {
        if (request == null || request.getRequestURI() == null) {
            return false;
        }
        String uri = request.getRequestURI();
        return "/s3".equals(uri) || uri.startsWith("/s3/");
    }

    public static HttpServletRequest currentRequest() {
        var attrs = RequestContextHolder.getRequestAttributes();
        if (attrs instanceof ServletRequestAttributes sra) {
            return sra.getRequest();
        }
        return null;
    }

    public static ResponseEntity<?> entity(HttpStatus status, String code, String message) {
        return entity(currentRequest(), status, code, message);
    }

    public static ResponseEntity<?> entity(
            HttpServletRequest request, HttpStatus status, String code, String message) {
        String requestId = request != null
                ? RequestCorrelationFilter.resolveOrCreate(request)
                : UUID.randomUUID().toString();
        String safeCode = code != null ? code : status.name();
        String safeMsg = message != null ? message : status.getReasonPhrase();

        HttpHeaders headers = new HttpHeaders();
        headers.set(RequestCorrelationFilter.HEADER_NAME, requestId);

        if (isS3Path(request)) {
            headers.set("x-amz-request-id", requestId);
            headers.setContentType(MediaType.APPLICATION_XML);
            String xml = buildS3Xml(s3CodeFor(status, safeCode), safeMsg, request.getRequestURI(), requestId);
            return new ResponseEntity<>(xml, headers, status);
        }

        headers.setContentType(MediaType.APPLICATION_JSON);
        return new ResponseEntity<>(new ApiError(safeCode, safeMsg, requestId), headers, status);
    }

    public static ResponseEntity<?> adaptS3Response(HttpServletRequest request, ResponseEntity<?> delegate) {
        if (delegate == null) {
            return entity(request, HttpStatus.INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", "Internal Server Error");
        }
        if (delegate.getStatusCode().is2xxSuccessful() || delegate.getStatusCode().is3xxRedirection()) {
            return delegate;
        }
        if (MediaType.APPLICATION_XML.isCompatibleWith(delegate.getHeaders().getContentType())) {
            return delegate;
        }
        HttpStatus status = HttpStatus.resolve(delegate.getStatusCode().value());
        if (status == null) {
            status = HttpStatus.INTERNAL_SERVER_ERROR;
        }
        String nativeCode = status.name();
        String message = status.getReasonPhrase();
        Object body = delegate.getBody();
        if (body instanceof ApiError err) {
            nativeCode = err.code();
            message = err.message();
        } else if (body instanceof Map<?, ?> map) {
            Object msgVal = map.get("message") != null ? map.get("message") : map.get("error");
            if (msgVal != null) {
                message = String.valueOf(msgVal);
            }
            if (map.get("code") != null) {
                nativeCode = String.valueOf(map.get("code"));
            }
        } else if (body instanceof String s && !s.isBlank()) {
            message = s;
        }
        ResponseEntity<?> base = entity(request, status, nativeCode, message);
        HttpHeaders merged = new HttpHeaders();
        merged.putAll(delegate.getHeaders());
        merged.putAll(base.getHeaders());
        return new ResponseEntity<>(base.getBody(), merged, status);
    }

    public static void writeFilterError(
            HttpServletRequest request,
            HttpServletResponse response,
            HttpStatus status,
            String code,
            String message) throws IOException {
        String requestId = RequestCorrelationFilter.resolveOrCreate(request);
        String safeCode = code != null ? code : status.name();
        String safeMsg = message != null ? message : status.getReasonPhrase();

        response.setHeader(RequestCorrelationFilter.HEADER_NAME, requestId);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.setStatus(status.value());

        if (isS3Path(request)) {
            response.setHeader("x-amz-request-id", requestId);
            response.setContentType("application/xml;charset=UTF-8");
            response.getWriter().write(
                    buildS3Xml(s3CodeFor(status, safeCode), safeMsg, request.getRequestURI(), requestId));
        } else {
            response.setContentType("application/json;charset=UTF-8");
            response.getWriter().write(
                    MAPPER.writeValueAsString(new ApiError(safeCode, safeMsg, requestId)));
        }
    }

    public static String s3CodeFor(HttpStatus status, String nativeCode) {
        if (nativeCode != null && !nativeCode.isBlank()
                && nativeCode.chars().anyMatch(Character::isLowerCase)) {
            return nativeCode;
        }
        return switch (status) {
            case NOT_FOUND -> "NoSuchKey";
            case UNAUTHORIZED -> "InvalidAccessKeyId";
            case FORBIDDEN -> "AccessDenied";
            case BAD_REQUEST, UNSUPPORTED_MEDIA_TYPE -> "InvalidArgument";
            case CONFLICT -> "OperationAborted";
            case PAYLOAD_TOO_LARGE -> "EntityTooLarge";
            case UNPROCESSABLE_ENTITY -> "InvalidRequest";
            case TOO_MANY_REQUESTS -> "SlowDown";
            case SERVICE_UNAVAILABLE -> "ServiceUnavailable";
            case INSUFFICIENT_STORAGE -> "InsufficientStorage";
            default -> nativeCode != null && !nativeCode.isBlank() ? nativeCode : "InternalError";
        };
    }

    private static String buildS3Xml(String code, String message, String resource, String requestId) {
        return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                + "<Error>"
                + "<Code>" + escapeXml(code) + "</Code>"
                + "<Message>" + escapeXml(message) + "</Message>"
                + "<Resource>" + escapeXml(resource == null ? "" : resource) + "</Resource>"
                + "<RequestId>" + escapeXml(requestId) + "</RequestId>"
                + "</Error>";
    }

    private static String escapeXml(String input) {
        if (input == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(input.length());
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            switch (c) {
                case '&' -> sb.append("&amp;");
                case '<' -> sb.append("&lt;");
                case '>' -> sb.append("&gt;");
                case '"' -> sb.append("&quot;");
                case '\'' -> sb.append("&apos;");
                default -> sb.append(c);
            }
        }
        return sb.toString();
    }
}
