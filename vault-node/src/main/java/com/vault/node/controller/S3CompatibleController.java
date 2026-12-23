package com.vault.node.controller;

import com.vault.common.model.DurabilityTier;
import com.vault.node.model.ObjectMeta;
import com.vault.node.security.AwsSigV4Verifier;
import com.vault.node.security.ErrorResponses;
import com.vault.node.security.ObjectIdValidator;
import com.vault.node.service.AuditEventService;
import com.vault.node.service.S3CatalogService;
import com.vault.node.service.S3LeaderForwarder;
import com.vault.node.service.S3MultipartService;
import com.vault.node.service.S3PayloadDecoder;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.core.io.InputStreamResource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.io.ByteArrayOutputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

/**
 * AWS S3-compatible REST API adapter protected by AWS Signature Version 4.
 * Path style: /s3, /s3/{bucket}, /s3/{bucket}/{key}
 */
@RestController
@RequestMapping("/s3")
@RequiredArgsConstructor
@Slf4j
public class S3CompatibleController {

    private static final String S3_XML_NS = "http://s3.amazonaws.com/doc/2006-03-01/";
    private static final int COPY_BUFFER_SIZE = 64 * 1024;
    private static final int MAX_COMPLETE_XML_BYTES = 4 * 1024 * 1024;

    private final ObjectController vaultController;
    private final ObjectIdValidator validator;
    private final S3PayloadDecoder s3PayloadDecoder;
    private final ObjectProvider<S3CatalogService> s3CatalogServiceProvider;
    private final ObjectProvider<S3LeaderForwarder> s3LeaderForwarderProvider;
    private final ObjectProvider<S3MultipartService> s3MultipartServiceProvider;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.vault.node.metrics.VaultMetrics vaultMetrics;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private AuditEventService auditEventService;

    @org.springframework.beans.factory.annotation.Value("${vault.security.enforce-bucket-acls:false}")
    private boolean enforceBucketAcls = false;

    private static String actorIdOf(HttpServletRequest request) {
        if (request == null) return null;
        Object attr = request.getAttribute(com.vault.node.security.ApiKeyFilter.REQUEST_API_KEY_ID_ATTR);
        return attr != null ? attr.toString() : null;
    }

    @SuppressWarnings("unchecked")
    private static boolean isAdminOf(HttpServletRequest request) {
        if (request == null) return false;
        Object attr = request.getAttribute(com.vault.node.security.ApiKeyFilter.REQUEST_API_KEY_SCOPES_ATTR);
        if (attr instanceof java.util.Collection<?> scopes) {
            return scopes.contains("admin");
        }
        return false;
    }

    private ResponseEntity<?> authorizeBucket(String bucket, HttpServletRequest request, boolean headOnly) {
        if (!enforceBucketAcls) {
            return null;
        }
        S3CatalogService catalog = s3CatalogServiceProvider.getIfAvailable();
        if (catalog == null) {
            return null;
        }
        String actorId = actorIdOf(request);
        boolean isAdmin = isAdminOf(request);
        if (!catalog.canAccessBucket(bucket, actorId, isAdmin)) {
            if (auditEventService != null) {
                auditEventService.record(actorId, "BUCKET_ACCESS_DENIED", "BUCKET", bucket, "DENIED",
                        request.getMethod() + " denied by bucket ownership ACL");
            }
            return headOnly
                    ? ResponseEntity.status(HttpStatus.FORBIDDEN).build()
                    : ErrorResponses.entity(request, HttpStatus.FORBIDDEN, "AccessDenied", "Access Denied");
        }
        return null;
    }

    @GetMapping({"", "/"})
    public ResponseEntity<?> listBuckets(HttpServletRequest request) {
        try {
            S3CatalogService catalog = requireCatalog();
            List<S3CatalogService.BucketEntry> buckets = enforceBucketAcls
                    ? catalog.listBuckets(actorIdOf(request), isAdminOf(request))
                    : catalog.listBuckets();
            StringBuilder xml = new StringBuilder();
            xml.append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>")
                    .append("<ListAllMyBucketsResult xmlns=\"").append(S3_XML_NS).append("\">")
                    .append("<Owner><ID>vault</ID><DisplayName>vault</DisplayName></Owner>")
                    .append("<Buckets>");
            for (S3CatalogService.BucketEntry b : buckets) {
                xml.append("<Bucket>")
                        .append("<Name>").append(ErrorResponses.escapeXml(b.name())).append("</Name>")
                        .append("<CreationDate>").append(formatIsoInstant(b.createdAt())).append("</CreationDate>")
                        .append("</Bucket>");
            }
            xml.append("</Buckets></ListAllMyBucketsResult>");
            return ResponseEntity.ok()
                    .contentType(MediaType.APPLICATION_XML)
                    .body(xml.toString());
        } catch (Exception e) {
            log.error("S3 ListBuckets failed", e);
            return ErrorResponses.entity(request, HttpStatus.INTERNAL_SERVER_ERROR, "InternalError", "Internal server error");
        }
    }

    @RequestMapping(value = "/{bucket}", method = RequestMethod.HEAD)
    public ResponseEntity<?> headBucket(@PathVariable String bucket, HttpServletRequest request) {
        try {
            S3CatalogService catalog = requireCatalog();
            ResponseEntity<?> denied = authorizeBucket(bucket, request, true);
            if (denied != null) {
                return denied;
            }
            return catalog.bucketExists(bucket)
                    ? ResponseEntity.ok().build()
                    : ResponseEntity.notFound().build();
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().build();
        } catch (Exception e) {
            log.error("S3 HEAD bucket failed for {}", bucket, e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).build();
        }
    }

    @PutMapping("/{bucket}")
    public ResponseEntity<?> createBucket(@PathVariable String bucket, HttpServletRequest request) {
        try {
            S3CatalogService catalog = requireCatalog();
            String actorId = actorIdOf(request);
            boolean isAdmin = isAdminOf(request);
            catalog.createBucket(bucket, actorId, enforceBucketAcls ? isAdmin : true);
            if (auditEventService != null) {
                auditEventService.record(actorId, "BUCKET_CREATE", "BUCKET", bucket, "SUCCESS", null);
            }
            return ResponseEntity.ok()
                    .header("Location", "/" + bucket)
                    .build();
        } catch (S3CatalogService.BucketAccessDeniedException e) {
            if (auditEventService != null) {
                auditEventService.record(actorIdOf(request), "BUCKET_ACCESS_DENIED", "BUCKET", bucket, "DENIED",
                        "CreateBucket on bucket owned by another credential");
            }
            return ErrorResponses.entity(request, HttpStatus.FORBIDDEN, "AccessDenied", "Access Denied");
        } catch (IllegalArgumentException e) {
            return ErrorResponses.entity(request, HttpStatus.BAD_REQUEST, "InvalidBucketName", e.getMessage());
        } catch (Exception e) {
            log.error("S3 CreateBucket failed for {}", bucket, e);
            return ErrorResponses.entity(request, HttpStatus.INTERNAL_SERVER_ERROR, "InternalError", "Internal server error");
        }
    }

    @DeleteMapping("/{bucket}")
    public ResponseEntity<?> deleteBucket(@PathVariable String bucket, HttpServletRequest request) {
        try {
            S3CatalogService catalog = requireCatalog();
            ResponseEntity<?> denied = authorizeBucket(bucket, request, false);
            if (denied != null) {
                return denied;
            }
            S3CatalogService.DeleteBucketOutcome outcome = catalog.deleteBucket(bucket);
            if (outcome == S3CatalogService.DeleteBucketOutcome.DELETED && auditEventService != null) {
                auditEventService.record(actorIdOf(request), "BUCKET_DELETE", "BUCKET", bucket, "SUCCESS", null);
            }
            return switch (outcome) {
                case DELETED -> ResponseEntity.noContent().build();
                case NOT_FOUND -> ErrorResponses.entity(
                        request, HttpStatus.NOT_FOUND, "NoSuchBucket", "The specified bucket does not exist");
                case NOT_EMPTY -> ErrorResponses.entity(
                        request, HttpStatus.CONFLICT, "BucketNotEmpty", "The bucket you tried to delete is not empty");
            };
        } catch (IllegalArgumentException e) {
            return ErrorResponses.entity(request, HttpStatus.BAD_REQUEST, "InvalidBucketName", e.getMessage());
        } catch (Exception e) {
            log.error("S3 DeleteBucket failed for {}", bucket, e);
            return ErrorResponses.entity(request, HttpStatus.INTERNAL_SERVER_ERROR, "InternalError", "Internal server error");
        }
    }

    @GetMapping("/{bucket}")
    public ResponseEntity<?> listObjectsV2(
            @PathVariable String bucket,
            @RequestParam(value = "prefix", required = false, defaultValue = "") String prefix,
            @RequestParam(value = "delimiter", required = false, defaultValue = "") String delimiter,
            @RequestParam(value = "max-keys", required = false, defaultValue = "1000") int maxKeys,
            @RequestParam(value = "continuation-token", required = false) String continuationToken,
            HttpServletRequest request) {
        try {
            S3CatalogService catalog = requireCatalog();
            ResponseEntity<?> denied = authorizeBucket(bucket, request, false);
            if (denied != null) {
                return denied;
            }
            S3CatalogService.ListV2Page page =
                    catalog.listObjectsV2(bucket, prefix, delimiter, maxKeys, continuationToken);

            StringBuilder xml = new StringBuilder();
            xml.append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>")
                    .append("<ListBucketResult xmlns=\"").append(S3_XML_NS).append("\">")
                    .append("<Name>").append(ErrorResponses.escapeXml(page.bucket())).append("</Name>")
                    .append("<Prefix>").append(ErrorResponses.escapeXml(page.prefix())).append("</Prefix>");
            if (page.delimiter() != null) {
                xml.append("<Delimiter>").append(ErrorResponses.escapeXml(page.delimiter())).append("</Delimiter>");
            }
            int keyCount = page.contents().size() + page.commonPrefixes().size();
            xml.append("<MaxKeys>").append(page.maxKeys()).append("</MaxKeys>")
                    .append("<KeyCount>").append(keyCount).append("</KeyCount>")
                    .append("<IsTruncated>").append(page.truncated()).append("</IsTruncated>");
            if (page.continuationToken() != null && !page.continuationToken().isBlank()) {
                xml.append("<ContinuationToken>")
                        .append(ErrorResponses.escapeXml(page.continuationToken()))
                        .append("</ContinuationToken>");
            }
            if (page.truncated() && page.nextContinuationToken() != null) {
                xml.append("<NextContinuationToken>")
                        .append(ErrorResponses.escapeXml(page.nextContinuationToken()))
                        .append("</NextContinuationToken>");
            }

            int bucketPrefixLen = page.bucket().length() + 1;
            for (ObjectMeta meta : page.contents()) {
                String relKey = meta.getObjectId().substring(bucketPrefixLen);
                xml.append("<Contents>")
                        .append("<Key>").append(ErrorResponses.escapeXml(relKey)).append("</Key>")
                        .append("<LastModified>").append(formatIsoInstant(meta.getCreatedAt())).append("</LastModified>")
                        .append("<ETag>\"").append(ErrorResponses.escapeXml(effectiveEtag(meta))).append("\"</ETag>")
                        .append("<Size>").append(meta.getSizeBytes() != null ? meta.getSizeBytes() : 0L).append("</Size>")
                        .append("<StorageClass>STANDARD</StorageClass>")
                        .append("</Contents>");
            }
            for (String cp : page.commonPrefixes()) {
                xml.append("<CommonPrefixes><Prefix>")
                        .append(ErrorResponses.escapeXml(cp))
                        .append("</Prefix></CommonPrefixes>");
            }
            xml.append("</ListBucketResult>");
            return ResponseEntity.ok()
                    .contentType(MediaType.APPLICATION_XML)
                    .body(xml.toString());
        } catch (IllegalArgumentException e) {
            return ErrorResponses.entity(request, HttpStatus.BAD_REQUEST, "InvalidArgument", e.getMessage());
        } catch (Exception e) {
            log.error("S3 ListObjectsV2 failed for bucket {}", bucket, e);
            return ErrorResponses.entity(request, HttpStatus.INTERNAL_SERVER_ERROR, "InternalError", "Internal server error");
        }
    }

    @PostMapping("/{bucket}/**")
    public ResponseEntity<?> postObject(
            @PathVariable String bucket,
            HttpServletRequest request) {
        String rawKey = extractRelativeKey(bucket, request);
        if (rawKey.isEmpty()) {
            return ErrorResponses.entity(request, HttpStatus.BAD_REQUEST, "InvalidRequest", "Key required");
        }
        try {
            String objectId = buildAndValidateObjectId(bucket, rawKey);
            ResponseEntity<?> denied = authorizeBucket(bucket, request, false);
            if (denied != null) {
                return denied;
            }
            if (request.getParameter("uploads") != null) {
                S3MultipartService mp = requireMultipart();
                S3LeaderForwarder forwarder = s3LeaderForwarderProvider.getIfAvailable();
                String apiKeyId = (String) request.getAttribute(com.vault.node.security.ApiKeyFilter.REQUEST_API_KEY_ID_ATTR);
                String uploadId = (forwarder != null && !forwarder.isLeader())
                        ? forwarder.forwardMultipartCreate(request, bucket, objectId, request.getContentType(), apiKeyId)
                        : mp.initiateUpload(bucket, objectId, request.getContentType(), apiKeyId);
                S3CatalogService catalog = s3CatalogServiceProvider.getIfAvailable();
                if (catalog != null) {
                    catalog.ensureBucketNamespace(bucket, apiKeyId);
                }

                String xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                        + "<InitiateMultipartUploadResult xmlns=\"" + S3_XML_NS + "\">"
                        + "<Bucket>" + ErrorResponses.escapeXml(bucket) + "</Bucket>"
                        + "<Key>" + ErrorResponses.escapeXml(rawKey) + "</Key>"
                        + "<UploadId>" + ErrorResponses.escapeXml(uploadId) + "</UploadId>"
                        + "</InitiateMultipartUploadResult>";
                return ResponseEntity.ok()
                        .contentType(MediaType.APPLICATION_XML)
                        .body(xml);
            }

            ResponseEntity<?> putDenied = authorizeBucket(bucket, request, false);
        if (putDenied != null) {
            return putDenied;
        }
        String uploadId = request.getParameter("uploadId");
            if (uploadId != null && !uploadId.isBlank()) {
                byte[] bodyBytes = readBoundedBytes(request.getInputStream(), MAX_COMPLETE_XML_BYTES);
                S3MultipartService mp = requireMultipart();
                S3LeaderForwarder forwarder = s3LeaderForwarderProvider.getIfAvailable();
                String finalEtag;
                if (forwarder != null && !forwarder.isLeader()) {
                    finalEtag = forwarder.forwardMultipartComplete(bucket, rawKey, objectId, uploadId, bodyBytes);
                } else {
                    finalEtag = mp.completeUpload(bucket, rawKey, objectId, uploadId, bodyBytes).etag();
                    if (vaultMetrics != null) {
                        vaultMetrics.incrementWrites();
                    }
                }

                String location = request.getRequestURL().toString();
                String xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                        + "<CompleteMultipartUploadResult xmlns=\"" + S3_XML_NS + "\">"
                        + "<Location>" + ErrorResponses.escapeXml(location) + "</Location>"
                        + "<Bucket>" + ErrorResponses.escapeXml(bucket) + "</Bucket>"
                        + "<Key>" + ErrorResponses.escapeXml(rawKey) + "</Key>"
                        + "<ETag>\"" + ErrorResponses.escapeXml(finalEtag) + "\"</ETag>"
                        + "</CompleteMultipartUploadResult>";
                return ResponseEntity.ok()
                        .header("ETag", "\"" + finalEtag + "\"")
                        .contentType(MediaType.APPLICATION_XML)
                        .body(xml);
            }

            return ErrorResponses.entity(
                    request, HttpStatus.BAD_REQUEST, "InvalidRequest", "Unsupported S3 POST operation");
        } catch (S3MultipartService.MultipartException e) {
            return ErrorResponses.entity(request, e.status(), e.s3Code(), e.getMessage());
        } catch (IllegalArgumentException e) {
            return ErrorResponses.entity(request, HttpStatus.BAD_REQUEST, "InvalidArgument", e.getMessage());
        } catch (com.vault.node.service.UploadSpooler.PayloadTooLargeException e) {
            return ErrorResponses.entity(request, HttpStatus.PAYLOAD_TOO_LARGE, "EntityTooLarge", e.getMessage());
        } catch (com.vault.node.service.UploadSpooler.StorageQuotaExceededException e) {
            return ErrorResponses.entity(request, HttpStatus.INSUFFICIENT_STORAGE, "InsufficientStorage", e.getMessage());
        } catch (Exception e) {
            log.error("S3 POST failed for {}", rawKey, e);
            return ErrorResponses.entity(request, HttpStatus.INTERNAL_SERVER_ERROR, "InternalError", "Internal server error");
        }
    }

    @PutMapping("/{bucket}/**")
    public ResponseEntity<?> putObject(
            @PathVariable String bucket,
            HttpServletRequest request) {
        String rawKey = extractRelativeKey(bucket, request);
        if (rawKey.isEmpty()) {
            return createBucket(bucket, request);
        }

        ResponseEntity<?> putDenied = authorizeBucket(bucket, request, false);
        if (putDenied != null) {
            return putDenied;
        }
        String uploadId = request.getParameter("uploadId");
        String partNumRaw = request.getParameter("partNumber");
        if (uploadId != null && partNumRaw != null) {
            return handleUploadPart(bucket, rawKey, uploadId, partNumRaw, request);
        }

        String copySourceHeader = request.getHeader("x-amz-copy-source");
        if (copySourceHeader != null && !copySourceHeader.isBlank()) {
            return handleCopyObject(bucket, rawKey, copySourceHeader, request);
        }

        try (S3PayloadDecoder.DecodedS3Stream decoded = s3PayloadDecoder.openDecodedStream(request)) {
            String objectId = buildAndValidateObjectId(bucket, rawKey);
            String idempotencyKey = request.getHeader("X-Idempotency-Key");
            String contentType = request.getContentType();

            ResponseEntity<?> storeResp = storeStreamingObject(
                    objectId, idempotencyKey, decoded, contentType, request);
            if (storeResp.getStatusCode().is2xxSuccessful()) {
                S3CatalogService catalog = s3CatalogServiceProvider.getIfAvailable();
                if (catalog != null) {
                    catalog.ensureBucketNamespace(bucket, actorIdOf(request));
                }
                ResponseEntity.BodyBuilder ok = ResponseEntity.ok()
                        .header("ETag", "\"" + decoded.md5Hex() + "\"");
                for (Map.Entry<String, String> cs : decoded.verifiedChecksums().entrySet()) {
                    ok.header(cs.getKey(), cs.getValue());
                }
                return ok.build();
            }
            return ErrorResponses.adaptS3Response(request, storeResp);
        } catch (AwsSigV4Verifier.SigV4Exception e) {
            return ErrorResponses.entity(request, e.status(), e.s3Code(), e.getMessage());
        } catch (S3PayloadDecoder.S3PayloadException e) {
            return ErrorResponses.entity(request, e.status(), e.s3Code(), e.getMessage());
        } catch (IllegalArgumentException e) {
            return ErrorResponses.entity(request, HttpStatus.BAD_REQUEST, "InvalidArgument", e.getMessage());
        } catch (com.vault.node.service.UploadSpooler.UnsupportedUploadMediaTypeException e) {
            return ErrorResponses.entity(request, HttpStatus.UNSUPPORTED_MEDIA_TYPE, "InvalidArgument", e.getMessage());
        } catch (com.vault.node.service.UploadSpooler.PayloadTooLargeException e) {
            return ErrorResponses.entity(request, HttpStatus.PAYLOAD_TOO_LARGE, "EntityTooLarge", e.getMessage());
        } catch (com.vault.node.service.UploadSpooler.StorageQuotaExceededException e) {
            return ErrorResponses.entity(request, HttpStatus.INSUFFICIENT_STORAGE, "InsufficientStorage", e.getMessage());
        } catch (Exception e) {
            log.error("S3 PUT failed", e);
            return ErrorResponses.entity(request, HttpStatus.INTERNAL_SERVER_ERROR, "InternalError", "Internal server error");
        }
    }

    @GetMapping("/{bucket}/**")
    public ResponseEntity<?> getObject(
            @PathVariable String bucket,
            HttpServletRequest request) {
        String rawKey = extractRelativeKey(bucket, request);
        if (rawKey.isEmpty()) {
            String prefix = request.getParameter("prefix");
            String delimiter = request.getParameter("delimiter");
            String maxKeysRaw = request.getParameter("max-keys");
            int maxKeys = 1000;
            if (maxKeysRaw != null && !maxKeysRaw.isBlank()) {
                try {
                    maxKeys = Integer.parseInt(maxKeysRaw.trim());
                } catch (NumberFormatException e) {
                    return ErrorResponses.entity(request, HttpStatus.BAD_REQUEST, "InvalidArgument", "Invalid max-keys");
                }
            }
            return listObjectsV2(
                    bucket,
                    prefix != null ? prefix : "",
                    delimiter != null ? delimiter : "",
                    maxKeys,
                    request.getParameter("continuation-token"),
                    request);
        }

        ResponseEntity<?> getDenied = authorizeBucket(bucket, request, false);
        if (getDenied != null) {
            return getDenied;
        }
        String uploadId = request.getParameter("uploadId");
        if (uploadId != null && !uploadId.isBlank()) {
            return handleListParts(bucket, rawKey, uploadId, request);
        }

        ObjectController.VerifiedObjectRead resolved = null;
        boolean streamHandedOff = false;
        try {
            String objectId = buildAndValidateObjectId(bucket, rawKey);
            String rangeHeader = request.getHeader("Range");
            if (rangeHeader != null && !rangeHeader.isBlank()) {
                ObjectMeta meta = vaultController.findLatestActiveMeta(objectId);
                if (meta == null) {
                    return ErrorResponses.entity(request, HttpStatus.NOT_FOUND, "NoSuchKey", "The specified key does not exist.");
                }
                long totalSize = meta.getSizeBytes() != null ? meta.getSizeBytes() : 0L;
                ByteRange range = parseByteRange(rangeHeader, totalSize);
                if (range == null) {
                    return ResponseEntity.status(HttpStatus.REQUESTED_RANGE_NOT_SATISFIABLE)
                            .header("Content-Range", "bytes */" + totalSize)
                            .header("Accept-Ranges", "bytes")
                            .contentType(MediaType.APPLICATION_XML)
                            .body("<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>InvalidRange</Code>"
                                    + "<Message>The requested range is not satisfiable</Message></Error>");
                }
                long rangeLen = range.end() - range.start() + 1;
                resolved = vaultController.resolveVerifiedObjectRange(objectId, range.start(), rangeLen);
                if (resolved == null) {
                    return ErrorResponses.entity(request, HttpStatus.NOT_FOUND, "NoSuchKey", "The specified key does not exist.");
                }
                String contentType = (meta.getContentType() != null && !meta.getContentType().isBlank())
                        ? meta.getContentType()
                        : MediaType.APPLICATION_OCTET_STREAM_VALUE;
                InputStream sliced = meta.isChunked()
                        ? resolved.stream()
                        : new RangeSliceInputStream(resolved.stream(), range.start(), rangeLen);
                streamHandedOff = true;
                return ResponseEntity.status(HttpStatus.PARTIAL_CONTENT)
                        .header("Content-Range", "bytes " + range.start() + "-" + range.end() + "/" + totalSize)
                        .header("Content-Length", String.valueOf(rangeLen))
                        .header("Accept-Ranges", "bytes")
                        .header("ETag", "\"" + effectiveEtag(meta) + "\"")
                        .header("Last-Modified", formatHttpDate(meta.getCreatedAt()))
                        .header("Content-Type", contentType)
                        .body(new InputStreamResource(sliced));
            }

            resolved = vaultController.resolveVerifiedObject(objectId);
            if (resolved == null) {
                return ErrorResponses.entity(request, HttpStatus.NOT_FOUND, "NoSuchKey", "The specified key does not exist.");
            }

            ObjectMeta meta = resolved.meta();
            long totalSize = meta.getSizeBytes() != null ? meta.getSizeBytes() : 0L;
            String etagHeader = "\"" + effectiveEtag(meta) + "\"";
            String contentType = (meta.getContentType() != null && !meta.getContentType().isBlank())
                    ? meta.getContentType()
                    : MediaType.APPLICATION_OCTET_STREAM_VALUE;

            streamHandedOff = true;
            return ResponseEntity.ok()
                    .header("Content-Length", String.valueOf(totalSize))
                    .header("Accept-Ranges", "bytes")
                    .header("ETag", etagHeader)
                    .header("Last-Modified", formatHttpDate(meta.getCreatedAt()))
                    .header("Content-Type", contentType)
                    .body(new InputStreamResource(resolved.stream()));
        } catch (IllegalArgumentException e) {
            return ErrorResponses.entity(request, HttpStatus.BAD_REQUEST, "InvalidArgument", e.getMessage());
        } catch (Exception e) {
            log.error("S3 GET failed", e);
            return ErrorResponses.entity(request, HttpStatus.INTERNAL_SERVER_ERROR, "InternalError", "Internal server error");
        } finally {
            if (!streamHandedOff && resolved != null && resolved.stream() != null) {
                try {
                    resolved.stream().close();
                } catch (Exception ignored) {}
            }
        }
    }

    @RequestMapping(value = "/{bucket}/**", method = RequestMethod.HEAD)
    public ResponseEntity<?> headObject(
            @PathVariable String bucket,
            HttpServletRequest request) {
        String rawKey = extractRelativeKey(bucket, request);
        if (rawKey.isEmpty()) {
            return headBucket(bucket, request);
        }
        try {
            String objectId = buildAndValidateObjectId(bucket, rawKey);
            ResponseEntity<?> denied = authorizeBucket(bucket, request, true);
            if (denied != null) {
                return denied;
            }
            ObjectMeta meta = vaultController.findLatestActiveMeta(objectId);
            if (meta == null) {
                return ResponseEntity.notFound().build();
            }
            long totalSize = meta.getSizeBytes() != null ? meta.getSizeBytes() : 0L;
            String contentType = (meta.getContentType() != null && !meta.getContentType().isBlank())
                    ? meta.getContentType()
                    : MediaType.APPLICATION_OCTET_STREAM_VALUE;
            var headBuilder = ResponseEntity.ok()
                    .header("Content-Length", String.valueOf(totalSize))
                    .header("Accept-Ranges", "bytes")
                    .header("ETag", "\"" + effectiveEtag(meta) + "\"")
                    .header("Last-Modified", formatHttpDate(meta.getCreatedAt()))
                    .header("Content-Type", contentType);
            if (meta.getChecksumSha256() != null && !meta.getChecksumSha256().isBlank()) {
                headBuilder.header("x-amz-meta-sha256", meta.getChecksumSha256());
            }
            return headBuilder.build();
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().build();
        } catch (Exception e) {
            log.error("S3 HEAD failed", e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).build();
        }
    }

    @DeleteMapping("/{bucket}/**")
    public ResponseEntity<?> deleteObject(
            @PathVariable String bucket,
            HttpServletRequest request) {
        String rawKey = extractRelativeKey(bucket, request);
        if (rawKey.isEmpty()) {
            return deleteBucket(bucket, request);
        }
        ResponseEntity<?> delDenied = authorizeBucket(bucket, request, false);
        if (delDenied != null) {
            return delDenied;
        }
        String uploadId = request.getParameter("uploadId");
        if (uploadId != null && !uploadId.isBlank()) {
            return handleAbortMultipart(bucket, rawKey, uploadId, request);
        }
        try {
            String objectId = buildAndValidateObjectId(bucket, rawKey);
            S3LeaderForwarder forwarder = s3LeaderForwarderProvider.getIfAvailable();
            ResponseEntity<?> response = (forwarder != null && !forwarder.isLeader())
                    ? forwarder.forwardDelete(request, objectId)
                    : vaultController.deleteObject(objectId);

            if (response.getStatusCode().is2xxSuccessful()) {
                if (auditEventService != null) {
                    auditEventService.record(actorIdOf(request), "OBJECT_DELETE", "OBJECT", objectId, "SUCCESS", "via s3");
                }
                return ResponseEntity.noContent().build();
            }
            return ErrorResponses.adaptS3Response(request, response);
        } catch (IllegalArgumentException e) {
            return ErrorResponses.entity(request, HttpStatus.BAD_REQUEST, "InvalidArgument", e.getMessage());
        } catch (Exception e) {
            log.error("S3 DELETE failed", e);
            return ErrorResponses.entity(request, HttpStatus.INTERNAL_SERVER_ERROR, "InternalError", "Internal server error");
        }
    }

    private ResponseEntity<?> handleCopyObject(
            String destBucket, String rawDestKey, String copySourceHeader, HttpServletRequest request) {
        String srcPath = copySourceHeader.trim();
        int q = srcPath.indexOf('?');
        if (q >= 0) {
            srcPath = srcPath.substring(0, q);
        }
        if (srcPath.startsWith("/")) {
            srcPath = srcPath.substring(1);
        }
        String srcObjectId = percentDecodeUtf8(srcPath);

        Path tempFile = null;
        ObjectController.VerifiedObjectRead resolved = null;
        try {
            validator.validateOrThrow(srcObjectId);
            int srcSlash = srcObjectId.indexOf('/');
            if (srcSlash > 0) {
                ResponseEntity<?> srcDenied = authorizeBucket(srcObjectId.substring(0, srcSlash), request, false);
                if (srcDenied != null) {
                    return srcDenied;
                }
            }
            String destObjectId = buildAndValidateObjectId(destBucket, rawDestKey);

            resolved = vaultController.resolveVerifiedObject(srcObjectId);
            if (resolved == null) {
                return ErrorResponses.entity(
                        request, HttpStatus.NOT_FOUND, "NoSuchKey", "Copy source does not exist");
            }

            long sourceSize = resolved.meta().getSizeBytes() != null ? resolved.meta().getSizeBytes() : 0L;
            com.vault.node.service.UploadSpooler spooler = s3PayloadDecoder.getUploadSpooler();
            spooler.validateDiskHeadroom(sourceSize);
            tempFile = spooler.createTempFile("vault-s3-copy-", ".tmp");
            MessageDigest md5 = MessageDigest.getInstance("MD5");
            byte[] buf = new byte[COPY_BUFFER_SIZE];
            try (InputStream in = resolved.stream();
                 OutputStream out = Files.newOutputStream(
                         tempFile, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
                int read;
                while ((read = in.read(buf)) != -1) {
                    md5.update(buf, 0, read);
                    out.write(buf, 0, read);
                }
                out.flush();
            }
            String md5Hex = HexFormat.of().formatHex(md5.digest());
            String contentType = "REPLACE".equalsIgnoreCase(request.getHeader("x-amz-metadata-directive"))
                    ? request.getContentType()
                    : resolved.meta().getContentType();

            ResponseEntity<?> storeResp = storeObject(destObjectId, null, tempFile, contentType, md5Hex, request);
            if (!storeResp.getStatusCode().is2xxSuccessful()) {
                return ErrorResponses.adaptS3Response(request, storeResp);
            }

            S3CatalogService catalog = s3CatalogServiceProvider.getIfAvailable();
            if (catalog != null) {
                catalog.ensureBucketNamespace(destBucket, actorIdOf(request));
            }

            String xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                    + "<CopyObjectResult xmlns=\"" + S3_XML_NS + "\">"
                    + "<LastModified>" + formatIsoInstant(OffsetDateTime.now(ZoneOffset.UTC)) + "</LastModified>"
                    + "<ETag>\"" + ErrorResponses.escapeXml(md5Hex) + "\"</ETag>"
                    + "</CopyObjectResult>";
            return ResponseEntity.ok()
                    .contentType(MediaType.APPLICATION_XML)
                    .body(xml);
        } catch (IllegalArgumentException e) {
            return ErrorResponses.entity(request, HttpStatus.BAD_REQUEST, "InvalidArgument", e.getMessage());
        } catch (Exception e) {
            log.error("S3 CopyObject failed", e);
            return ErrorResponses.entity(request, HttpStatus.INTERNAL_SERVER_ERROR, "InternalError", "Internal server error");
        } finally {
            if (resolved != null && resolved.stream() != null) {
                try {
                    resolved.stream().close();
                } catch (Exception ignored) {}
            }
            deleteQuietly(tempFile);
        }
    }

    private ResponseEntity<?> storeStreamingObject(
            String objectId,
            String idempotencyKey,
            S3PayloadDecoder.DecodedS3Stream decoded,
            String contentType,
            HttpServletRequest request) throws Exception {
        S3LeaderForwarder forwarder = s3LeaderForwarderProvider.getIfAvailable();
        if (forwarder != null && !forwarder.isLeader()) {
            return forwarder.forwardStreamingPut(request, objectId, decoded, contentType, null);
        }
        String apiKeyId = (String) request.getAttribute(com.vault.node.security.ApiKeyFilter.REQUEST_API_KEY_ID_ATTR);
        String canonicalTarget = request.getRequestURI()
                + (request.getQueryString() != null ? "?" + request.getQueryString() : "");
        return com.vault.node.service.ObjectService.withWriteMetadata(
                contentType,
                null,
                decoded::md5Hex,
                () -> vaultController.putObjectStreaming(
                        objectId, idempotencyKey, DurabilityTier.STANDARD, decoded,
                        decoded.declaredLength(), apiKeyId, request.getMethod(), canonicalTarget, contentType, null));
    }

    private ResponseEntity<?> storeObject(
            String objectId,
            String idempotencyKey,
            Path tempFile,
            String contentType,
            String etag,
            HttpServletRequest request) {
        S3LeaderForwarder forwarder = s3LeaderForwarderProvider.getIfAvailable();
        if (forwarder != null && !forwarder.isLeader()) {
            return forwarder.forwardPut(request, objectId, tempFile, contentType, etag);
        }
        String apiKeyId = (String) request.getAttribute(com.vault.node.security.ApiKeyFilter.REQUEST_API_KEY_ID_ATTR);
        String canonicalTarget = request.getRequestURI()
                + (request.getQueryString() != null ? "?" + request.getQueryString() : "");
        return vaultController.putObject(
                objectId, idempotencyKey, DurabilityTier.STANDARD, tempFile,
                apiKeyId, request.getMethod(), canonicalTarget, contentType, etag);
    }

    private ResponseEntity<?> handleUploadPart(
            String bucket, String rawKey, String uploadId, String partNumRaw, HttpServletRequest request) {
        try (S3PayloadDecoder.DecodedS3Stream decoded = s3PayloadDecoder.openDecodedStream(request)) {
            String objectId = buildAndValidateObjectId(bucket, rawKey);
            int partNumber;
            try {
                partNumber = Integer.parseInt(partNumRaw.trim());
            } catch (NumberFormatException e) {
                return ErrorResponses.entity(request, HttpStatus.BAD_REQUEST, "InvalidArgument", "Invalid partNumber");
            }

            S3MultipartService mp = requireMultipart();
            S3LeaderForwarder forwarder = s3LeaderForwarderProvider.getIfAvailable();
            String partEtag = (forwarder != null && !forwarder.isLeader())
                    ? forwarder.forwardStreamingMultipartPart(objectId, uploadId, partNumber, decoded)
                    : mp.stagePartStreaming(
                            objectId,
                            uploadId,
                            partNumber,
                            decoded,
                            () -> new S3MultipartService.PartDigestInfo(
                                    decoded.decodedSize(), decoded.md5Hex(), decoded.sha256Hex()));

            ResponseEntity.BodyBuilder ok = ResponseEntity.ok()
                    .header("ETag", "\"" + (partEtag != null ? partEtag : decoded.md5Hex()) + "\"");
            for (Map.Entry<String, String> cs : decoded.verifiedChecksums().entrySet()) {
                ok.header(cs.getKey(), cs.getValue());
            }
            return ok.build();
        } catch (AwsSigV4Verifier.SigV4Exception e) {
            return ErrorResponses.entity(request, e.status(), e.s3Code(), e.getMessage());
        } catch (S3PayloadDecoder.S3PayloadException e) {
            return ErrorResponses.entity(request, e.status(), e.s3Code(), e.getMessage());
        } catch (S3MultipartService.MultipartException e) {
            return ErrorResponses.entity(request, e.status(), e.s3Code(), e.getMessage());
        } catch (IllegalArgumentException e) {
            return ErrorResponses.entity(request, HttpStatus.BAD_REQUEST, "InvalidArgument", e.getMessage());
        } catch (com.vault.node.service.UploadSpooler.PayloadTooLargeException e) {
            return ErrorResponses.entity(request, HttpStatus.PAYLOAD_TOO_LARGE, "EntityTooLarge", e.getMessage());
        } catch (com.vault.node.service.UploadSpooler.StorageQuotaExceededException e) {
            return ErrorResponses.entity(request, HttpStatus.INSUFFICIENT_STORAGE, "InsufficientStorage", e.getMessage());
        } catch (Exception e) {
            log.error("S3 UploadPart failed", e);
            return ErrorResponses.entity(request, HttpStatus.INTERNAL_SERVER_ERROR, "InternalError", "Internal server error");
        }
    }

    private ResponseEntity<?> handleListParts(
            String bucket, String rawKey, String uploadId, HttpServletRequest request) {
        try {
            String objectId = buildAndValidateObjectId(bucket, rawKey);
            int marker = 0;
            String markerRaw = request.getParameter("part-number-marker");
            if (markerRaw != null && !markerRaw.isBlank()) {
                marker = Integer.parseInt(markerRaw.trim());
            }
            int maxParts = 1000;
            String maxRaw = request.getParameter("max-parts");
            if (maxRaw != null && !maxRaw.isBlank()) {
                maxParts = Integer.parseInt(maxRaw.trim());
            }
            S3MultipartService mp = requireMultipart();
            S3MultipartService.ListPartsResultView view =
                    mp.listParts(bucket, rawKey, objectId, uploadId, marker, maxParts);

            StringBuilder xml = new StringBuilder();
            xml.append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>")
                    .append("<ListPartsResult xmlns=\"").append(S3_XML_NS).append("\">")
                    .append("<Bucket>").append(ErrorResponses.escapeXml(view.bucket())).append("</Bucket>")
                    .append("<Key>").append(ErrorResponses.escapeXml(view.key())).append("</Key>")
                    .append("<UploadId>").append(ErrorResponses.escapeXml(view.uploadId())).append("</UploadId>")
                    .append("<StorageClass>STANDARD</StorageClass>")
                    .append("<PartNumberMarker>").append(view.partNumberMarker()).append("</PartNumberMarker>")
                    .append("<NextPartNumberMarker>").append(view.nextPartNumberMarker()).append("</NextPartNumberMarker>")
                    .append("<MaxParts>").append(view.maxParts()).append("</MaxParts>")
                    .append("<IsTruncated>").append(view.truncated()).append("</IsTruncated>");
            for (var p : view.parts()) {
                xml.append("<Part>")
                        .append("<PartNumber>").append(p.getPartNumber()).append("</PartNumber>")
                        .append("<LastModified>").append(formatIsoInstant(p.getCreatedAt())).append("</LastModified>")
                        .append("<ETag>\"").append(ErrorResponses.escapeXml(p.getEtag())).append("\"</ETag>")
                        .append("<Size>").append(p.getSizeBytes()).append("</Size>")
                        .append("</Part>");
            }
            xml.append("</ListPartsResult>");
            return ResponseEntity.ok()
                    .contentType(MediaType.APPLICATION_XML)
                    .body(xml.toString());
        } catch (S3MultipartService.MultipartException e) {
            return ErrorResponses.entity(request, e.status(), e.s3Code(), e.getMessage());
        } catch (IllegalArgumentException e) {
            return ErrorResponses.entity(request, HttpStatus.BAD_REQUEST, "InvalidArgument", e.getMessage());
        } catch (Exception e) {
            log.error("S3 ListParts failed", e);
            return ErrorResponses.entity(request, HttpStatus.INTERNAL_SERVER_ERROR, "InternalError", "Internal server error");
        }
    }

    private ResponseEntity<?> handleAbortMultipart(
            String bucket, String rawKey, String uploadId, HttpServletRequest request) {
        try {
            String objectId = buildAndValidateObjectId(bucket, rawKey);
            S3MultipartService mp = requireMultipart();
            S3LeaderForwarder forwarder = s3LeaderForwarderProvider.getIfAvailable();
            if (forwarder != null && !forwarder.isLeader()) {
                forwarder.forwardMultipartAbort(objectId, uploadId);
            } else {
                mp.abortUpload(objectId, uploadId);
            }
            return ResponseEntity.noContent().build();
        } catch (S3MultipartService.MultipartException e) {
            return ErrorResponses.entity(request, e.status(), e.s3Code(), e.getMessage());
        } catch (IllegalArgumentException e) {
            return ErrorResponses.entity(request, HttpStatus.BAD_REQUEST, "InvalidArgument", e.getMessage());
        } catch (Exception e) {
            log.error("S3 AbortMultipartUpload failed", e);
            return ErrorResponses.entity(request, HttpStatus.INTERNAL_SERVER_ERROR, "InternalError", "Internal server error");
        }
    }

    private S3MultipartService requireMultipart() {
        S3MultipartService mp = s3MultipartServiceProvider.getIfAvailable();
        if (mp == null) {
            throw new IllegalStateException("S3MultipartService is unavailable");
        }
        return mp;
    }

    private static byte[] readBoundedBytes(InputStream in, int maxBytes) throws IOException {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int total = 0;
        int read;
        while ((read = in.read(buf)) != -1) {
            total += read;
            if (total > maxBytes) {
                throw new com.vault.node.service.UploadSpooler.PayloadTooLargeException(
                        "CompleteMultipartUpload XML body exceeds maximum allowed size of " + maxBytes + " bytes");
            }
            out.write(buf, 0, read);
        }
        return out.toByteArray();
    }

    private S3CatalogService requireCatalog() {
        S3CatalogService catalog = s3CatalogServiceProvider.getIfAvailable();
        if (catalog == null) {
            throw new IllegalStateException("S3CatalogService is unavailable");
        }
        return catalog;
    }

    private String extractRelativeKey(String bucket, HttpServletRequest request) {
        String path = request.getRequestURI();
        String prefix = "/s3/" + bucket + "/";
        if (!path.startsWith(prefix)) {
            return "";
        }
        return percentDecodeUtf8(path.substring(prefix.length()));
    }

    private String buildAndValidateObjectId(String bucket, String decodedKey) {
        if (decodedKey == null || decodedKey.isEmpty()) {
            throw new IllegalArgumentException("Object key cannot be empty");
        }
        S3CatalogService.validateBucketName(bucket);
        String objectId = bucket + "/" + decodedKey;
        validator.validateOrThrow(objectId);
        return objectId;
    }

    private static String effectiveEtag(ObjectMeta meta) {
        if (meta.getEtag() != null && !meta.getEtag().isBlank()) {
            return meta.getEtag();
        }
        String sha = meta.getChecksumSha256();
        if (sha != null && sha.length() >= 32) {
            return sha.substring(0, 32);
        }
        return "0".repeat(32);
    }

    private static String formatIsoInstant(OffsetDateTime dt) {
        OffsetDateTime utc = (dt != null ? dt : OffsetDateTime.now(ZoneOffset.UTC)).withOffsetSameInstant(ZoneOffset.UTC);
        return DateTimeFormatter.ISO_INSTANT.format(utc.toInstant());
    }

    private static String formatHttpDate(OffsetDateTime dt) {
        OffsetDateTime gmt = (dt != null ? dt : OffsetDateTime.now(ZoneOffset.UTC)).withOffsetSameInstant(ZoneOffset.UTC);
        return DateTimeFormatter.RFC_1123_DATE_TIME.format(gmt);
    }

    private static String percentDecodeUtf8(String raw) {
        if (raw == null || raw.isEmpty() || raw.indexOf('%') < 0) {
            return raw;
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(raw.length());
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c == '%' && i + 2 < raw.length()) {
                int hi = Character.digit(raw.charAt(i + 1), 16);
                int lo = Character.digit(raw.charAt(i + 2), 16);
                if (hi >= 0 && lo >= 0) {
                    out.write((hi << 4) | lo);
                    i += 2;
                    continue;
                }
            }
            out.writeBytes(String.valueOf(c).getBytes(StandardCharsets.UTF_8));
        }
        return out.toString(StandardCharsets.UTF_8);
    }

    private record ByteRange(long start, long end) {}

    private static ByteRange parseByteRange(String header, long totalSize) {
        if (totalSize <= 0) {
            return null;
        }
        String trimmed = header.trim();
        if (!trimmed.startsWith("bytes=") || trimmed.contains(",")) {
            return null;
        }
        String spec = trimmed.substring("bytes=".length()).trim();
        int dash = spec.indexOf('-');
        if (dash < 0) {
            return null;
        }
        String left = spec.substring(0, dash).trim();
        String right = spec.substring(dash + 1).trim();
        try {
            if (left.isEmpty()) {
                if (right.isEmpty()) {
                    return null;
                }
                long suffixLen = Long.parseLong(right);
                if (suffixLen <= 0) {
                    return null;
                }
                long start = Math.max(0L, totalSize - suffixLen);
                return new ByteRange(start, totalSize - 1);
            }
            long start = Long.parseLong(left);
            if (start < 0 || start >= totalSize) {
                return null;
            }
            long end = right.isEmpty() ? totalSize - 1 : Math.min(totalSize - 1, Long.parseLong(right));
            if (end < start) {
                return null;
            }
            return new ByteRange(start, end);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static final class RangeSliceInputStream extends FilterInputStream {
        private long remaining;

        RangeSliceInputStream(InputStream in, long offset, long length) throws IOException {
            super(in);
            this.remaining = length;
            in.skipNBytes(offset);
        }

        @Override
        public int read() throws IOException {
            if (remaining <= 0) {
                return -1;
            }
            int b = super.read();
            if (b != -1) {
                remaining--;
            }
            return b;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            if (remaining <= 0) {
                return -1;
            }
            int capped = (int) Math.min(len, remaining);
            int n = super.read(b, off, capped);
            if (n > 0) {
                remaining -= n;
            }
            return n;
        }
    }

    private static void deleteQuietly(Path file) {
        if (file != null) {
            try {
                Files.deleteIfExists(file);
            } catch (Exception ignored) {}
        }
    }
}
