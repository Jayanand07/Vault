package com.vault.node.service;

import com.vault.common.model.DurabilityTier;
import com.vault.node.model.MultipartPart;
import com.vault.node.model.MultipartPartId;
import com.vault.node.model.MultipartUpload;
import com.vault.node.repository.MultipartPartRepository;
import com.vault.node.repository.MultipartUploadRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Manages S3 multipart uploads: staged part files under {@code <data-dir>/multipart/},
 * database state ({@code multipart_uploads}, {@code multipart_parts}), deterministic leader-fenced
 * assembly + replication, composite ETag computation, and abandoned-upload GC cleanup.
 */
@Service
@Slf4j
public class S3MultipartService {

    private static final int BUFFER_SIZE = 64 * 1024;
    private static final int MAX_PART_NUMBER = 10000;
    private static final Pattern SAFE_UPLOAD_ID = Pattern.compile("^[a-fA-F0-9]{16,64}$");

    public static final class MultipartException extends RuntimeException {
        private final HttpStatus status;
        private final String s3Code;

        public MultipartException(HttpStatus status, String s3Code, String message) {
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

    public record CompletedPartSpec(int partNumber, String etag) {}

    public record CompletedMultipartResult(String bucket, String key, String etag) {}

    public record ListPartsResultView(
            String bucket,
            String key,
            String uploadId,
            int partNumberMarker,
            int nextPartNumberMarker,
            int maxParts,
            boolean truncated,
            List<MultipartPart> parts) {}

    private final MultipartUploadRepository uploadRepository;
    private final MultipartPartRepository partRepository;
    private final ObjectService objectService;
    private final S3CatalogService catalogService;
    private final UploadSpooler uploadSpooler;
    private final Path multipartRoot;
    private final long abortTtlHours;

    public S3MultipartService(
            MultipartUploadRepository uploadRepository,
            MultipartPartRepository partRepository,
            ObjectService objectService,
            S3CatalogService catalogService,
            UploadSpooler uploadSpooler,
            @Value("${vault.node.data-dir}") String dataDir,
            @Value("${vault.s3.multipart.abort-ttl-hours:24}") long abortTtlHours) throws IOException {
        this.uploadRepository = uploadRepository;
        this.partRepository = partRepository;
        this.objectService = objectService;
        this.catalogService = catalogService;
        this.uploadSpooler = uploadSpooler;
        this.multipartRoot = Paths.get(dataDir, "multipart").toAbsolutePath().normalize();
        Files.createDirectories(this.multipartRoot);
        this.abortTtlHours = Math.max(1L, abortTtlHours);
    }

    @Transactional
    public String initiateUpload(String bucket, String objectId, String contentType) {
        String uploadId = UUID.randomUUID().toString().replace("-", "");
        MultipartUpload entity = new MultipartUpload();
        entity.setUploadId(uploadId);
        entity.setObjectId(objectId);
        entity.setBucket(bucket);
        entity.setContentType(contentType != null && !contentType.isBlank()
                ? contentType
                : "application/octet-stream");
        entity.setStatus("IN_PROGRESS");
        OffsetDateTime now = OffsetDateTime.now();
        entity.setCreatedAt(now);
        entity.setUpdatedAt(now);
        uploadRepository.saveAndFlush(entity);
        catalogService.ensureBucketNamespace(bucket);
        return uploadId;
    }

    @Transactional
    public String stagePart(
            String objectId,
            String uploadId,
            int partNumber,
            Path spooledFile,
            long decodedSize,
            String md5Hex,
            String sha256Hex) throws IOException {
        if (partNumber < 1 || partNumber > MAX_PART_NUMBER) {
            throw new MultipartException(HttpStatus.BAD_REQUEST, "InvalidArgument",
                    "Part number must be between 1 and " + MAX_PART_NUMBER);
        }
        MultipartUpload upload = requireActiveUpload(uploadId, objectId);

        Path dir = resolveSafeUploadDir(uploadId);
        Files.createDirectories(dir);
        Path targetPart = dir.resolve("part-" + partNumber + ".part");
        Path stagingTmp = dir.resolve("part-" + partNumber + "." + UUID.randomUUID() + ".tmp");
        try {
            Files.copy(spooledFile, stagingTmp, StandardCopyOption.REPLACE_EXISTING);
            Files.move(stagingTmp, targetPart, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(stagingTmp);
        }

        MultipartPartId partId = new MultipartPartId(uploadId, partNumber);
        MultipartPart part = partRepository.findById(partId).orElseGet(MultipartPart::new);
        part.setUploadId(uploadId);
        part.setPartNumber(partNumber);
        part.setSizeBytes(decodedSize);
        part.setEtag(md5Hex);
        part.setSha256Hex(sha256Hex);
        part.setCreatedAt(OffsetDateTime.now());
        partRepository.saveAndFlush(part);

        upload.setUpdatedAt(OffsetDateTime.now());
        uploadRepository.saveAndFlush(upload);
        return md5Hex;
    }

    @Transactional(readOnly = true)
    public ListPartsResultView listParts(
            String bucket, String key, String objectId, String uploadId, int marker, int maxParts) {
        requireActiveUpload(uploadId, objectId);
        int clampedMax = Math.max(1, Math.min(maxParts, MAX_PART_NUMBER));
        List<MultipartPart> all = partRepository.findByUploadIdOrderByPartNumberAsc(uploadId);
        List<MultipartPart> filtered = all.stream()
                .filter(p -> p.getPartNumber() > marker)
                .toList();
        boolean truncated = filtered.size() > clampedMax;
        List<MultipartPart> page = truncated ? filtered.subList(0, clampedMax) : filtered;
        int nextMarker = page.isEmpty() ? marker : page.get(page.size() - 1).getPartNumber();
        return new ListPartsResultView(bucket, key, uploadId, marker, nextMarker, clampedMax, truncated, page);
    }

    // Note: Intentionally NOT @Transactional so claimVersion commits PENDING metadata before async peer replication.
    public CompletedMultipartResult completeUpload(
            String bucket, String key, String objectId, String uploadId, byte[] xmlBody) throws Exception {
        MultipartUpload upload = requireActiveUpload(uploadId, objectId);
        List<CompletedPartSpec> requested = parseCompleteXml(xmlBody);
        if (requested.isEmpty()) {
            throw new MultipartException(HttpStatus.BAD_REQUEST, "MalformedXML",
                    "CompleteMultipartUpload requires at least one Part element");
        }

        List<MultipartPart> stagedParts = partRepository.findByUploadIdOrderByPartNumberAsc(uploadId);
        Map<Integer, MultipartPart> byPartNum = new HashMap<>(stagedParts.size());
        for (MultipartPart sp : stagedParts) {
            byPartNum.put(sp.getPartNumber(), sp);
        }

        int prevNum = 0;
        List<MultipartPart> orderedParts = new ArrayList<>(requested.size());
        long assembledTotalSize = 0L;
        for (CompletedPartSpec spec : requested) {
            if (spec.partNumber() <= prevNum) {
                throw new MultipartException(HttpStatus.BAD_REQUEST, "InvalidPartOrder",
                        "The list of parts was not in ascending order.");
            }
            prevNum = spec.partNumber();
            MultipartPart staged = byPartNum.get(spec.partNumber());
            if (staged == null) {
                throw new MultipartException(HttpStatus.BAD_REQUEST, "InvalidPart",
                        "One or more of the specified parts could not be found.");
            }
            String reqEtag = normalizeEtag(spec.etag());
            if (reqEtag == null || !reqEtag.equalsIgnoreCase(staged.getEtag())) {
                throw new MultipartException(HttpStatus.BAD_REQUEST, "InvalidPart",
                        "Specified ETag did not match part " + spec.partNumber());
            }
            assembledTotalSize += staged.getSizeBytes();
            if (assembledTotalSize > uploadSpooler.getMaxObjectSizeBytes()) {
                throw new UploadSpooler.PayloadTooLargeException(
                        "Assembled multipart object exceeds maximum allowed size of "
                                + uploadSpooler.getMaxObjectSizeBytes() + " bytes.");
            }
            orderedParts.add(staged);
        }

        Path uploadDir = resolveSafeUploadDir(uploadId);
        Path assembledFile = Files.createTempFile("vault-s3-mp-assembled-", ".tmp");
        try {
            ByteArrayOutputStream concatPartMd5s = new ByteArrayOutputStream(orderedParts.size() * 16);
            byte[] buf = new byte[BUFFER_SIZE];

            try (OutputStream out = Files.newOutputStream(
                    assembledFile, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
                for (MultipartPart part : orderedParts) {
                    Path partFile = uploadDir.resolve("part-" + part.getPartNumber() + ".part");
                    if (!Files.isRegularFile(partFile)) {
                        throw new MultipartException(HttpStatus.BAD_REQUEST, "InvalidPart",
                                "Staged data missing for part " + part.getPartNumber());
                    }
                    try (InputStream in = Files.newInputStream(partFile)) {
                        int read;
                        while ((read = in.read(buf)) != -1) {
                            out.write(buf, 0, read);
                        }
                    }
                    concatPartMd5s.writeBytes(HexFormat.of().parseHex(part.getEtag()));
                }
                out.flush();
            }

            String compositeMd5 = HexFormat.of().formatHex(
                    MessageDigest.getInstance("MD5").digest(concatPartMd5s.toByteArray()));
            String multipartEtag = compositeMd5 + "-" + orderedParts.size();

            ObjectService.withWriteMetadata(
                    upload.getContentType(),
                    multipartEtag,
                    () -> objectService.put(objectId, assembledFile, DurabilityTier.STANDARD));

            upload.setStatus("COMPLETED");
            upload.setUpdatedAt(OffsetDateTime.now());
            uploadRepository.saveAndFlush(upload);
            partRepository.deleteByUploadId(uploadId);
            deleteDirectoryQuietly(uploadDir);
            catalogService.ensureBucketNamespace(bucket);

            return new CompletedMultipartResult(bucket, key, multipartEtag);
        } finally {
            Files.deleteIfExists(assembledFile);
        }
    }

    @Transactional
    public void abortUpload(String objectId, String uploadId) {
        MultipartUpload upload = requireActiveUpload(uploadId, objectId);
        upload.setStatus("ABORTED");
        upload.setUpdatedAt(OffsetDateTime.now());
        uploadRepository.saveAndFlush(upload);
        partRepository.deleteByUploadId(uploadId);
        deleteDirectoryQuietly(resolveSafeUploadDir(uploadId));
    }

    /**
     * Marks abandoned IN_PROGRESS multipart uploads as ABORTED and removes staged local files.
     * Invoked on the leader during {@link GarbageCollector#sweep()}.
     */
    @Transactional
    public int cleanupAbandonedUploads() {
        OffsetDateTime cutoff = OffsetDateTime.now().minusHours(abortTtlHours);
        List<MultipartUpload> expired = uploadRepository.findByStatusAndUpdatedAtBefore("IN_PROGRESS", cutoff);
        int cleaned = 0;
        for (MultipartUpload upload : expired) {
            try {
                upload.setStatus("ABORTED");
                upload.setUpdatedAt(OffsetDateTime.now());
                uploadRepository.saveAndFlush(upload);
                partRepository.deleteByUploadId(upload.getUploadId());
                deleteDirectoryQuietly(resolveSafeUploadDir(upload.getUploadId()));
                cleaned++;
                log.info("GC: Aborted and cleaned expired multipart upload {} for {}",
                        upload.getUploadId(), upload.getObjectId());
            } catch (Exception e) {
                log.error("GC: Failed to clean expired multipart upload {}: {}", upload.getUploadId(), e.getMessage());
            }
        }
        return cleaned;
    }

    private MultipartUpload requireActiveUpload(String uploadId, String objectId) {
        if (uploadId == null || !SAFE_UPLOAD_ID.matcher(uploadId.trim()).matches()) {
            throw new MultipartException(HttpStatus.NOT_FOUND, "NoSuchUpload",
                    "The specified multipart upload does not exist.");
        }
        MultipartUpload upload = uploadRepository.findById(uploadId.trim()).orElse(null);
        if (upload == null || !"IN_PROGRESS".equals(upload.getStatus()) || !upload.getObjectId().equals(objectId)) {
            throw new MultipartException(HttpStatus.NOT_FOUND, "NoSuchUpload",
                    "The specified multipart upload does not exist or has already completed/aborted.");
        }
        return upload;
    }

    private Path resolveSafeUploadDir(String uploadId) {
        String trimmed = uploadId.trim();
        if (!SAFE_UPLOAD_ID.matcher(trimmed).matches()) {
            throw new IllegalArgumentException("Invalid uploadId");
        }
        Path resolved = multipartRoot.resolve(trimmed).normalize();
        if (!resolved.startsWith(multipartRoot)) {
            throw new IllegalArgumentException("Invalid uploadId path");
        }
        return resolved;
    }

    public static List<CompletedPartSpec> parseCompleteXml(byte[] xmlBytes) {
        if (xmlBytes == null || xmlBytes.length == 0) {
            return List.of();
        }
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
            factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            factory.setXIncludeAware(false);
            factory.setExpandEntityReferences(false);
            Document doc = factory.newDocumentBuilder().parse(new ByteArrayInputStream(xmlBytes));
            NodeList partNodes = doc.getElementsByTagName("Part");
            List<CompletedPartSpec> specs = new ArrayList<>(partNodes.getLength());
            for (int i = 0; i < partNodes.getLength(); i++) {
                Element el = (Element) partNodes.item(i);
                String numStr = childText(el, "PartNumber");
                String etagStr = childText(el, "ETag");
                if (numStr == null || etagStr == null) {
                    throw new MultipartException(HttpStatus.BAD_REQUEST, "MalformedXML",
                            "Part element missing PartNumber or ETag");
                }
                int partNum = Integer.parseInt(numStr.trim());
                specs.add(new CompletedPartSpec(partNum, etagStr));
            }
            return specs;
        } catch (MultipartException e) {
            throw e;
        } catch (Exception e) {
            throw new MultipartException(HttpStatus.BAD_REQUEST, "MalformedXML",
                    "The XML you provided was not well-formed or did not validate against our published schema");
        }
    }

    private static String childText(Element parent, String tag) {
        NodeList nodes = parent.getElementsByTagName(tag);
        if (nodes.getLength() == 0) {
            return null;
        }
        return nodes.item(0).getTextContent();
    }

    private static String normalizeEtag(String raw) {
        if (raw == null) {
            return null;
        }
        String t = raw.trim();
        if (t.length() >= 2 && t.startsWith("\"") && t.endsWith("\"")) {
            t = t.substring(1, t.length() - 1).trim();
        }
        return t.toLowerCase(Locale.ROOT);
    }

    private static void deleteDirectoryQuietly(Path dir) {
        if (dir == null || !Files.exists(dir)) {
            return;
        }
        try (Stream<Path> walk = Files.walk(dir)) {
            walk.sorted(Comparator.reverseOrder()).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException ignored) {}
            });
        } catch (IOException ignored) {}
    }
}
