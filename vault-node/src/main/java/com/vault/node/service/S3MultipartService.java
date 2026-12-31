package com.vault.node.service;

import com.vault.common.model.DurabilityTier;
import com.vault.node.election.NodeState;
import com.vault.node.model.MultipartPart;
import com.vault.node.model.MultipartPartId;
import com.vault.node.model.MultipartUpload;
import com.vault.node.repository.MultipartPartRepository;
import com.vault.node.repository.MultipartUploadRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.PushbackInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Manages S3 multipart uploads: UploadPart replicates each part directly as chunk(s) under
 * leader fencing and quorum replication, and CompleteMultipartUpload performs a metadata-only
 * commit into {@code object_chunks} + {@code objects} (zero reassembly copy).
 */
@Service
@Slf4j
public class S3MultipartService {

    private static final int MAX_PART_NUMBER = 10000;
    private static final Pattern SAFE_UPLOAD_ID = Pattern.compile("^[a-fA-F0-9]{16,64}$");

    public record PartDigestInfo(long decodedSize, String md5Hex, String sha256Hex) {}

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
    private final MetadataService metadataService;
    private final ReplicationService replicationService;
    private final NodeState nodeState;
    private final TransactionTemplate transactionTemplate;
    private final Path multipartRoot;
    private final long abortTtlHours;

    @Autowired(required = false)
    private ObjectProvider<GarbageCollector> garbageCollectorProvider;

    @Autowired(required = false)
    private com.vault.node.repository.ObjectChunkReplicaRepository objectChunkReplicaRepository;

    @jakarta.persistence.PersistenceContext
    private jakarta.persistence.EntityManager entityManager;

    private final TransactionTemplate requiresNewTransactionTemplate;

    @Autowired
    public S3MultipartService(
            MultipartUploadRepository uploadRepository,
            MultipartPartRepository partRepository,
            ObjectService objectService,
            S3CatalogService catalogService,
            UploadSpooler uploadSpooler,
            MetadataService metadataService,
            ReplicationService replicationService,
            NodeState nodeState,
            PlatformTransactionManager transactionManager,
            @Value("${vault.node.data-dir}") String dataDir,
            @Value("${vault.s3.multipart.abort-ttl-hours:24}") long abortTtlHours) throws IOException {
        this.uploadRepository = uploadRepository;
        this.partRepository = partRepository;
        this.objectService = objectService;
        this.catalogService = catalogService;
        this.uploadSpooler = uploadSpooler;
        this.metadataService = metadataService;
        this.replicationService = replicationService;
        this.nodeState = nodeState;
        this.transactionTemplate = new TransactionTemplate(transactionManager);
        this.requiresNewTransactionTemplate = new TransactionTemplate(transactionManager);
        this.requiresNewTransactionTemplate.setPropagationBehavior(
                org.springframework.transaction.TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        this.multipartRoot = Paths.get(dataDir, "multipart").toAbsolutePath().normalize();
        Files.createDirectories(this.multipartRoot);
        this.abortTtlHours = Math.max(1L, abortTtlHours);
    }

    public String initiateUpload(String bucket, String objectId, String contentType) {
        return initiateUpload(bucket, objectId, contentType, null);
    }

    public String initiateUpload(String bucket, String objectId, String contentType, String ownerCredentialId) {
        long term = nodeState.getCurrentTerm();
        long version = metadataService.claimVersion(
                objectId, 0L, MetadataService.PENDING_STREAM_CHECKSUM, term,
                DurabilityTier.STANDARD, uploadSpooler.getChunkSizeBytes(), 0, ownerCredentialId);
        String uploadId = transactionTemplate.execute(status -> {
            String id = UUID.randomUUID().toString().replace("-", "");
            MultipartUpload entity = new MultipartUpload();
            entity.setUploadId(id);
            entity.setObjectId(objectId);
            entity.setBucket(bucket);
            entity.setContentType(contentType != null && !contentType.isBlank()
                    ? contentType
                    : "application/octet-stream");
            entity.setStatus("IN_PROGRESS");
            entity.setVersion(version);
            entity.setTerm(term);
            entity.setNextChunkIndex(0);
            if (ownerCredentialId != null && !ownerCredentialId.isBlank()) {
                entity.setOwnerCredentialId(ownerCredentialId);
            }
            OffsetDateTime now = OffsetDateTime.now();
            entity.setCreatedAt(now);
            entity.setUpdatedAt(now);
            uploadRepository.saveAndFlush(entity);
            return id;
        });
        catalogService.ensureBucketNamespace(bucket);
        return uploadId;
    }

    public String stagePart(
            String objectId,
            String uploadId,
            int partNumber,
            Path spooledFile,
            long decodedSize,
            String md5Hex,
            String sha256Hex) throws IOException {
        try (InputStream is = Files.newInputStream(spooledFile)) {
            return stagePartStreaming(
                    objectId, uploadId, partNumber, is, () -> new PartDigestInfo(decodedSize, md5Hex, sha256Hex));
        }
    }

    /**
     * Streams a multipart part in bounded chunks (8 KB read buffer + at most 1 chunk temp file),
     * replicating each chunk directly under leader lease fencing and quorum W.
     */
    public String stagePartStreaming(
            String objectId,
            String uploadId,
            int partNumber,
            InputStream partInput,
            Supplier<PartDigestInfo> postEofDigestSupplier) throws IOException {
        if (partNumber < 1 || partNumber > MAX_PART_NUMBER) {
            throw new MultipartException(HttpStatus.BAD_REQUEST, "InvalidArgument",
                    "Part number must be between 1 and " + MAX_PART_NUMBER);
        }
        MultipartUpload upload = requireActiveUpload(uploadId, objectId);
        if (upload.getVersion() == null) {
            throw new IllegalStateException("Multipart upload " + uploadId + " is missing claimed object version");
        }
        long targetVersion = upload.getVersion();
        if (entityManager != null && entityManager.contains(upload)) {
            entityManager.detach(upload);
        }
        long term = nodeState.getCurrentTerm();

        byte[] sharedBuffer = new byte[UploadSpooler.STREAM_BUFFER_BYTES];
        MessageDigest partSha256 = newDigest("SHA-256");
        MessageDigest partMd5 = newDigest("MD5");
        java.security.DigestInputStream md5Input = new java.security.DigestInputStream(partInput, partMd5);
        PushbackInputStream pushback = new PushbackInputStream(md5Input, 1);

        long partTotalBytes = 0L;
        List<Integer> chunkIndices = new ArrayList<>();
        UploadSpooler.SpooledChunk currentChunk = null;
        try {
            while (true) {
                currentChunk = uploadSpooler.spoolNextChunk(
                        pushback, sharedBuffer, partTotalBytes, partSha256, "vault-mp-chunk-");
                partTotalBytes += currentChunk.sizeBytes();
                objectService.validateQuotaForKey(objectId, partTotalBytes);

                int chunkIdx = allocateNextChunkIndex(uploadId, objectId);
                metadataService.recordChunk(
                        objectId, targetVersion, chunkIdx,
                        currentChunk.sizeBytes(), currentChunk.sha256Hex(), term, chunkIdx);
                boolean hasMore = currentChunk.hasMoreBytes();
                Path chunkFile = currentChunk.file();
                String chunkSha = currentChunk.sha256Hex();
                currentChunk = null;
                replicationService.replicateChunkAndCleanup(
                        objectId, targetVersion, chunkIdx, DurabilityTier.STANDARD,
                        chunkFile, chunkSha, term);
                chunkIndices.add(chunkIdx);

                if (!hasMore) {
                    break;
                }
            }
        } finally {
            if (currentChunk != null) {
                try {
                    Files.deleteIfExists(currentChunk.file());
                } catch (IOException ignored) {}
            }
        }

        PartDigestInfo info = postEofDigestSupplier != null ? postEofDigestSupplier.get() : null;
        long finalSize = info != null ? info.decodedSize() : partTotalBytes;
        String finalMd5 = info != null && info.md5Hex() != null
                ? info.md5Hex()
                : HexFormat.of().formatHex(partMd5.digest());
        String finalSha = info != null && info.sha256Hex() != null
                ? info.sha256Hex()
                : HexFormat.of().formatHex(partSha256.digest());
        String chunkIndicesStr = encodeChunkIndices(chunkIndices);

        transactionTemplate.executeWithoutResult(status -> {
            MultipartUpload currentUpload = requireActiveUpload(uploadId, objectId);
            MultipartPartId partId = new MultipartPartId(uploadId, partNumber);
            MultipartPart part = partRepository.findById(partId).orElseGet(MultipartPart::new);
            part.setUploadId(uploadId);
            part.setPartNumber(partNumber);
            part.setSizeBytes(finalSize);
            part.setEtag(finalMd5);
            part.setSha256Hex(finalSha);
            part.setChunkIndices(chunkIndicesStr);
            part.setCreatedAt(OffsetDateTime.now());
            partRepository.saveAndFlush(part);

            uploadRepository.touchUpdatedAt(uploadId, OffsetDateTime.now());
        });
        return finalMd5;
    }

    private int allocateNextChunkIndex(String uploadId, String objectId) {
        Integer allocated = requiresNewTransactionTemplate.execute(status -> {
            MultipartUpload locked = uploadRepository.findByUploadIdForUpdate(uploadId)
                    .orElseThrow(() -> new MultipartException(
                            HttpStatus.NOT_FOUND, "NoSuchUpload", "The specified upload does not exist."));
            if (entityManager != null && entityManager.contains(locked)) {
                entityManager.refresh(locked);
            }
            if (!locked.getObjectId().equals(objectId) || !"IN_PROGRESS".equals(locked.getStatus())) {
                throw new MultipartException(
                        HttpStatus.NOT_FOUND, "NoSuchUpload", "The specified upload does not exist.");
            }
            int idx = locked.getNextChunkIndex() != null ? locked.getNextChunkIndex() : 0;
            locked.setNextChunkIndex(idx + 1);
            locked.setUpdatedAt(OffsetDateTime.now());
            uploadRepository.saveAndFlush(locked);
            return idx;
        });
        if (allocated == null) {
            throw new IllegalStateException("Failed to allocate chunk index for upload " + uploadId);
        }
        return allocated;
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

    /**
     * Metadata-only commit: orders the selected parts' already-replicated chunks, computes the
     * composite S3 multipart ETag ({@code <md5-of-md5s>-<N>}), and transitions {@code objects} from
     * {@code PENDING} to {@code ACTIVE} with ZERO reassembly copy.
     */
    public CompletedMultipartResult completeUpload(
            String bucket, String key, String objectId, String uploadId, byte[] xmlBody) throws Exception {
        MultipartUpload upload = requireActiveUpload(uploadId, objectId);
        if (entityManager != null && entityManager.contains(upload)) {
            entityManager.detach(upload);
        }
        try {
            objectService.assertNotRetentionLocked(objectId);
        } catch (RetentionPolicyViolationException e) {
            throw new MultipartException(HttpStatus.FORBIDDEN, "AccessDenied", e.getMessage());
        }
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
        List<Integer> orderedChunkIndices = new ArrayList<>();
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
            List<Integer> partChunks = decodeChunkIndices(staged.getChunkIndices());
            if (partChunks.isEmpty()) {
                throw new MultipartException(HttpStatus.BAD_REQUEST, "InvalidPart",
                        "Staged chunk metadata missing for part " + spec.partNumber());
            }
            orderedChunkIndices.addAll(partChunks);
            orderedParts.add(staged);
        }

        ByteArrayOutputStream concatPartMd5s = new ByteArrayOutputStream(orderedParts.size() * 16);
        MessageDigest wholeShaDigest = newDigest("SHA-256");
        for (MultipartPart part : orderedParts) {
            concatPartMd5s.writeBytes(HexFormat.of().parseHex(part.getEtag()));
            wholeShaDigest.update(part.getSha256Hex().getBytes(StandardCharsets.US_ASCII));
        }

        String compositeMd5 = HexFormat.of().formatHex(
                MessageDigest.getInstance("MD5").digest(concatPartMd5s.toByteArray()));
        String multipartEtag = compositeMd5 + "-" + orderedParts.size();
        String manifestSha256 = HexFormat.of().formatHex(wholeShaDigest.digest());

        long term = nodeState.getCurrentTerm();
        final long finalTotalSize = assembledTotalSize;
        objectService.validateQuotaForKey(objectId, finalTotalSize);

        // Lock multipart_uploads, commit metadata, transition COMPLETED, and clear parts atomically.
        // Snapshot unused retry chunk replicas before commit deletes object_chunks via ON DELETE CASCADE.
        List<com.vault.node.model.ObjectChunkReplica> orphanedRetryReplicas = transactionTemplate.execute(status -> {
            MultipartUpload current = uploadRepository.findByUploadIdForUpdate(uploadId)
                    .orElseThrow(() -> new MultipartException(
                            HttpStatus.NOT_FOUND, "NoSuchUpload",
                            "The specified multipart upload does not exist or has already completed/aborted."));
            if (entityManager != null && entityManager.contains(current)) {
                entityManager.refresh(current);
            }
            if (!"IN_PROGRESS".equals(current.getStatus()) || !current.getObjectId().equals(objectId)) {
                throw new MultipartException(
                        HttpStatus.NOT_FOUND, "NoSuchUpload",
                        "The specified multipart upload does not exist or has already completed/aborted.");
            }

            List<com.vault.node.model.ObjectChunkReplica> toDelete = new ArrayList<>();
            if (objectChunkReplicaRepository != null) {
                java.util.Set<Integer> selected = new java.util.HashSet<>(orderedChunkIndices);
                for (com.vault.node.model.ObjectChunkReplica cr :
                        objectChunkReplicaRepository.findByObjectIdAndVersion(objectId, current.getVersion())) {
                    if (!selected.contains(cr.getChunkIndex())) {
                        toDelete.add(cr);
                    }
                }
            }

            metadataService.commitMultipartChunkedVersion(
                    objectId,
                    current.getVersion(),
                    orderedChunkIndices,
                    finalTotalSize,
                    manifestSha256,
                    uploadSpooler.getChunkSizeBytes(),
                    current.getContentType(),
                    multipartEtag,
                    term);

            current.setStatus("COMPLETED");
            current.setUpdatedAt(OffsetDateTime.now());
            uploadRepository.saveAndFlush(current);
            partRepository.deleteByUploadId(uploadId);
            return toDelete;
        });

        if (orphanedRetryReplicas != null && !orphanedRetryReplicas.isEmpty()) {
            GarbageCollector gc = garbageCollectorProvider != null ? garbageCollectorProvider.getIfAvailable() : null;
            if (gc != null) {
                gc.purgeOrphanedChunkFiles(orphanedRetryReplicas);
            }
        }
        catalogService.ensureBucketNamespace(bucket);
        deleteDirectoryQuietly(resolveSafeUploadDir(uploadId));

        return new CompletedMultipartResult(bucket, key, multipartEtag);
    }

    public void abortUpload(String objectId, String uploadId) {
        Long rolledBackVersion = transactionTemplate.execute(status -> {
            MultipartUpload upload = requireActiveUpload(uploadId, objectId);
            upload.setStatus("ABORTED");
            upload.setUpdatedAt(OffsetDateTime.now());
            uploadRepository.saveAndFlush(upload);
            partRepository.deleteByUploadId(uploadId);
            if (upload.getVersion() != null) {
                metadataService.rollbackVersion(upload.getObjectId(), upload.getVersion());
            }
            return upload.getVersion();
        });
        if (rolledBackVersion != null) {
            purgeMultipartChunksQuietly(objectId, rolledBackVersion);
        }
        deleteDirectoryQuietly(resolveSafeUploadDir(uploadId));
    }

    /**
     * Marks abandoned IN_PROGRESS multipart uploads as ABORTED, marks their PENDING object version
     * FAILED, and immediately purges staged physical chunks + metadata rows.
     */
    public int cleanupAbandonedUploads() {
        OffsetDateTime cutoff = OffsetDateTime.now().minusHours(abortTtlHours);
        List<MultipartUpload> expired = uploadRepository.findByStatusAndUpdatedAtBefore("IN_PROGRESS", cutoff);
        int cleaned = 0;
        for (MultipartUpload candidate : expired) {
            try {
                Long abortedVersion = transactionTemplate.execute(status -> {
                    MultipartUpload locked = uploadRepository.findByUploadIdForUpdate(candidate.getUploadId()).orElse(null);
                    if (locked == null) {
                        return null;
                    }
                    if (entityManager != null && entityManager.contains(locked)) {
                        entityManager.refresh(locked);
                    }
                    if (!"IN_PROGRESS".equals(locked.getStatus())) {
                        return null;
                    }
                    locked.setStatus("ABORTED");
                    locked.setUpdatedAt(OffsetDateTime.now());
                    uploadRepository.saveAndFlush(locked);
                    partRepository.deleteByUploadId(locked.getUploadId());
                    if (locked.getVersion() != null) {
                        metadataService.rollbackVersion(locked.getObjectId(), locked.getVersion());
                    }
                    return locked.getVersion();
                });
                if (abortedVersion == null) {
                    continue;
                }
                purgeMultipartChunksQuietly(candidate.getObjectId(), abortedVersion);
                deleteDirectoryQuietly(resolveSafeUploadDir(candidate.getUploadId()));
                cleaned++;
                log.info("GC: Aborted and cleaned expired multipart upload {} (v{}) for {}",
                        candidate.getUploadId(), abortedVersion, candidate.getObjectId());
            } catch (Exception e) {
                log.error("GC: Failed to clean expired multipart upload {}: {}", candidate.getUploadId(), e.getMessage());
            }
        }
        return cleaned;
    }

    private void purgeMultipartChunksQuietly(String objectId, long version) {
        GarbageCollector gc = garbageCollectorProvider != null ? garbageCollectorProvider.getIfAvailable() : null;
        if (gc != null) {
            try {
                gc.purgeVersionNow(objectId, version);
            } catch (Exception e) {
                log.warn("Immediate chunk purge failed after multipart abort for {} v{}; GC sweep will retry: {}",
                        objectId, version, e.getMessage());
            }
        }
    }

    private static MessageDigest newDigest(String algorithm) {
        try {
            return MessageDigest.getInstance(algorithm);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(algorithm + " unavailable", e);
        }
    }

    private static String encodeChunkIndices(List<Integer> indices) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < indices.size(); i++) {
            if (i > 0) sb.append(',');
            sb.append(indices.get(i));
        }
        return sb.toString();
    }

    private static List<Integer> decodeChunkIndices(String raw) {
        if (raw == null || raw.isBlank()) {
            return List.of();
        }
        String[] parts = raw.split(",");
        List<Integer> out = new ArrayList<>(parts.length);
        for (String p : parts) {
            String t = p.trim();
            if (!t.isEmpty()) {
                out.add(Integer.parseInt(t));
            }
        }
        return out;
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
