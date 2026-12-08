package com.vault.node.service;

import com.vault.common.exception.StaleLeaderException;
import com.vault.common.model.DurabilityTier;
import com.vault.common.model.ObjectStatus;
import com.vault.node.model.ObjectMeta;
import com.vault.node.model.ObjectMetaId;
import com.vault.node.repository.ElectionRepository;
import com.vault.node.repository.ObjectMetaRepository;
import com.vault.node.security.MetadataIntegrityService;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class MetadataService {

    private final ObjectMetaRepository objectMetaRepository;
    private final ElectionRepository electionRepository;
    private final NodeRegistryService nodeRegistryService;
    private final MetadataIntegrityService metadataIntegrityService;

    @Transactional(isolation = Isolation.SERIALIZABLE)
    public long claimVersion(String objectId, long size, String checksum, long term, DurabilityTier tier) {
        UUID selfId = nodeRegistryService.getSelfNodeId();
        if (!electionRepository.verifyAndFenceLeaderLease(selfId, term)) {
            throw new StaleLeaderException(
                    "Node " + selfId + " does not hold an active leader lease for term " + term);
        }

        // Find latest version across ALL statuses to determine next version and verify its integrity
        Optional<ObjectMeta> maxVersion = objectMetaRepository.findFirstByObjectIdOrderByVersionDesc(objectId);
        maxVersion.ifPresent(metadataIntegrityService::verifyOrThrow);
        long newVersion = maxVersion.map(m -> m.getVersion() + 1).orElse(1L);

        // Insert PENDING metadata row via explicit INSERT (Persistable.isNew() = true)
        ObjectMeta meta = new ObjectMeta();
        meta.setObjectId(objectId);
        meta.setVersion(newVersion);
        meta.setSizeBytes(size);
        meta.setChecksumSha256(checksum);
        meta.setTerm(term);
        meta.setDurabilityTier(tier);
        meta.setStatus(ObjectStatus.PENDING);
        meta.normalizeCreatedAt();
        metadataIntegrityService.sign(meta);
        meta.markNew();

        objectMetaRepository.save(meta);
        objectMetaRepository.flush();

        return newVersion;
    }

    @Transactional
    public void commitVersion(String objectId, long version) {
        commitWithFencing(objectId, version, ObjectStatus.ACTIVE, null, null);
    }

    @Transactional
    public void commitVersion(String objectId, long version, String contentType, String etag) {
        commitWithFencing(objectId, version, ObjectStatus.ACTIVE, contentType, etag);
    }

    @Transactional
    public void commitTombstone(String objectId, long version) {
        commitWithFencing(objectId, version, ObjectStatus.TOMBSTONED, null, null);
    }

    private void commitWithFencing(
            String objectId, long version, ObjectStatus targetStatus, String contentType, String etag) {
        ObjectMetaId id = new ObjectMetaId(objectId, version);
        ObjectMeta meta = objectMetaRepository.findById(id)
                .orElseThrow(() -> new IllegalStateException("ObjectMeta not found for " + objectId + " v" + version));
        metadataIntegrityService.verifyOrThrow(meta);
        if (meta.getStatus() != ObjectStatus.PENDING) {
            throw new IllegalStateException(
                    "Cannot transition " + objectId + " v" + version + " from " + meta.getStatus() + " to " + targetStatus);
        }
        UUID selfId = nodeRegistryService.getSelfNodeId();
        if (!electionRepository.verifyAndFenceLeaderLease(selfId, meta.getTerm())) {
            throw new StaleLeaderException(
                    "Stale leader or expired lease when committing " + objectId + " v" + version
                            + " for term " + meta.getTerm());
        }
        if (contentType != null && !contentType.isBlank()) {
            meta.setContentType(contentType);
        }
        if (etag != null && !etag.isBlank()) {
            meta.setEtag(etag);
        }
        meta.setStatus(targetStatus);
        metadataIntegrityService.sign(meta);
        objectMetaRepository.save(meta);
    }

    @Transactional
    public void rollbackVersion(String objectId, long version) {
        ObjectMetaId id = new ObjectMetaId(objectId, version);
        objectMetaRepository.findById(id).ifPresent(meta -> {
            metadataIntegrityService.verifyOrThrow(meta);
            if (meta.getStatus() == ObjectStatus.PENDING) {
                meta.setStatus(ObjectStatus.FAILED);
                metadataIntegrityService.sign(meta);
                objectMetaRepository.save(meta);
            }
        });
    }

    @Transactional(readOnly = true)
    public ObjectMeta findLatestActive(String objectId) {
        Optional<ObjectMeta> latest = objectMetaRepository.findFirstByObjectIdAndStatusInOrderByVersionDesc(
                objectId, List.of(ObjectStatus.ACTIVE, ObjectStatus.TOMBSTONED));
        if (latest.isEmpty()) {
            return null;
        }
        ObjectMeta meta = latest.get();
        metadataIntegrityService.verifyOrThrow(meta);
        return meta.getStatus() == ObjectStatus.ACTIVE ? meta : null;
    }

    @Transactional(readOnly = true)
    public List<ObjectMeta> findAllActive() {
        List<ObjectMeta> results = objectMetaRepository.findByStatusOnlyLatest(ObjectStatus.ACTIVE);
        for (ObjectMeta meta : results) {
            metadataIntegrityService.verifyOrThrow(meta);
        }
        return results;
    }

    @Transactional(readOnly = true)
    public org.springframework.data.domain.Page<ObjectMeta> listObjects(String prefix, int limit) {
        String escapedPrefix = com.vault.common.util.ObjectKey.escapeLikePrefix(prefix);
        org.springframework.data.domain.Page<ObjectMeta> page = objectMetaRepository
                .findByObjectIdStartingWithAndStatusOnlyLatest(
                        escapedPrefix,
                        ObjectStatus.ACTIVE,
                        org.springframework.data.domain.PageRequest.of(0, limit > 0 ? limit : 100));
        for (ObjectMeta meta : page.getContent()) {
            metadataIntegrityService.verifyOrThrow(meta);
        }
        return page;
    }
}
