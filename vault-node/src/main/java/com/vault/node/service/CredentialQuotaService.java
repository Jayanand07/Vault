package com.vault.node.service;

import com.vault.node.model.CredentialUsage;
import com.vault.node.repository.CredentialUsageRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.Optional;

/**
 * Enforces and accounts for per-credential total stored bytes in PostgreSQL ({@code credential_usage}).
 * Tracks both committed {@code used_bytes} and in-flight {@code reserved_bytes} so concurrent uploads,
 * retries, mid-chunk failures, multipart aborts, and background GC keep quota state exact.
 */
@Service
@Slf4j
public class CredentialQuotaService {

    private final CredentialUsageRepository credentialUsageRepository;

    @Value("${vault.storage.max-per-credential-bytes:21474836480}")
    private long defaultMaxPerCredentialBytes = 20L * 1024L * 1024L * 1024L;

    public CredentialQuotaService(CredentialUsageRepository credentialUsageRepository) {
        this.credentialUsageRepository = credentialUsageRepository;
    }

    public long getDefaultMaxPerCredentialBytes() {
        return defaultMaxPerCredentialBytes;
    }

    public void setDefaultMaxPerCredentialBytes(long defaultMaxPerCredentialBytes) {
        this.defaultMaxPerCredentialBytes = defaultMaxPerCredentialBytes;
    }

    /**
     * Pre-flight quota check for known incoming payload size before streaming begins.
     * Does not mutate balances.
     */
    @Transactional(readOnly = true)
    public void checkAvailable(String credentialId, long incomingBytes) {
        if (!isTrackableCredential(credentialId) || incomingBytes <= 0) {
            return;
        }
        Optional<CredentialUsage> existing = credentialUsageRepository.findById(credentialId);
        long limit = existing.map(this::resolveLimit).orElse(defaultMaxPerCredentialBytes);
        if (limit <= 0) {
            return;
        }
        long currentUsed = existing.map(CredentialUsage::getUsedBytes).orElse(0L);
        long currentReserved = existing.map(CredentialUsage::getReservedBytes).orElse(0L);
        if (currentUsed + currentReserved + incomingBytes > limit) {
            throw new UploadSpooler.StorageQuotaExceededException(
                    "Per-credential storage quota exceeded for credential '" + credentialId
                            + "': used=" + currentUsed + ", reserved=" + currentReserved
                            + ", requested=" + incomingBytes + ", quota=" + limit + " bytes.");
        }
    }

    /**
     * Atomically reserves {@code deltaBytes} against {@code reserved_bytes} for an in-flight upload
     * (single-file PENDING claim or per-chunk stream/multipart increment).
     */
    @Transactional(propagation = Propagation.REQUIRED)
    public void reserve(String credentialId, long deltaBytes) {
        if (!isTrackableCredential(credentialId) || deltaBytes <= 0) {
            return;
        }
        CredentialUsage row = lockOrCreateRow(credentialId);
        long limit = resolveLimit(row);
        long projected = row.getUsedBytes() + row.getReservedBytes() + deltaBytes;
        if (limit > 0 && projected > limit) {
            throw new UploadSpooler.StorageQuotaExceededException(
                    "Per-credential storage quota exceeded for credential '" + credentialId
                            + "': used=" + row.getUsedBytes() + ", reserved=" + row.getReservedBytes()
                            + ", requested=" + deltaBytes + ", quota=" + limit + " bytes.");
        }
        row.setReservedBytes(row.getReservedBytes() + deltaBytes);
        row.setUpdatedAt(nowUtc());
        credentialUsageRepository.saveAndFlush(row);
    }

    /**
     * Converts reserved bytes into committed {@code used_bytes} on ACTIVE commit.
     * Supports multipart partial selection (where unused retry parts are dropped before commit).
     */
    @Transactional(propagation = Propagation.REQUIRED)
    public void commitUsage(String credentialId, long previouslyReservedBytes, long finalCommittedBytes) {
        if (!isTrackableCredential(credentialId)) {
            return;
        }
        long safeCommitted = Math.max(0L, finalCommittedBytes);
        long safeReserved = Math.max(0L, previouslyReservedBytes);
        if (safeCommitted == 0L && safeReserved == 0L) {
            return;
        }
        CredentialUsage row = lockOrCreateRow(credentialId);
        long remainingReserved = Math.max(0L, row.getReservedBytes() - safeReserved);
        long limit = resolveLimit(row);
        if (limit > 0 && row.getUsedBytes() + remainingReserved + safeCommitted > limit) {
            throw new UploadSpooler.StorageQuotaExceededException(
                    "Per-credential storage quota exceeded at commit for credential '" + credentialId
                            + "': used=" + row.getUsedBytes() + ", remainingReserved=" + remainingReserved
                            + ", committing=" + safeCommitted + ", quota=" + limit + " bytes.");
        }
        row.setReservedBytes(remainingReserved);
        row.setUsedBytes(row.getUsedBytes() + safeCommitted);
        row.setUpdatedAt(nowUtc());
        credentialUsageRepository.saveAndFlush(row);
    }

    /**
     * Releases previously reserved bytes immediately on rollback ({@code PENDING -> FAILED}),
     * {@code AbortMultipartUpload}, or abandoned multipart cleanup.
     */
    @Transactional(propagation = Propagation.REQUIRED)
    public void releaseReservation(String credentialId, long reservedBytesToRelease) {
        if (!isTrackableCredential(credentialId) || reservedBytesToRelease <= 0) {
            return;
        }
        credentialUsageRepository.findByCredentialIdForUpdate(credentialId).ifPresent(row -> {
            long updated = Math.max(0L, row.getReservedBytes() - reservedBytesToRelease);
            row.setReservedBytes(updated);
            row.setUpdatedAt(nowUtc());
            credentialUsageRepository.saveAndFlush(row);
        });
    }

    /**
     * Decrements committed {@code used_bytes} when an {@code ACTIVE} version (superseded or tombstoned prior)
     * is permanently deleted by Garbage Collection.
     */
    @Transactional(propagation = Propagation.REQUIRED)
    public void releaseCommittedOnGc(String credentialId, long committedBytes) {
        if (!isTrackableCredential(credentialId) || committedBytes <= 0) {
            return;
        }
        credentialUsageRepository.findByCredentialIdForUpdate(credentialId).ifPresent(row -> {
            long updated = Math.max(0L, row.getUsedBytes() - committedBytes);
            row.setUsedBytes(updated);
            row.setUpdatedAt(nowUtc());
            credentialUsageRepository.saveAndFlush(row);
        });
    }

    @Transactional(readOnly = true)
    public Optional<CredentialUsage> getUsage(String credentialId) {
        if (!isTrackableCredential(credentialId)) {
            return Optional.empty();
        }
        return credentialUsageRepository.findById(credentialId);
    }

    @Transactional
    public CredentialUsage setQuotaBytes(String credentialId, Long quotaBytes) {
        if (!isTrackableCredential(credentialId)) {
            throw new IllegalArgumentException("Invalid credentialId");
        }
        CredentialUsage row = lockOrCreateRow(credentialId);
        row.setQuotaBytes(quotaBytes);
        row.setUpdatedAt(nowUtc());
        return credentialUsageRepository.saveAndFlush(row);
    }

    private CredentialUsage lockOrCreateRow(String credentialId) {
        Optional<CredentialUsage> locked = credentialUsageRepository.findByCredentialIdForUpdate(credentialId);
        if (locked.isPresent()) {
            return locked.get();
        }
        try {
            CredentialUsage created = new CredentialUsage();
            created.setCredentialId(credentialId);
            created.setUsedBytes(0L);
            created.setReservedBytes(0L);
            created.setUpdatedAt(nowUtc());
            return credentialUsageRepository.saveAndFlush(created);
        } catch (DataIntegrityViolationException concurrentInsert) {
            return credentialUsageRepository.findByCredentialIdForUpdate(credentialId)
                    .orElseThrow(() -> concurrentInsert);
        }
    }

    private long resolveLimit(CredentialUsage row) {
        if (row.getQuotaBytes() != null) {
            return row.getQuotaBytes();
        }
        return defaultMaxPerCredentialBytes;
    }

    private static boolean isTrackableCredential(String credentialId) {
        return credentialId != null && !credentialId.isBlank();
    }

    private static OffsetDateTime nowUtc() {
        return OffsetDateTime.now(ZoneOffset.UTC).truncatedTo(ChronoUnit.MICROS);
    }
}
