package com.vault.node.service;

import com.vault.node.model.CredentialUsage;
import com.vault.node.repository.CredentialUsageRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.Optional;

/**
 * Enforces and accounts for per-credential total stored bytes in PostgreSQL ({@code credential_usage}).
 * Tracks both committed {@code used_bytes} and in-flight {@code reserved_bytes} so concurrent uploads,
 * retries, mid-chunk failures, multipart aborts, and background GC keep quota state exact without
 * holding row locks inside outer SERIALIZABLE object-version claim transactions.
 */
@Service
@Slf4j
public class CredentialQuotaService {

    private final CredentialUsageRepository credentialUsageRepository;
    private PlatformTransactionManager transactionManager;
    private Boolean postgresDialect;

    @Value("${vault.storage.max-per-credential-bytes:21474836480}")
    private long defaultMaxPerCredentialBytes = 20L * 1024L * 1024L * 1024L;

    public CredentialQuotaService(CredentialUsageRepository credentialUsageRepository) {
        this.credentialUsageRepository = credentialUsageRepository;
    }

    @Autowired(required = false)
    public void setTransactionManager(PlatformTransactionManager transactionManager) {
        this.transactionManager = transactionManager;
    }

    @Autowired(required = false)
    public void setDataSource(javax.sql.DataSource dataSource) {
        if (dataSource == null) {
            return;
        }
        try (java.sql.Connection conn = dataSource.getConnection()) {
            String product = conn.getMetaData().getDatabaseProductName();
            this.postgresDialect = product != null && product.toLowerCase(java.util.Locale.ROOT).contains("postgresql");
        } catch (Exception e) {
            log.debug("Could not detect database dialect for credential_usage upsert; defaulting to PostgreSQL syntax: {}",
                    e.getMessage());
            this.postgresDialect = Boolean.TRUE;
        }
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
     * Ensures a {@code credential_usage} tracking row exists for {@code credentialId} before any transactional
     * multipart/chunk commit runs, preventing nested {@code REQUIRES_NEW} creation inside active transactions.
     */
    public void ensureInitialized(String credentialId) {
        if (!isTrackableCredential(credentialId)) {
            return;
        }
        ensureRowCreatedSafely(credentialId);
    }

    /**
     * Reserves {@code deltaBytes} atomically without nested transactions when invoked outside a transaction,
     * or joins the caller's existing transaction (such as {@code recordChunk}) using an atomic conditional UPDATE.
     */
    public void reserve(String credentialId, long deltaBytes) {
        reserveInternal(credentialId, deltaBytes);
    }

    private void reserveInternal(String credentialId, long deltaBytes) {
        if (!isTrackableCredential(credentialId) || deltaBytes <= 0) {
            return;
        }
        int updated = runInCurrentOrNewTx(() -> credentialUsageRepository.tryReserveBytes(
                credentialId, deltaBytes, defaultMaxPerCredentialBytes, nowUtc()));
        if (updated == 0) {
            ensureRowCreatedSafely(credentialId);
            updated = runInCurrentOrNewTx(() -> credentialUsageRepository.tryReserveBytes(
                    credentialId, deltaBytes, defaultMaxPerCredentialBytes, nowUtc()));
        }
        if (updated == 0) {
            CredentialUsage current = runInCurrentOrNewTx(() -> credentialUsageRepository.findById(credentialId).orElse(null));
            long used = current != null ? current.getUsedBytes() : 0L;
            long reserved = current != null ? current.getReservedBytes() : 0L;
            long limit = current != null ? resolveLimit(current) : defaultMaxPerCredentialBytes;
            throw new UploadSpooler.StorageQuotaExceededException(
                    "Per-credential storage quota exceeded for credential '" + credentialId
                            + "': used=" + used + ", reserved=" + reserved
                            + ", requested=" + deltaBytes + ", quota=" + limit + " bytes.");
        }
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
        int updated = credentialUsageRepository.tryCommitUsage(
                credentialId, safeReserved, safeCommitted, defaultMaxPerCredentialBytes, nowUtc());
        if (updated == 0) {
            ensureRowCreatedSafely(credentialId);
            updated = credentialUsageRepository.tryCommitUsage(
                    credentialId, safeReserved, safeCommitted, defaultMaxPerCredentialBytes, nowUtc());
        }
        if (updated == 0) {
            CredentialUsage current = credentialUsageRepository.findById(credentialId).orElse(null);
            long used = current != null ? current.getUsedBytes() : 0L;
            long remainingReserved = current != null ? Math.max(0L, current.getReservedBytes() - safeReserved) : 0L;
            long limit = current != null ? resolveLimit(current) : defaultMaxPerCredentialBytes;
            throw new UploadSpooler.StorageQuotaExceededException(
                    "Per-credential storage quota exceeded at commit for credential '" + credentialId
                            + "': used=" + used + ", remainingReserved=" + remainingReserved
                            + ", committing=" + safeCommitted + ", quota=" + limit + " bytes.");
        }
    }

    /**
     * Releases previously reserved bytes immediately inside caller's transaction (or a short standalone transaction
     * when invoked outside a transaction).
     */
    @Transactional(propagation = Propagation.REQUIRED)
    public void releaseReservation(String credentialId, long reservedBytesToRelease) {
        releaseInternal(credentialId, reservedBytesToRelease);
    }

    private <T> T runInCurrentOrNewTx(java.util.function.Supplier<T> work) {
        if (transactionManager == null
                || org.springframework.transaction.support.TransactionSynchronizationManager.isActualTransactionActive()) {
            return work.get();
        }
        TransactionTemplate required = new TransactionTemplate(transactionManager);
        return required.execute(status -> work.get());
    }

    private void releaseInternal(String credentialId, long reservedBytesToRelease) {
        if (!isTrackableCredential(credentialId) || reservedBytesToRelease <= 0) {
            return;
        }
        credentialUsageRepository.releaseReservedBytes(credentialId, reservedBytesToRelease, nowUtc());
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
        credentialUsageRepository.releaseUsedBytes(credentialId, committedBytes, nowUtc());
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
        ensureRowCreatedSafely(credentialId);
        return credentialUsageRepository.findByCredentialIdForUpdate(credentialId)
                .orElseThrow(() -> new IllegalStateException("Failed to initialize credential_usage row for " + credentialId));
    }

    private void ensureRowCreatedSafely(String credentialId) {
        // On PostgreSQL, ON CONFLICT DO NOTHING runs on the caller's existing connection/tx without
        // throwing 23505 or opening a second REQUIRES_NEW connection (preventing HikariCP deadlocks).
        boolean usePostgres = !Boolean.FALSE.equals(postgresDialect);
        if (usePostgres) {
            runInCurrentOrNewTx(() -> credentialUsageRepository.insertIfAbsentPostgres(credentialId, nowUtc()));
            return;
        }
        try {
            runInCurrentOrNewTx(() -> credentialUsageRepository.insertIfAbsentMerge(credentialId, nowUtc()));
        } catch (org.springframework.dao.DataIntegrityViolationException ignored) {
            // H2 MERGE can still surface a concurrent PK race; safe to proceed when caller retries UPDATE.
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
