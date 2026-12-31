package com.vault.node.metrics;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.stereotype.Component;

@Component
public class VaultMetrics {

    private final Counter writesTotal;
    private final Counter readsTotal;
    private final Counter deletesTotal;
    private final Counter repairsTotal;
    private final Counter replicationFailuresTotal;
    private final Counter electionsTotal;
    private final Counter metadataHmacFailuresTotal;
    private final Counter metadataLegacyUnsignedTotal;
    private final Counter gcFailuresTotal;
    private final Counter internalMtlsHandshakesTotal;
    private final Counter internalMtlsHandshakeFailuresTotal;

    public VaultMetrics(MeterRegistry registry) {
        this.writesTotal = Counter.builder("vault.writes.total")
                .description("Total number of object write operations")
                .register(registry);
                
        this.readsTotal = Counter.builder("vault.reads.total")
                .description("Total number of object read operations")
                .register(registry);

        this.deletesTotal = Counter.builder("vault.deletes.total")
                .description("Total number of object delete operations")
                .register(registry);
                
        this.repairsTotal = Counter.builder("vault.repairs.total")
                .description("Total number of read-repair operations triggered")
                .register(registry);
                
        this.replicationFailuresTotal = Counter.builder("vault.replication.failures")
                .description("Total number of replication failures")
                .register(registry);
                
        this.electionsTotal = Counter.builder("vault.elections.total")
                .description("Total number of leader elections triggered")
                .register(registry);

        this.metadataHmacFailuresTotal = Counter.builder("vault.metadata.hmac.failures")
                .description("Total number of object metadata HMAC verification failures")
                .register(registry);

        this.metadataLegacyUnsignedTotal = Counter.builder("vault.metadata.hmac.legacy_unsigned")
                .description("Total number of unsigned legacy metadata reads permitted during rollout")
                .register(registry);

        this.gcFailuresTotal = Counter.builder("vault.gc.failures.total")
                .description("Total number of garbage collection failures")
                .register(registry);

        this.internalMtlsHandshakesTotal = Counter.builder("vault.internal.mtls.handshakes.total")
                .description("Total number of verified internal mTLS peer requests")
                .register(registry);

        this.internalMtlsHandshakeFailuresTotal = Counter.builder("vault.internal.mtls.handshake.failures.total")
                .description("Total number of rejected internal mTLS peer requests")
                .register(registry);
    }

    public void incrementWrites() { writesTotal.increment(); }
    public void incrementReads() { readsTotal.increment(); }
    public void incrementDeletes() { deletesTotal.increment(); }
    public void incrementRepairs() { repairsTotal.increment(); }
    public void incrementReplicationFailures() { replicationFailuresTotal.increment(); }
    public void incrementElections() { electionsTotal.increment(); }
    public void incrementMetadataHmacFailures() { metadataHmacFailuresTotal.increment(); }
    public void incrementMetadataLegacyUnsigned() { metadataLegacyUnsignedTotal.increment(); }
    public void incrementGcFailures() { gcFailuresTotal.increment(); }
    public void incrementInternalMtlsHandshakes() { internalMtlsHandshakesTotal.increment(); }
    public void incrementInternalMtlsHandshakeFailures() { internalMtlsHandshakeFailuresTotal.increment(); }
}
