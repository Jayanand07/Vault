package com.vault.node.model;

import jakarta.persistence.*;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.springframework.data.domain.Persistable;

@Entity
@Table(name = "object_chunks")
@IdClass(ObjectChunkId.class)
@Data
@NoArgsConstructor
public class ObjectChunk implements Persistable<ObjectChunkId> {

    @Id
    @Column(name = "object_id", nullable = false, length = 512)
    private String objectId;

    @Id
    @Column(name = "version", nullable = false)
    private Long version;

    @Id
    @Column(name = "chunk_index", nullable = false)
    private Integer chunkIndex;

    @Column(name = "size_bytes", nullable = false)
    private Long sizeBytes;

    @Column(name = "sha256", nullable = false, length = 64)
    private String sha256;

    @Column(name = "chunk_order")
    private Integer chunkOrder;

    @Transient
    private boolean newRecord = false;

    @Override
    public ObjectChunkId getId() {
        return new ObjectChunkId(objectId, version, chunkIndex);
    }

    @Override
    public boolean isNew() {
        return newRecord;
    }

    public void markNew() {
        this.newRecord = true;
    }

    @PostLoad
    @PostPersist
    void markPersisted() {
        this.newRecord = false;
    }
}
