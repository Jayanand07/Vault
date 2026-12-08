package com.vault.node.model;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.io.Serializable;
import java.util.UUID;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class ObjectChunkReplicaId implements Serializable {
    private String objectId;
    private Long version;
    private Integer chunkIndex;
    private UUID nodeId;
}
