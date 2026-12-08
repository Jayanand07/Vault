package com.vault.node.model;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.io.Serializable;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class ObjectChunkId implements Serializable {
    private String objectId;
    private Long version;
    private Integer chunkIndex;
}
