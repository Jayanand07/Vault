package com.vault.node.repository;

import com.vault.common.model.ReplicaStatus;
import com.vault.node.model.ObjectChunkReplica;
import com.vault.node.model.ObjectChunkReplicaId;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.UUID;

@Repository
public interface ObjectChunkReplicaRepository extends JpaRepository<ObjectChunkReplica, ObjectChunkReplicaId> {

    List<ObjectChunkReplica> findByObjectIdAndVersion(String objectId, Long version);

    List<ObjectChunkReplica> findByObjectIdAndVersionAndChunkIndex(String objectId, Long version, Integer chunkIndex);

    List<ObjectChunkReplica> findByObjectIdAndVersionAndNodeId(String objectId, Long version, UUID nodeId);

    List<ObjectChunkReplica> findByNodeId(UUID nodeId);

    long countByObjectIdAndVersionAndChunkIndexAndStatus(
            String objectId, Long version, Integer chunkIndex, ReplicaStatus status);

    void deleteByObjectIdAndVersionAndChunkIndex(String objectId, Long version, Integer chunkIndex);
}
