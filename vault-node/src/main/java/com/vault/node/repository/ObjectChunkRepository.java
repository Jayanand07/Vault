package com.vault.node.repository;

import com.vault.node.model.ObjectChunk;
import com.vault.node.model.ObjectChunkId;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface ObjectChunkRepository extends JpaRepository<ObjectChunk, ObjectChunkId> {

    @Query("SELECT c FROM ObjectChunk c WHERE c.objectId = :objectId AND c.version = :version ORDER BY COALESCE(c.chunkOrder, c.chunkIndex) ASC")
    List<ObjectChunk> findOrderedChunks(@Param("objectId") String objectId, @Param("version") Long version);

    void deleteByObjectIdAndVersionAndChunkIndexNotIn(String objectId, Long version, List<Integer> chunkIndices);

    void deleteByObjectIdAndVersion(String objectId, Long version);
}
