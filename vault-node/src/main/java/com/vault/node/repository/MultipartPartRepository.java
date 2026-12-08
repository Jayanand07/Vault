package com.vault.node.repository;

import com.vault.node.model.MultipartPart;
import com.vault.node.model.MultipartPartId;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

public interface MultipartPartRepository extends JpaRepository<MultipartPart, MultipartPartId> {

    List<MultipartPart> findByUploadIdOrderByPartNumberAsc(String uploadId);

    @Transactional
    void deleteByUploadId(String uploadId);
}
