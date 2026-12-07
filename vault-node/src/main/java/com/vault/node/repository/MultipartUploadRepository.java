package com.vault.node.repository;

import com.vault.node.model.MultipartUpload;
import org.springframework.data.jpa.repository.JpaRepository;

import java.time.OffsetDateTime;
import java.util.List;

public interface MultipartUploadRepository extends JpaRepository<MultipartUpload, String> {

    List<MultipartUpload> findByStatusAndUpdatedAtBefore(String status, OffsetDateTime cutoff);
}
