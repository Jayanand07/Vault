package com.vault.node.repository;

import com.vault.node.model.S3Bucket;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface S3BucketRepository extends JpaRepository<S3Bucket, String> {

    List<S3Bucket> findAllByOrderByNameAsc();

    List<S3Bucket> findByOwnerCredentialIdOrderByNameAsc(String ownerCredentialId);
}
