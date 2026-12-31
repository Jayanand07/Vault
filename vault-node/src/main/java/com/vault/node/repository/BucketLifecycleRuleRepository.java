package com.vault.node.repository;

import com.vault.node.model.BucketLifecycleRule;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface BucketLifecycleRuleRepository extends JpaRepository<BucketLifecycleRule, UUID> {

    List<BucketLifecycleRule> findByBucketNameOrderByCreatedAtAsc(String bucketName);

    List<BucketLifecycleRule> findByBucketNameAndEnabledTrue(String bucketName);
}
