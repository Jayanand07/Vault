package com.vault.node.repository;

import com.vault.node.model.S3Credential;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface S3CredentialRepository extends JpaRepository<S3Credential, String> {

    List<S3Credential> findAllByOrderByCreatedAtAsc();
}
