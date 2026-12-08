package com.vault.node.controller;

import com.vault.node.security.ErrorResponses;
import com.vault.node.service.S3CredentialService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/v1/admin/s3-credentials")
@RequiredArgsConstructor
public class S3AdminCredentialController {

    public record CreateS3CredentialRequest(String name, List<String> scopes) {}

    private final S3CredentialService s3CredentialService;

    @PostMapping
    public ResponseEntity<S3CredentialService.IssuedS3Credential> createCredential(
            @RequestBody CreateS3CredentialRequest request) {
        if (request == null) {
            throw new IllegalArgumentException("Request body must not be empty");
        }
        S3CredentialService.IssuedS3Credential created =
                s3CredentialService.createCredential(request.name(), request.scopes());
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    @GetMapping
    public ResponseEntity<List<S3CredentialService.S3CredentialSummary>> listCredentials() {
        return ResponseEntity.ok(s3CredentialService.listCredentials());
    }

    @DeleteMapping("/{accessKeyId}")
    public ResponseEntity<?> revokeCredential(@PathVariable("accessKeyId") String accessKeyId) {
        if (!s3CredentialService.revokeCredential(accessKeyId)) {
            return ErrorResponses.entity(
                    HttpStatus.NOT_FOUND, "NOT_FOUND", "S3 credential not found: " + accessKeyId);
        }
        return ResponseEntity.noContent().build();
    }
}
