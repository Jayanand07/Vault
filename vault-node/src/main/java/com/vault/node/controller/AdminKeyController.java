package com.vault.node.controller;

import com.vault.node.service.ApiKeyService;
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
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/admin/keys")
@RequiredArgsConstructor
public class AdminKeyController {

    public record CreateKeyRequest(String name, List<String> scopes) {}

    private final ApiKeyService apiKeyService;

    @PostMapping
    public ResponseEntity<ApiKeyService.IssuedApiKey> createKey(@RequestBody CreateKeyRequest request) {
        if (request == null) {
            throw new IllegalArgumentException("Request body must not be empty");
        }
        ApiKeyService.IssuedApiKey created = apiKeyService.createKey(request.name(), request.scopes());
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    @GetMapping
    public ResponseEntity<List<ApiKeyService.ApiKeySummary>> listKeys() {
        return ResponseEntity.ok(apiKeyService.listKeys());
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<?> revokeKey(@PathVariable("id") String rawId) {
        UUID id;
        try {
            id = UUID.fromString(rawId);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid API key UUID: " + rawId);
        }
        if (!apiKeyService.revokeKey(id)) {
            return com.vault.node.security.ErrorResponses.entity(
                    HttpStatus.NOT_FOUND, "NOT_FOUND", "API key not found: " + rawId);
        }
        return ResponseEntity.noContent().build();
    }
}
