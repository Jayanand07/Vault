package com.vault.node.controller;

import com.vault.node.model.Tenant;
import com.vault.node.model.WebhookDelivery;
import com.vault.node.security.ApiKeyFilter;
import com.vault.node.security.ErrorResponses;
import com.vault.node.service.AuditEventService;
import com.vault.node.service.WebhookService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.OffsetDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Admin endpoints for signed outbound webhooks and per-tenant CMEK/BYOK key alias configuration.
 */
@RestController
@RequestMapping("/api/v1/admin")
@RequiredArgsConstructor
public class WebhookController {

    public record CreateWebhookRequest(UUID tenantId, String name, String targetUrl, List<String> events) {}

    public record UpdateKmsKeyRequest(String kmsKeyAlias) {}

    private final WebhookService webhookService;

    @Autowired(required = false)
    private AuditEventService auditEventService;

    @PostMapping("/webhooks")
    public ResponseEntity<WebhookService.IssuedWebhook> createWebhook(
            @RequestBody CreateWebhookRequest body, HttpServletRequest request) {
        if (body == null) {
            throw new IllegalArgumentException("Request body must not be empty");
        }
        WebhookService.IssuedWebhook issued = webhookService.createWebhook(
                body.tenantId(), body.name(), body.targetUrl(), body.events());
        audit(request, "WEBHOOK_CREATE", "WEBHOOK", issued.id().toString(), "SUCCESS", "name=" + issued.name());
        return ResponseEntity.status(HttpStatus.CREATED).body(issued);
    }

    @GetMapping("/webhooks")
    public ResponseEntity<List<WebhookService.WebhookSummary>> listWebhooks() {
        return ResponseEntity.ok(webhookService.listWebhooks());
    }

    @DeleteMapping("/webhooks/{id}")
    public ResponseEntity<?> deleteWebhook(@PathVariable String id, HttpServletRequest request) {
        UUID uuid = parseUuid(id, "webhook");
        if (!webhookService.deleteWebhook(uuid)) {
            return ErrorResponses.entity(request, HttpStatus.NOT_FOUND, "NOT_FOUND", "Webhook not found");
        }
        audit(request, "WEBHOOK_DELETE", "WEBHOOK", uuid.toString(), "SUCCESS", null);
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/webhooks/{id}/test")
    public ResponseEntity<WebhookDelivery> sendTestWebhook(@PathVariable String id, HttpServletRequest request) {
        UUID uuid = parseUuid(id, "webhook");
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("event", "PING");
        payload.put("timestamp", OffsetDateTime.now().toString());
        payload.put("webhookId", uuid.toString());
        WebhookDelivery delivery = webhookService.triggerAndDeliver(uuid, "PING", payload);
        audit(request, "WEBHOOK_TEST", "WEBHOOK", uuid.toString(), delivery.getStatus(), null);
        return ResponseEntity.ok(delivery);
    }

    @GetMapping("/webhooks/{id}/deliveries")
    public ResponseEntity<List<WebhookDelivery>> listDeliveries(
            @PathVariable String id,
            @RequestParam(defaultValue = "25") int limit) {
        return ResponseEntity.ok(webhookService.listDeliveries(parseUuid(id, "webhook"), limit));
    }

    @PutMapping("/tenants/{id}/kms-key")
    public ResponseEntity<Tenant> updateTenantKmsKey(
            @PathVariable String id,
            @RequestBody UpdateKmsKeyRequest body,
            HttpServletRequest request) {
        UUID uuid = parseUuid(id, "tenant");
        Tenant updated = webhookService.updateTenantKmsKey(uuid, body != null ? body.kmsKeyAlias() : null);
        audit(request, "TENANT_KMS_KEY_UPDATE", "TENANT", uuid.toString(), "SUCCESS",
                "kmsKeyAlias=" + updated.getKmsKeyAlias());
        return ResponseEntity.ok(updated);
    }

    private void audit(HttpServletRequest req, String action, String type, String resId, String outcome, String detail) {
        if (auditEventService == null) return;
        Object actor = req != null ? req.getAttribute(ApiKeyFilter.REQUEST_API_KEY_ID_ATTR) : null;
        auditEventService.record(actor != null ? actor.toString() : null, action, type, resId, outcome, detail);
    }

    private static UUID parseUuid(String raw, String label) {
        try {
            return UUID.fromString(raw);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid " + label + " UUID: " + raw);
        }
    }
}
