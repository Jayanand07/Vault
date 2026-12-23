package com.vault.node.controller;

import com.vault.node.model.AuditEvent;
import com.vault.node.service.AuditEventService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Read-only admin endpoint over append-only {@code audit_events} (protected by admin scope in {@code ApiKeyFilter}).
 */
@RestController
@RequestMapping("/api/v1/admin/audit-events")
@RequiredArgsConstructor
public class AuditEventController {

    private final AuditEventService auditEventService;

    @GetMapping
    public ResponseEntity<Map<String, Object>> listEvents(
            @RequestParam(required = false) Long beforeId,
            @RequestParam(required = false) String action,
            @RequestParam(defaultValue = "100") int limit) {
        List<AuditEvent> events = auditEventService.listRecent(beforeId, action, limit);
        Long nextBeforeId = events.isEmpty() ? null : events.get(events.size() - 1).getId();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("events", events);
        body.put("count", events.size());
        if (nextBeforeId != null) {
            body.put("nextBeforeId", nextBeforeId);
        }
        return ResponseEntity.ok(body);
    }
}
