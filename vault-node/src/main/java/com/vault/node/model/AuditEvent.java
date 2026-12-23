package com.vault.node.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.OffsetDateTime;

@Entity
@Table(name = "audit_events")
@Data
@NoArgsConstructor
public class AuditEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "event_time", nullable = false)
    private OffsetDateTime eventTime;

    @Column(name = "actor_id", length = 128)
    private String actorId;

    @Column(name = "action", nullable = false, length = 64)
    private String action;

    @Column(name = "resource_type", nullable = false, length = 64)
    private String resourceType;

    @Column(name = "resource_id", length = 512)
    private String resourceId;

    @Column(name = "outcome", nullable = false, length = 16)
    private String outcome;

    @Column(name = "request_id", length = 128)
    private String requestId;

    @Column(name = "detail", length = 512)
    private String detail;

    @PrePersist
    protected void onCreate() {
        if (eventTime == null) {
            eventTime = OffsetDateTime.now();
        }
    }
}
