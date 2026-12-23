package com.vault.node.repository;

import com.vault.node.model.AuditEvent;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface AuditEventRepository extends JpaRepository<AuditEvent, Long> {

    List<AuditEvent> findAllByOrderByIdDesc(Pageable pageable);

    List<AuditEvent> findByIdLessThanOrderByIdDesc(Long beforeId, Pageable pageable);

    List<AuditEvent> findByActionOrderByIdDesc(String action, Pageable pageable);

    List<AuditEvent> findByActionAndIdLessThanOrderByIdDesc(String action, Long beforeId, Pageable pageable);
}
