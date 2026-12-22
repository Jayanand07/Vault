package com.vault.node.election;

import com.vault.node.model.Node;
import com.vault.node.repository.NodeRepository;
import com.vault.node.service.NodeRegistryService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

@Component
@RequiredArgsConstructor
@Slf4j
public class NodeState {

    public record LeaderTerm(UUID leaderId, long term, long leaseExpiresNanos) {}

    private final NodeRegistryService nodeRegistryService;
    private final NodeRepository nodeRepository;

    private final AtomicReference<LeaderTerm> leaderTerm =
            new AtomicReference<>(new LeaderTerm(null, 0L, Long.MAX_VALUE));
    private final AtomicReference<LeaderTerm> steppedDown =
            new AtomicReference<>(null);

    public boolean isLeader() {
        LeaderTerm current = leaderTerm.get();
        UUID currentLeader = current.leaderId();
        if (currentLeader == null || !currentLeader.equals(nodeRegistryService.getSelfNodeId())) {
            return false;
        }
        return current.leaseExpiresNanos() == Long.MAX_VALUE
                || (current.leaseExpiresNanos() - System.nanoTime()) > 0L;
    }
    
    public UUID getLeaderId() {
        return leaderTerm.get().leaderId();
    }

    public void setLeaderId(UUID newLeaderId, long newTerm) {
        setLeaderIdInternal(newLeaderId, newTerm, Long.MAX_VALUE);
    }

    public void setLeaderId(UUID newLeaderId, long newTerm, long leaseDurationMs) {
        long expiresNanos = leaseDurationMs > 0
                ? System.nanoTime() + java.util.concurrent.TimeUnit.MILLISECONDS.toNanos(leaseDurationMs)
                : Long.MAX_VALUE;
        setLeaderIdInternal(newLeaderId, newTerm, expiresNanos);
    }

    private void setLeaderIdInternal(UUID newLeaderId, long newTerm, long leaseExpiresNanos) {
        LeaderTerm updated = leaderTerm.accumulateAndGet(
                new LeaderTerm(newLeaderId, newTerm, leaseExpiresNanos),
                (curr, next) -> next.term() >= curr.term() ? next : curr
        );
        if (updated.term() == newTerm && (updated.leaderId() == null || updated.leaderId().equals(newLeaderId))) {
            if (newLeaderId != null) {
                LeaderTerm prevStepDown = steppedDown.get();
                if (prevStepDown != null && newTerm > prevStepDown.term()) {
                    steppedDown.compareAndSet(prevStepDown, null);
                }
            }
            log.info("Term {}: Leader is {}", newTerm, newLeaderId);
        }
    }

    /**
     * Records a leader step-down so delayed heartbeats for the exact same (term, leaderId)
     * cannot re-elect a stale leader in memory.
     */
    public void markSteppedDown(UUID formerLeaderId, long term) {
        if (formerLeaderId != null) {
            steppedDown.set(new LeaderTerm(formerLeaderId, term, 0L));
        }
    }

    public boolean wasSteppedDown(UUID candidateLeaderId, long term) {
        LeaderTerm sd = steppedDown.get();
        return sd != null && sd.term() == term && sd.leaderId().equals(candidateLeaderId);
    }

    public String getLeaderAddress() {
        UUID currentLeader = leaderTerm.get().leaderId();
        if (currentLeader == null) return null;
        
        return nodeRepository.findById(currentLeader)
                .map(Node::getAddress)
                .orElse(null);
    }
    
    public long getCurrentTerm() {
        return leaderTerm.get().term();
    }
}
