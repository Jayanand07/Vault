package com.vault.node.service;

/**
 * Thrown when a client attempts to delete or overwrite an object protected by an active
 * WORM {@code retention_until} timestamp or {@code legal_hold}.
 */
public class RetentionPolicyViolationException extends RuntimeException {

    public RetentionPolicyViolationException(String message) {
        super(message);
    }
}
