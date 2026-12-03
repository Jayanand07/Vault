package com.vault.node.security;

/**
 * Thrown when object metadata fails HMAC integrity verification
 * (missing, malformed, unknown key ID, or signature mismatch).
 */
public class MetadataIntegrityException extends RuntimeException {

    public MetadataIntegrityException(String message) {
        super(message);
    }

    public MetadataIntegrityException(String message, Throwable cause) {
        super(message, cause);
    }
}

