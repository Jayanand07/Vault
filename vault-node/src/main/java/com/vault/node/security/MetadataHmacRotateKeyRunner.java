package com.vault.node.security;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.stereotype.Component;

/**
 * Optional one-shot CLI maintenance runner invoked only when operators explicitly set
 * {@code vault.security.metadata-hmac.maintenance-mode=rotate-key}.
 */
@Component
@ConditionalOnProperty(
        prefix = "vault.security.metadata-hmac",
        name = "maintenance-mode",
        havingValue = "rotate-key",
        matchIfMissing = false
)
@RequiredArgsConstructor
@Slf4j
class MetadataHmacRotateKeyRunner implements ApplicationRunner {

    private final MetadataHmacMaintenanceService maintenanceService;
    private final ConfigurableApplicationContext applicationContext;

    @Value("${vault.security.metadata-hmac.rotate-from-key-id:}")
    private String rotateFromKeyId;

    @Value("${vault.security.metadata-hmac.exit-after-maintenance:true}")
    private boolean exitAfterMaintenance;

    @Override
    public void run(ApplicationArguments args) {
        long count = maintenanceService.rotateKey(rotateFromKeyId);
        log.info("Metadata HMAC rotate-key maintenance finished ({} rows re-signed).", count);
        if (exitAfterMaintenance) {
            SpringApplication.exit(applicationContext, () -> 0);
        }
    }
}

