package com.vault.node.config;

import com.vault.node.TestEphemeralCredentials;
import com.vault.node.election.HeartbeatService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.web.reactive.function.client.WebClient;
import org.yaml.snakeyaml.Yaml;

import java.io.IOException;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {
                "spring.datasource.url=jdbc:h2:mem:vault_container_hardening_test;MODE=PostgreSQL;NON_KEYWORDS=KEY;DB_CLOSE_DELAY=-1",
                "spring.datasource.username=sa",
                "spring.datasource.driver-class-name=org.h2.Driver",
                "spring.flyway.enabled=false",
                "spring.jpa.hibernate.ddl-auto=create-drop",
                "vault.node.id=11111111-1111-1111-1111-111111111111",
                "vault.node.address=127.0.0.1:8081",
                "vault.node.data-dir=${java.io.tmpdir}/vault-hardening-init"
        }
)
@ContextConfiguration(initializers = TestEphemeralCredentials.class)
class ContainerAndNetworkHardeningTest {

    private static final int INTERNAL_PORT = findFreePort();

    @DynamicPropertySource
    static void registerInternalPort(DynamicPropertyRegistry registry) {
        registry.add("vault.internal.port", () -> INTERNAL_PORT);
    }

    private static int findFreePort() {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        } catch (IOException e) {
            throw new IllegalStateException("Failed to allocate free internal port", e);
        }
    }

    @LocalServerPort
    private int publicPort;

    @Autowired
    private TestRestTemplate restTemplate;

    @Autowired
    private WebClient internalWebClient;

    @Autowired(required = false)
    private com.vault.node.VaultNodeApplication.SchedulingConfiguration schedulingConfiguration;

    @Value("${vault.cluster.node-secret}")
    private String nodeSecret;

    @MockBean
    private HeartbeatService heartbeatService;

    @Test
    void gitattributesEnforcesLfAndSchedulingDefaultsTrue() throws Exception {
        Path gitattributes = resolveRepoFile(".gitattributes");
        String ga = Files.readString(gitattributes, StandardCharsets.UTF_8);
        assertTrue(ga.lines().anyMatch(l -> l.trim().equals("* text=auto eol=lf")),
                ".gitattributes must enforce '* text=auto eol=lf'");

        assertNotNull(schedulingConfiguration,
                "spring.task.scheduling.enabled must default to true in application context");

        Path appYml = resolveRepoFile("vault-node/src/main/resources/application.yml");
        String ymlText = Files.readString(appYml, StandardCharsets.UTF_8);
        assertFalse(ymlText.contains("SPRING_TASK_SCHEDULING_ENABLED:false"),
                "application.yml must not disable scheduling by default");
        assertTrue(ymlText.contains("SPRING_TASK_SCHEDULING_ENABLED:true"),
                "application.yml must explicitly default spring.task.scheduling.enabled to true");

        Path composeFile = resolveRepoFile("docker-compose.yml");
        String composeText = Files.readString(composeFile, StandardCharsets.UTF_8);
        assertFalse(composeText.contains("SPRING_TASK_SCHEDULING_ENABLED: \"false\"")
                        || composeText.contains("spring.task.scheduling.enabled=false"),
                "docker-compose.yml must not disable scheduling");
    }

    @Test
    void smokeComposeFailsInsteadOfGeneratingDefaultSecrets() throws Exception {
        Path smokeScript = resolveRepoFile("scripts/smoke_compose.sh");
        String content = Files.readString(smokeScript, StandardCharsets.UTF_8);
        assertFalse(content.contains("rand_token"), "smoke_compose.sh must not generate default tokens");
        assertFalse(content.contains("cat > .env"), "smoke_compose.sh must not auto-create .env with defaults");
        assertTrue(content.contains("secrets/db_password.txt"), "smoke_compose.sh must check secrets/db_password.txt");
    }

    @Test
    void dockerfileConfiguresNonRootUserAndHealthcheck() throws Exception {
        Path dockerfile = resolveRepoFile("Dockerfile");
        String content = Files.readString(dockerfile, StandardCharsets.UTF_8);

        assertTrue(content.lines().anyMatch(l -> l.trim().matches("^USER\\s+(?!root$|0$).+")),
                "Dockerfile must drop root privileges with a non-root USER instruction");
        assertTrue(content.lines().anyMatch(l -> l.trim().startsWith("HEALTHCHECK ")),
                "Dockerfile must declare a container HEALTHCHECK");
    }

    @Test
    @SuppressWarnings("unchecked")
    void composeBindsMonitoringToLocalhostAndIsolatesInternalNetwork() throws Exception {
        Path composeFile = resolveRepoFile("docker-compose.yml");
        Map<String, Object> doc = new Yaml().load(Files.readString(composeFile, StandardCharsets.UTF_8));
        assertNotNull(doc);

        Map<String, Object> networks = (Map<String, Object>) doc.get("networks");
        assertNotNull(networks, "docker-compose.yml must define explicit networks");
        boolean hasInternalNetwork = networks.values().stream()
                .filter(Map.class::isInstance)
                .map(m -> (Map<String, Object>) m)
                .anyMatch(net -> Boolean.TRUE.equals(net.get("internal")));
        assertTrue(hasInternalNetwork, "docker-compose.yml must configure an internal: true Docker network");

        Map<String, Object> services = (Map<String, Object>) doc.get("services");
        assertNotNull(services);

        List<String> promPorts = (List<String>) ((Map<String, Object>) services.get("prometheus")).get("ports");
        assertNotNull(promPorts);
        assertTrue(promPorts.stream().allMatch(p -> p.startsWith("127.0.0.1:")),
                "Prometheus port must bind strictly to 127.0.0.1, found: " + promPorts);

        List<String> grafPorts = (List<String>) ((Map<String, Object>) services.get("grafana")).get("ports");
        assertNotNull(grafPorts);
        assertTrue(grafPorts.stream().allMatch(p -> p.startsWith("127.0.0.1:")),
                "Grafana port must bind strictly to 127.0.0.1, found: " + grafPorts);

        for (String nodeName : List.of("vault-node-1", "vault-node-2", "vault-node-3")) {
            Map<String, Object> svc = (Map<String, Object>) services.get(nodeName);
            Map<String, Object> env = (Map<String, Object>) svc.get("environment");
            assertNotNull(env.get("VAULT_INTERNAL_PORT"),
                    nodeName + " must configure VAULT_INTERNAL_PORT for isolated internal routes");
            String internalPortStr = String.valueOf(env.get("VAULT_INTERNAL_PORT"));
            List<String> nodePorts = (List<String>) svc.get("ports");
            assertTrue(nodePorts.stream().noneMatch(p -> p.contains(":" + internalPortStr)),
                    nodeName + " must NOT publish internal port " + internalPortStr + " on host");
        }
    }

    @Test
    void internalEndpointsAreBlockedOnPublishedPortAndReachableOnInternalPort() {
        assertNotEquals(publicPort, INTERNAL_PORT);

        HttpHeaders nodeHeaders = new HttpHeaders();
        nodeHeaders.set("X-Vault-Node-Secret", nodeSecret);

        // Public published connector must refuse /internal/* even with valid node secret
        ResponseEntity<String> publicAttempt = restTemplate.exchange(
                "http://127.0.0.1:" + publicPort + "/internal/heartbeat?term=1&leaderId=" + UUID.randomUUID(),
                HttpMethod.POST,
                new HttpEntity<>(nodeHeaders),
                String.class);
        assertEquals(HttpStatus.NOT_FOUND, publicAttempt.getStatusCode(),
                "/internal/* must not be exposed on the published client port");

        ResponseEntity<String> publicS3ForwardAttempt = restTemplate.exchange(
                "http://127.0.0.1:" + publicPort + "/internal/s3-put",
                HttpMethod.POST,
                new HttpEntity<>(nodeHeaders),
                String.class);
        assertEquals(HttpStatus.NOT_FOUND, publicS3ForwardAttempt.getStatusCode(),
                "/internal/s3-put must not be exposed on the published client port");

        // Internal WebClient automatically targets INTERNAL_PORT for /internal/* calls
        ResponseEntity<Void> internalResp = internalWebClient.post()
                .uri("http://127.0.0.1:" + publicPort + "/internal/heartbeat?term=1&leaderId=" + UUID.randomUUID())
                .header("X-Vault-Node-Secret", nodeSecret)
                .retrieve()
                .toBodilessEntity()
                .block();
        assertNotNull(internalResp);
        assertEquals(HttpStatus.OK, internalResp.getStatusCode());

        // Sensitive Actuator endpoints must return 404 on published client port and 200 on INTERNAL_PORT
        ResponseEntity<String> publicProm = restTemplate.getForEntity(
                "http://127.0.0.1:" + publicPort + "/actuator/prometheus", String.class);
        assertEquals(HttpStatus.NOT_FOUND, publicProm.getStatusCode(),
                "/actuator/prometheus must not be exposed on the published client port");

        ResponseEntity<String> publicMetrics = restTemplate.getForEntity(
                "http://127.0.0.1:" + publicPort + "/actuator/metrics", String.class);
        assertEquals(HttpStatus.NOT_FOUND, publicMetrics.getStatusCode(),
                "/actuator/metrics must not be exposed on the published client port");

        ResponseEntity<String> internalMetrics = restTemplate.getForEntity(
                "http://127.0.0.1:" + INTERNAL_PORT + "/actuator/metrics", String.class);
        assertEquals(HttpStatus.OK, internalMetrics.getStatusCode(),
                "/actuator/metrics must remain reachable on INTERNAL_PORT for monitoring");

        // Security headers must be attached across responses
        ResponseEntity<String> health = restTemplate.getForEntity(
                "http://127.0.0.1:" + publicPort + "/actuator/health", String.class);
        assertEquals("nosniff", health.getHeaders().getFirst("X-Content-Type-Options"));
        assertEquals("DENY", health.getHeaders().getFirst("X-Frame-Options"));
        assertEquals("no-referrer", health.getHeaders().getFirst("Referrer-Policy"));
        assertNotNull(health.getHeaders().getFirst("Content-Security-Policy"));

        // OPTIONS preflight must never be blocked with 401/403 by ApiKeyFilter or S3AuthenticationFilter
        ResponseEntity<String> apiOptions = restTemplate.exchange(
                "http://127.0.0.1:" + publicPort + "/api/v1/objects",
                HttpMethod.OPTIONS,
                new HttpEntity<>(new HttpHeaders()),
                String.class);
        assertNotEquals(HttpStatus.UNAUTHORIZED, apiOptions.getStatusCode());
        assertNotEquals(HttpStatus.FORBIDDEN, apiOptions.getStatusCode());

        ResponseEntity<String> s3Options = restTemplate.exchange(
                "http://127.0.0.1:" + publicPort + "/s3/test-bucket/item.txt",
                HttpMethod.OPTIONS,
                new HttpEntity<>(new HttpHeaders()),
                String.class);
        assertNotEquals(HttpStatus.UNAUTHORIZED, s3Options.getStatusCode());
        assertNotEquals(HttpStatus.FORBIDDEN, s3Options.getStatusCode());
    }

    @Test
    void staticUiBundleMatchesWebsiteSourceAndAvoidsInlineXssPatterns() throws Exception {
        for (String name : List.of("index.html", "docs.html", "console.html", "styles.css")) {
            byte[] webBytes = Files.readAllBytes(resolveRepoFile("website/" + name));
            byte[] staticBytes = Files.readAllBytes(resolveRepoFile("vault-node/src/main/resources/static/" + name));
            assertArrayEquals(webBytes, staticBytes,
                    "vault-node/src/main/resources/static/" + name + " must stay byte-identical to website/" + name);
        }
        String consoleHtml = Files.readString(resolveRepoFile("website/console.html"), StandardCharsets.UTF_8);
        assertFalse(consoleHtml.contains("innerHTML"), "console.html must use DOM APIs / textContent instead of innerHTML");
        assertFalse(consoleHtml.contains("onclick="), "console.html must not use inline onclick= handlers");
    }

    @Test
    @SuppressWarnings("unchecked")
    void deploymentProfilesAndPrometheusAlertsAreValidAndHardened() throws Exception {
        Map<String, Object> promDoc = new Yaml().load(Files.readString(resolveRepoFile("prometheus.yml"), StandardCharsets.UTF_8));
        List<String> ruleFiles = (List<String>) promDoc.get("rule_files");
        assertNotNull(ruleFiles);
        assertTrue(ruleFiles.contains("/etc/prometheus/alerts.yml"));

        Map<String, Object> alertsDoc = new Yaml().load(Files.readString(resolveRepoFile("prometheus/alerts.yml"), StandardCharsets.UTF_8));
        List<Map<String, Object>> groups = (List<Map<String, Object>>) alertsDoc.get("groups");
        assertNotNull(groups);
        assertFalse(groups.isEmpty());
        List<Map<String, Object>> rules = (List<Map<String, Object>>) groups.get(0).get("rules");
        assertTrue(rules.size() >= 6, "Expected at least 6 Prometheus alert rules");

        // Validate single-SSD bind-mount profile
        String ssdText = Files.readString(resolveRepoFile("docker-compose.single-ssd.yml"), StandardCharsets.UTF_8);
        assertTrue(ssdText.contains("VAULT_SSD_DATA_DIR"));
        assertTrue(ssdText.contains("/alerts.yml:ro"));
        Map<String, Object> ssdDoc = new Yaml().load(ssdText);
        Map<String, Object> ssdServices = (Map<String, Object>) ssdDoc.get("services");
        for (String nodeName : List.of("vault-node-1", "vault-node-2", "vault-node-3")) {
            List<String> vols = (List<String>) ((Map<String, Object>) ssdServices.get(nodeName)).get("volumes");
            assertTrue(vols.stream().anyMatch(v -> v.contains("VAULT_SSD_DATA_DIR")),
                    nodeName + " in single-ssd compose must bind-mount VAULT_SSD_DATA_DIR");
            List<String> ports = (List<String>) ((Map<String, Object>) ssdServices.get(nodeName)).get("ports");
            assertTrue(ports.stream().allMatch(p -> p.startsWith("127.0.0.1:")));
        }

        // Validate HA mTLS profile
        String haText = Files.readString(resolveRepoFile("docker-compose.ha-mtls.yml"), StandardCharsets.UTF_8);
        assertFalse(haText.contains("ca.p12"), "ha-mtls compose must never mount offline ca.p12");
        Map<String, Object> haDoc = new Yaml().load(haText);
        Map<String, Object> haServices = (Map<String, Object>) haDoc.get("services");
        for (String nodeName : List.of("vault-node-1", "vault-node-2", "vault-node-3")) {
            Map<String, Object> svc = (Map<String, Object>) haServices.get(nodeName);
            Map<String, Object> env = (Map<String, Object>) svc.get("environment");
            assertEquals("true", String.valueOf(env.get("VAULT_INTERNAL_MTLS_ENABLED")));
            assertEquals("true", String.valueOf(env.get("VAULT_INTERNAL_MTLS_REQUIRED")));
            assertEquals("true", String.valueOf(env.get("VAULT_ENCRYPTION_ENABLED")));
            List<String> vols = (List<String>) svc.get("volumes");
            assertTrue(vols.stream().anyMatch(v -> v.contains(nodeName + ".p12:/etc/vault/tls/node.p12:ro")));
            assertTrue(vols.stream().anyMatch(v -> v.contains("truststore.p12:/etc/vault/tls/truststore.p12:ro")));
        }
    }

    private static Path resolveRepoFile(String relative) {
        Path p = Path.of(relative);
        if (Files.exists(p)) {
            return p;
        }
        Path parent = Path.of("..").resolve(relative);
        if (Files.exists(parent)) {
            return parent;
        }
        fail("Could not locate repo file: " + relative);
        return p;
    }
}
