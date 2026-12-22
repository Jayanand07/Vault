package com.vault.node.config;

import com.vault.node.TestEphemeralCredentials;
import com.vault.node.metrics.VaultMetrics;
import com.vault.node.security.InternalEndpointFilter;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.web.embedded.tomcat.TomcatServletWebServerFactory;
import org.springframework.boot.web.server.WebServer;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.boot.web.servlet.ServletRegistrationBean;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.web.reactive.function.client.WebClient;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.IOException;
import java.io.InputStream;
import java.net.ServerSocket;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class InternalMtlsIntegrationTest {

    @TempDir
    Path tempDir;

    @Test
    void internalConnectorEnforcesMutualTlsAndUpgradesWebClientAndHttpsConnections() throws Exception {
        String storePass = UUID.randomUUID().toString() + "-mtls";
        Path truststore = tempDir.resolve("truststore.p12");
        Path serverKs = tempDir.resolve("server.p12");
        Path clientKs = tempDir.resolve("client.p12");
        Path rogueClientKs = tempDir.resolve("rogue-client.p12");

        generateClusterMaterial(tempDir, storePass, truststore, serverKs, clientKs, rogueClientKs);

        InternalTlsConfig serverTls = buildTlsConfig(serverKs, truststore, storePass, "need");
        InternalTlsConfig clientTls = buildTlsConfig(clientKs, truststore, storePass, "need");
        InternalTlsConfig rogueTls = buildTlsConfig(rogueClientKs, truststore, storePass, "need");

        int internalPort = findFreePort();
        SimpleMeterRegistry meterRegistry = new SimpleMeterRegistry();
        VaultMetrics metrics = new VaultMetrics(meterRegistry);

        TomcatServletWebServerFactory factory = new TomcatServletWebServerFactory(0);
        InternalPortConfig.createCustomizer(internalPort, serverTls).customize(factory);

        WebServer server = factory.getWebServer(servletContext -> {
            FilterRegistrationBean<InternalEndpointFilter> filterReg = new FilterRegistrationBean<>(
                    new InternalEndpointFilter(internalPort, true, true, metrics));
            filterReg.addUrlPatterns("/*");
            filterReg.onStartup(servletContext);

            ServletRegistrationBean<HttpServlet> pingServlet = new ServletRegistrationBean<>(
                    new HttpServlet() {
                        @Override
                        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
                            X509Certificate[] certs = (X509Certificate[]) req.getAttribute(
                                    "jakarta.servlet.request.X509Certificate");
                            String id = (certs != null && certs.length > 0)
                                    ? InternalTlsConfig.extractPeerIdentity(certs[0])
                                    : "none";
                            resp.setStatus(HttpServletResponse.SC_OK);
                            resp.setContentType("text/plain");
                            resp.getOutputStream().write(("ok:" + id).getBytes(StandardCharsets.UTF_8));
                        }
                    },
                    "/internal/ping");
            pingServlet.onStartup(servletContext);
        });

        server.start();
        try {
            int publicPort = server.getPort();

            // 1. Public HTTP port must still return 404 for /internal/*
            java.net.HttpURLConnection pubConn = (java.net.HttpURLConnection)
                    new URL("http://localhost:" + publicPort + "/internal/ping").openConnection();
            assertEquals(404, pubConn.getResponseCode());
            pubConn.disconnect();

            // 2. WebClient automatically upgrades http://<peer>:<publicPort>/internal/... -> https://<peer>:<internalPort>/internal/...
            WebClient wc = new WebClientConfig(internalPort, clientTls).internalWebClient();
            String wcBody = wc.get()
                    .uri("http://localhost:" + publicPort + "/internal/ping")
                    .retrieve()
                    .bodyToMono(String.class)
                    .block();
            assertNotNull(wcBody);
            assertTrue(wcBody.startsWith("ok:"), "Expected verified mTLS response, got: " + wcBody);
            assertTrue(wcBody.contains("vault-node-2"), "Expected SAN identity in response, got: " + wcBody);

            // 3. HttpsURLConnection (used by S3LeaderForwarder streaming) succeeds with valid client cert
            HttpsURLConnection goodConn = (HttpsURLConnection)
                    new URL("https://localhost:" + internalPort + "/internal/ping").openConnection();
            goodConn.setSSLSocketFactory(clientTls.getJdkSslContext().getSocketFactory());
            assertEquals(200, goodConn.getResponseCode());
            goodConn.disconnect();

            // 4. Handshake counter incremented twice
            double handshakes = meterRegistry.get("vault.internal.mtls.handshakes.total").counter().count();
            assertEquals(2.0, handshakes);

            // 5. Client presenting NO certificate is rejected during TLS handshake
            SSLContext noClientCertCtx = buildTrustOnlySslContext(truststore, storePass);
            assertThrows(Exception.class, () -> {
                HttpsURLConnection noCertConn = (HttpsURLConnection)
                        new URL("https://localhost:" + internalPort + "/internal/ping").openConnection();
                noCertConn.setSSLSocketFactory(noClientCertCtx.getSocketFactory());
                noCertConn.getResponseCode();
            });

            // 6. Client signed by an untrusted rogue CA is rejected during TLS handshake
            assertThrows(Exception.class, () -> {
                HttpsURLConnection rogueConn = (HttpsURLConnection)
                        new URL("https://localhost:" + internalPort + "/internal/ping").openConnection();
                rogueConn.setSSLSocketFactory(rogueTls.getJdkSslContext().getSocketFactory());
                rogueConn.getResponseCode();
            });
        } finally {
            server.stop();
        }
    }

    @Test
    void productionSafetyCheckValidatesMtlsFlags() {
        String validDb = TestEphemeralCredentials.dbCredential();
        String validNode = TestEphemeralCredentials.nodeCredential();
        String validClient = TestEphemeralCredentials.clientKey();
        String validKeyHex = TestEphemeralCredentials.metadataHmacKey();
        String validS3KeyHex = TestEphemeralCredentials.s3MasterKey();

        MockEnvironment requireButDisabled = new MockEnvironment()
                .withProperty("vault.internal.mtls.require-mtls-outside-dev", "true")
                .withProperty("vault.internal.mtls.enabled", "false");
        ProductionSafetyCheck check1 = new ProductionSafetyCheck(
                requireButDisabled, validDb, validNode, "", validClient,
                true, "v1", validKeyHex, "", validS3KeyHex, "s3k1", "");
        assertThrows(IllegalStateException.class, check1::afterPropertiesSet);

        MockEnvironment enabledMissingFiles = new MockEnvironment()
                .withProperty("vault.internal.mtls.enabled", "true")
                .withProperty("vault.internal.mtls.key-store", tempDir.resolve("missing.p12").toString())
                .withProperty("vault.internal.mtls.trust-store", tempDir.resolve("missing-ts.p12").toString());
        ProductionSafetyCheck check2 = new ProductionSafetyCheck(
                enabledMissingFiles, validDb, validNode, "", validClient,
                true, "v1", validKeyHex, "", validS3KeyHex, "s3k1", "");
        assertThrows(IllegalStateException.class, check2::afterPropertiesSet);

        assertThrows(IllegalStateException.class, () ->
                InternalTlsConfig.validateConfiguration(true, "invalid",
                        tempDir.resolve("x").toString(), tempDir.resolve("y").toString(), "PKCS12", "PKCS12"));
    }

    private static InternalTlsConfig buildTlsConfig(Path ks, Path ts, String pass, String clientAuth) {
        InternalTlsConfig cfg = new InternalTlsConfig();
        cfg.setEnabled(true);
        cfg.setClientAuth(clientAuth);
        cfg.setKeyStore(ks.toString());
        cfg.setKeyStorePassword(pass);
        cfg.setKeyStoreType("PKCS12");
        cfg.setTrustStore(ts.toString());
        cfg.setTrustStorePassword(pass);
        cfg.setTrustStoreType("PKCS12");
        return cfg;
    }

    private static SSLContext buildTrustOnlySslContext(Path truststore, String pass) throws Exception {
        KeyStore ts = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(truststore)) {
            ts.load(in, pass.toCharArray());
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ts);
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, tmf.getTrustManagers(), new SecureRandom());
        return ctx;
    }

    private static void generateClusterMaterial(
            Path dir, String pass, Path truststore, Path serverKs, Path clientKs, Path rogueClientKs) throws Exception {
        Path caKs = dir.resolve("ca.p12");
        Path caCrt = dir.resolve("ca.crt");
        Path rogueCaKs = dir.resolve("rogue-ca.p12");
        Path rogueCaCrt = dir.resolve("rogue-ca.crt");

        runKeytool("-genkeypair", "-alias", "ca", "-keyalg", "EC", "-groupname", "secp256r1",
                "-sigalg", "SHA256withECDSA", "-dname", "CN=Test Cluster CA",
                "-ext", "bc:c=ca:true,pathlen:0", "-ext", "ku:c=keyCertSign,cRLSign",
                "-validity", "10", "-storetype", "PKCS12", "-keystore", caKs.toString(),
                "-storepass", pass, "-keypass", pass);
        runKeytool("-exportcert", "-rfc", "-alias", "ca", "-keystore", caKs.toString(),
                "-storepass", pass, "-file", caCrt.toString());
        runKeytool("-importcert", "-noprompt", "-alias", "ca", "-file", caCrt.toString(),
                "-storetype", "PKCS12", "-keystore", truststore.toString(), "-storepass", pass);

        signLeafCert(dir, caKs, caCrt, serverKs, "server", pass,
                "san=dns:localhost,ip:127.0.0.1,uri:spiffe://vault.internal/node/server");
        signLeafCert(dir, caKs, caCrt, clientKs, "client", pass,
                "san=dns:vault-node-2,uri:spiffe://vault.internal/node/client");

        runKeytool("-genkeypair", "-alias", "rogue-ca", "-keyalg", "EC", "-groupname", "secp256r1",
                "-sigalg", "SHA256withECDSA", "-dname", "CN=Rogue CA",
                "-ext", "bc:c=ca:true,pathlen:0", "-ext", "ku:c=keyCertSign,cRLSign",
                "-validity", "10", "-storetype", "PKCS12", "-keystore", rogueCaKs.toString(),
                "-storepass", pass, "-keypass", pass);
        runKeytool("-exportcert", "-rfc", "-alias", "rogue-ca", "-keystore", rogueCaKs.toString(),
                "-storepass", pass, "-file", rogueCaCrt.toString());
        signLeafCert(dir, rogueCaKs, rogueCaCrt, rogueClientKs, "rogue-client", pass,
                "san=dns:evil-node");
    }

    private static void signLeafCert(
            Path dir, Path caKs, Path caCrt, Path leafKs, String alias, String pass, String sanExt) throws Exception {
        Path csr = dir.resolve(alias + ".csr");
        Path crt = dir.resolve(alias + ".crt");
        String caAlias = caKs.getFileName().toString().startsWith("rogue") ? "rogue-ca" : "ca";
        runKeytool("-genkeypair", "-alias", alias, "-keyalg", "EC", "-groupname", "secp256r1",
                "-sigalg", "SHA256withECDSA", "-dname", "CN=" + alias, "-validity", "10",
                "-storetype", "PKCS12", "-keystore", leafKs.toString(), "-storepass", pass, "-keypass", pass);
        runKeytool("-certreq", "-alias", alias, "-keystore", leafKs.toString(),
                "-storepass", pass, "-file", csr.toString());
        runKeytool("-gencert", "-rfc", "-alias", caAlias, "-keystore", caKs.toString(),
                "-storepass", pass, "-infile", csr.toString(), "-outfile", crt.toString(),
                "-validity", "10", "-ext", sanExt, "-ext", "eku=serverAuth,clientAuth");
        runKeytool("-importcert", "-noprompt", "-alias", caAlias, "-file", caCrt.toString(),
                "-keystore", leafKs.toString(), "-storepass", pass);
        runKeytool("-importcert", "-noprompt", "-alias", alias, "-file", crt.toString(),
                "-keystore", leafKs.toString(), "-storepass", pass);
    }

    private static void runKeytool(String... args) throws Exception {
        boolean isWin = System.getProperty("os.name").toLowerCase().contains("win");
        Path keytool = Path.of(System.getProperty("java.home"), "bin", isWin ? "keytool.exe" : "keytool");
        List<String> cmd = new ArrayList<>();
        cmd.add(keytool.toString());
        cmd.addAll(List.of(args));
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        String output = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        int code = p.waitFor();
        if (code != 0) {
            throw new IllegalStateException("keytool failed (" + code + "): " + output);
        }
    }

    private static int findFreePort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        }
    }
}
