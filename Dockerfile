FROM eclipse-temurin:17-jre-alpine AS runtime-base
WORKDIR /app
RUN addgroup -S vault && adduser -S -G vault -u 10001 vault \
    && mkdir -p /app /data/vault \
    && chown -R vault:vault /app /data/vault
HEALTHCHECK --interval=10s --timeout=5s --start-period=30s --retries=3 \
    CMD wget --spider -q http://127.0.0.1:8080/actuator/health || exit 1
# Default entrypoint: read mounted secret file only when DB_PASSWORD is unset; never fall back to a default password
ENTRYPOINT ["sh", "-c", "if [ -z \"${DB_PASSWORD:-}\" ] && [ -r /run/secrets/db_password ]; then export DB_PASSWORD=\"$(tr -d '\\r\\n' < /run/secrets/db_password)\"; fi; exec java -Xmx512m -jar app.jar"]

FROM runtime-base AS prebuilt
COPY --chown=vault:vault vault-node/target/vault-node-*.jar app.jar
USER vault

FROM maven:3.9.6-eclipse-temurin-17-alpine AS builder
WORKDIR /app
COPY pom.xml .
COPY vault-common vault-common
COPY vault-node vault-node
# Reuse BuildKit cache and retry transient HTTP errors from Maven Central
RUN --mount=type=cache,target=/root/.m2 \
    mvn -B clean package -DskipTests \
    -Dhttp.keepAlive=true \
    -Dmaven.wagon.http.retryHandler.count=5 \
    -Dmaven.wagon.http.retryHandler.requestSentEnabled=true

FROM runtime-base AS build-from-source
COPY --from=builder --chown=vault:vault /app/vault-node/target/vault-node-*.jar app.jar
USER vault
