FROM maven:3.9.6-eclipse-temurin-17-alpine AS builder
WORKDIR /app
COPY . .
# Compile the project
RUN mvn clean package -DskipTests

FROM eclipse-temurin:17-jre-alpine
WORKDIR /app
RUN addgroup -S vault && adduser -S -G vault -u 10001 vault \
    && mkdir -p /app /data/vault \
    && chown -R vault:vault /app /data/vault
COPY --from=builder --chown=vault:vault /app/vault-node/target/vault-node-*.jar app.jar
USER vault
HEALTHCHECK --interval=10s --timeout=5s --start-period=30s --retries=3 \
    CMD wget --spider -q http://127.0.0.1:8080/actuator/health || exit 1
# Default entrypoint: read mounted secret file only when DB_PASSWORD is unset; never fall back to a default password
ENTRYPOINT ["sh", "-c", "if [ -z \"${DB_PASSWORD:-}\" ] && [ -r /run/secrets/db_password ]; then export DB_PASSWORD=\"$(tr -d '\\r\\n' < /run/secrets/db_password)\"; fi; exec java -Xmx512m -jar app.jar"]
