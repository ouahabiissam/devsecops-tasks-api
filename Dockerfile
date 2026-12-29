# Hardened multi-stage Dockerfile (Partie 8.2)
# - Build stage: pinned Maven + Temurin JDK 21 (full digest)
# - Runtime stage: pinned minimal Temurin JRE 21 Alpine (full digest)
# - Non-root execution (UID/GID 10001), read-only JAR permissions, safe JVM container flags, HEALTHCHECK
# Note: Dockerfile.initial is intentionally kept unmodified for before/after security comparisons.

# ---- Stage 1: Build ----
FROM maven:3.9-eclipse-temurin-21-alpine@sha256:308cba8b638ed7e4658cea3f8399066219466211c805f6d5728c3c9c7614661b AS builder

WORKDIR /build

# Copy pom.xml first to leverage layer caching for dependencies
COPY pom.xml ./
RUN mvn -B -q dependency:go-offline

# Copy application source only (tests run in CI build-and-test job)
COPY src ./src
RUN mvn -B clean package -DskipTests \
    && rm -rf /root/.m2

# ---- Stage 2: Minimal Hardened Runtime ----
FROM eclipse-temurin:21-jre-alpine@sha256:5d7689f47d670aca766b9503a70bccc2d73b4eb9221ae8f714ae958313c4ce70

# Apply latest Alpine security patches and create a dedicated non-privileged user/group
RUN apk upgrade --no-cache \
    && addgroup -S -g 10001 appgroup \
    && adduser -S -D -H -u 10001 -G appgroup -s /sbin/nologin appuser

WORKDIR /app

# Copy only the packaged artifact from builder with restrictive read-only ownership/permissions
COPY --from=builder --chown=root:appgroup --chmod=0440 /build/target/tasks-api.jar /app/app.jar

# Drop privileges to non-root user
USER 10001:10001

EXPOSE 8080

# Safe container-aware JVM memory and temp/exit flags
ENV JAVA_TOOL_OPTIONS="-XX:+UseContainerSupport -XX:MaxRAMPercentage=75.0 -XX:+ExitOnOutOfMemoryError"

# Verify HTTP service responsiveness (127.0.0.1 avoids IPv6 resolution flakiness on Alpine)
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD wget -q -O /dev/null http://127.0.0.1:8080/api/tasks || exit 1

ENTRYPOINT ["java", "-jar", "/app/app.jar"]
