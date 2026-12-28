# Initial baseline Dockerfile (single-stage, intentionally unhardened for Phase 8 comparison)
FROM eclipse-temurin:21-jdk

WORKDIR /app

COPY target/tasks-api.jar app.jar

EXPOSE 8080

ENTRYPOINT ["java", "-jar", "app.jar"]
