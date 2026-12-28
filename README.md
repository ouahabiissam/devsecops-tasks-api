# tasks-api

Minimal Java 21 + Spring Boot 3 REST API for Task Management, built as the support application for a **DevSecOps and Software Supply Chain Security** project (OWASP A03:2025).

## Prerequisites

- **Java 21 (JDK)** — e.g., Eclipse Temurin 21
- **Apache Maven 3.9+**
- **Docker** (optional, for building and running the container image)

## Project Structure

```text
.
├── src/
│   ├── main/
│   │   ├── java/com/example/tasksapi/
│   │   │   ├── TasksApiApplication.java
│   │   │   ├── controller/TaskController.java
│   │   │   ├── dto/
│   │   │   │   ├── ErrorResponse.java
│   │   │   │   ├── TaskRequest.java
│   │   │   │   └── TaskResponse.java
│   │   │   ├── exception/
│   │   │   │   ├── GlobalExceptionHandler.java
│   │   │   │   └── TaskNotFoundException.java
│   │   │   ├── model/Task.java
│   │   │   ├── repository/TaskRepository.java
│   │   │   └── service/TaskService.java
│   │   └── resources/application.properties
│   └── test/java/com/example/tasksapi/
│       ├── controller/TaskControllerIntegrationTest.java
│       └── service/TaskServiceTest.java
├── pom.xml
├── Dockerfile          # Baseline Dockerfile (will be hardened later)
└── Dockerfile.initial  # Preserved copy of initial Dockerfile for before/after comparison
```

## Build, Test, and Run Locally

Compile, run all unit & integration tests, and package the executable JAR (`target/tasks-api.jar`):

```bash
mvn clean verify
```

Run the application locally:

```bash
mvn spring-boot:run
```

Or run the packaged JAR directly:

```bash
java -jar target/tasks-api.jar
```

The API listens on `http://localhost:8080`. It uses an in-memory H2 database with the H2 web console disabled (`spring.h2.console.enabled=false`).

## REST API Endpoints

| Method   | Endpoint          | Description             | Status Codes     |
|----------|-------------------|-------------------------|------------------|
| `GET`    | `/api/tasks`      | List all tasks          | `200`            |
| `GET`    | `/api/tasks/{id}` | Get a task by ID        | `200`, `404`     |
| `POST`   | `/api/tasks`      | Create a new task       | `201`, `400`     |
| `PUT`    | `/api/tasks/{id}` | Update an existing task | `200`, `400`, `404` |
| `DELETE` | `/api/tasks/{id}` | Delete a task           | `204`, `404`     |

### `curl` Examples

Create a task:

```bash
curl -i -X POST http://localhost:8080/api/tasks \
  -H "Content-Type: application/json" \
  -d '{"title":"Setup CI pipeline","description":"Add GitHub Actions workflow","completed":false}'
```

List all tasks:

```bash
curl -i http://localhost:8080/api/tasks
```

Get a task by ID:

```bash
curl -i http://localhost:8080/api/tasks/1
```

Update a task:

```bash
curl -i -X PUT http://localhost:8080/api/tasks/1 \
  -H "Content-Type: application/json" \
  -d '{"title":"Setup CI pipeline","description":"Hardened workflow","completed":true}'
```

Delete a task:

```bash
curl -i -X DELETE http://localhost:8080/api/tasks/1
```

## Build and Run with Docker

Build the JAR first (required by the initial single-stage baseline `Dockerfile`):

```bash
mvn clean package -DskipTests
```

Build the baseline image:

```bash
docker build -f Dockerfile.initial -t tasks-api:initial .
```

Run the container:

```bash
docker run --rm -p 8080:8080 --name tasks-api tasks-api:initial
```

Stop the container:

```bash
docker stop tasks-api
```
