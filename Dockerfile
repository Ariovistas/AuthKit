# syntax=docker/dockerfile:1
# One build, three small runtime images. Pick one with --target:
#   docker build --target issuer   -t authkit-issuer .
#   docker build --target demo-api -t authkit-demo-api .
#   docker build --target demo-rp  -t authkit-demo-rp .
# docker compose (compose.yaml) builds and runs all of them with PostgreSQL.

FROM eclipse-temurin:21-jdk AS build
WORKDIR /src
COPY .mvn .mvn
COPY mvnw pom.xml ./
COPY config config
COPY authkit-core/pom.xml authkit-core/
COPY walkthrough/pom.xml walkthrough/
COPY issuer-app/pom.xml issuer-app/
COPY demo-api/pom.xml demo-api/
COPY demo-rp/pom.xml demo-rp/
# Download dependencies in their own layer so code changes rebuild quickly.
RUN --mount=type=cache,target=/root/.m2 ./mvnw -B -q dependency:go-offline -DexcludeReactor=true || true
COPY . .
RUN --mount=type=cache,target=/root/.m2 ./mvnw -B -q package -DskipTests -Dcheckstyle.skip=true

FROM eclipse-temurin:21-jre AS runtime
RUN groupadd --system authkit && useradd --system --gid authkit --home /app --shell /usr/sbin/nologin authkit
WORKDIR /app
ENV JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=75 -Djava.security.egd=file:/dev/urandom"
USER authkit

FROM runtime AS issuer
COPY --from=build --chown=authkit:authkit /src/issuer-app/target/authkit-issuer.jar app.jar
COPY --from=build --chown=authkit:authkit /src/walkthrough/target/authkit-walkthrough-*-all.jar walkthrough.jar
EXPOSE 9000
HEALTHCHECK --interval=10s --timeout=3s --start-period=40s --retries=6 \
  CMD bash -c 'exec 3<>/dev/tcp/127.0.0.1/9000 && printf "GET /actuator/health/readiness HTTP/1.0\r\n\r\n" >&3 && grep -q UP <&3'
ENTRYPOINT ["java", "-jar", "/app/app.jar"]

FROM runtime AS demo-api
COPY --from=build --chown=authkit:authkit /src/demo-api/target/authkit-demo-api.jar app.jar
ENV SERVER_ADDRESS=0.0.0.0
EXPOSE 8082
ENTRYPOINT ["java", "-jar", "/app/app.jar"]

FROM runtime AS demo-rp
COPY --from=build --chown=authkit:authkit /src/demo-rp/target/authkit-demo-rp.jar app.jar
EXPOSE 8081
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
