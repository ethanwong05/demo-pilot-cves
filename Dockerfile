FROM eclipse-temurin:8-jre

# WEAKNESS (container): runs as root, unpinned digest, debug agent enabled
WORKDIR /app
COPY target/card-vault-1.0.0.jar /app/card-vault.jar

# 8080 API, 8081 actuator, 5005 JDWP debug
EXPOSE 8080 8081 5005

ENV JAVA_TOOL_OPTIONS="-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=*:5005"
ENV SERVER_ADDRESS=0.0.0.0
ENV MANAGEMENT_SERVER_ADDRESS=0.0.0.0

ENTRYPOINT ["java", "-jar", "/app/card-vault.jar"]
