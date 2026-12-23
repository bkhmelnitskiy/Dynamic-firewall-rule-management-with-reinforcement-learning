# CICFlowMeter - poprawiona wersja (fork Engelen i in., KU Leuven / Distrinet).
# Tym samym narzędziem wygenerowano poprawiony zbiór CIC-IDS2017 (Distrinet, CNS 2022),
# więc przepływy z naszego labu mają identyczną definicję cech jak dane publiczne.
# Poprawki względem oryginału: przepływ TCP kończy się po wymianie FIN z obu stron (nie po
# pierwszym FIN), RST kończy przepływ, Active/Idle bez znacznika czasu, flagi PSH/URG.
#
# Build:
#   docker build -f cicflowmeter-engelen.Dockerfile -t cicflowmeter-engelen .
# Użycie:
#   docker run --rm -v "<abs>/captures:/data" cicflowmeter-engelen /data/run1.pcap /data/engelen
#
# Commit 13a0615 (20.10.2022) to ostatni commit przed wydaniem zbioru Distrinet (CSV
# z 27.04.2023). Późniejsze commity zmieniają definicje Init_Win_bytes_backward
# i Subflow* oraz dodają kolumny, więc dawałyby cechy niezgodne z danymi publicznymi.
# Repozytorium klonujemy w kontenerze, bo klon na Windows psuje gradlew (końce linii CRLF).
FROM eclipse-temurin:8-jdk

RUN apt-get update && apt-get install -y --no-install-recommends \
        git libpcap-dev maven \
    && rm -rf /var/lib/apt/lists/*

ARG CFM_COMMIT=13a0615
RUN git clone https://github.com/GintsEngelen/CICFlowMeter /CICFlowMeter     && cd /CICFlowMeter && git checkout ${CFM_COMMIT}
WORKDIR /CICFlowMeter

RUN mvn -q install:install-file -Dfile=jnetpcap/linux/jnetpcap-1.4.r1425/jnetpcap.jar \
         -DgroupId=jnetpcap -DartifactId=jnetpcap -Dversion=1.4.r1425-1g -Dpackaging=jar

RUN chmod +x gradlew && ./gradlew installDist --no-daemon

ENV CICFLOWMETER_HOME=/CICFlowMeter/build/install/CICFlowMeter
ENV JAVA_OPTS="-Djava.library.path=/CICFlowMeter/build/install/CICFlowMeter/lib/native"
WORKDIR ${CICFLOWMETER_HOME}/bin
ENTRYPOINT ["./cfm"]
