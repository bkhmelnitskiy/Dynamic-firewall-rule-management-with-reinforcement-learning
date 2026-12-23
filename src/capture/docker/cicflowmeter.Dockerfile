# CICFlowMeter (oryginalny, Java) - konwersja pcap -> przepływy CSV z cechami
# identycznymi jak w CIC-IDS2017 (tym samym programem stworzono zbiór).
# Używany przy pierwszych nagraniach; później zastąpiony przez cicflowmeter-engelen.Dockerfile.
# Build:
#   docker build -f cicflowmeter.Dockerfile -t cicflowmeter .
# Użycie (konwersja run1.pcap -> ./captures/):
#   docker run --rm -v "<abs>/captures:/data" cicflowmeter /data/run1.pcap /data
# Wynik: /data/run1.pcap_Flow.csv
#
# CICFlowMeter wymaga JDK 8 (stary gradle wrapper nie działa na JDK 11+)
# oraz libpcap (jnetpcap ładuje natywną bibliotekę .so).
#
# jnetpcap 1.4.1 nie jest w Maven Central, więc dołączony JAR instalujemy ręcznie.
# Skrypt cfm ustawia względne -Djava.library.path=../lib/native; przez JAVA_OPTS
# nadpisujemy je na bezwzględną ścieżkę, inaczej konwersja pada na UnsatisfiedLinkError.
FROM eclipse-temurin:8-jdk

RUN apt-get update && apt-get install -y --no-install-recommends \
        git libpcap-dev maven \
    && rm -rf /var/lib/apt/lists/*

RUN git clone --depth 1 https://github.com/ahlashkari/CICFlowMeter /CICFlowMeter
WORKDIR /CICFlowMeter

RUN JAR="$(find jnetpcap/linux -name 'jnetpcap.jar' | head -1)" \
    && echo "jnetpcap jar: $JAR" \
    && mvn -q install:install-file -Dfile="$JAR" \
         -DgroupId=org.jnetpcap -DartifactId=jnetpcap \
         -Dversion=1.4.1 -Dpackaging=jar

RUN chmod +x gradlew && ./gradlew installDist --no-daemon

RUN cp -v jnetpcap/linux/jnetpcap-1.4.r1425/*.so /usr/lib/ 2>/dev/null || true

ENV JAVA_OPTS="-Djava.library.path=/usr/lib"

ENV CICFLOWMETER_HOME=/CICFlowMeter/build/install/CICFlowMeter
WORKDIR ${CICFLOWMETER_HOME}
ENTRYPOINT ["bin/cfm"]
