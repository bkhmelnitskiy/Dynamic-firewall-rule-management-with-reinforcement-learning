# Obraz atakującego - narzędzia potrzebne do generowania ruchu webowego.
#
# Repozytorium jest przypięte do oficjalnego CDN Kali, bo redirector http.kali.org
# losuje mirrory, z których część ma zepsute certyfikaty (build nie był powtarzalny).
# rockyou.txt jest rozpakowywany, żeby WORDLIST wskazywał gotowy plik.
FROM kalilinux/kali-rolling

RUN echo "deb http://kali.download/kali kali-rolling main contrib non-free non-free-firmware" \
        > /etc/apt/sources.list

RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap \
        hydra \
        sqlmap \
        curl \
        wordlists \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN [ -f /usr/share/wordlists/rockyou.txt.gz ] && gunzip -f /usr/share/wordlists/rockyou.txt.gz || true

ENV WORDLIST=/usr/share/wordlists/rockyou.txt
WORKDIR /attacker
