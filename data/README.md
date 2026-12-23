# data/ – dane publiczne i cache

| Folder | Zawartość |
|---|---|
| `raw/*.pcap_ISCX.csv` | oryginalny CIC-IDS2017 (MachineLearningCVE, Canadian Institute for Cybersecurity), używany w Etapie B i Etapie 1 |
| `raw/distrinet_cicids2017/` | poprawiony CIC-IDS2017 (Engelen i in., KU Leuven / Distrinet), używany od Etapu D |
| `processed/*.parquet` | cache po czyszczeniu (tworzony automatycznie przez `src/data/preprocess.py` i `src/data/distrinet.py`; można usunąć, zostanie odtworzony) |

Zbiory publiczne nie są częścią projektu, pobiera się je ze stron autorów (adresy w sekcji
„Dane” w `README.md` w katalogu głównym). Nagrania własnego labu są w `src/capture/docker/captures/`.
