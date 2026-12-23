# src/data/ – wczytywanie i przygotowanie danych (Etap A)

Tu są wszystkie funkcje, które zamieniają surowe pliki CSV (dane publiczne i nagrania labu)
na tabele gotowe dla modeli. Same dane leżą w `data/` w katalogu głównym i w
`src/capture/docker/captures/engelen/`.

| Plik | Co robi |
|---|---|
| `load.py` | Wczytuje surowe CSV oryginalnego CIC-IDS2017 (`data/raw/*.pcap_ISCX.csv`) i pierwsze własne nagranie run1. Ujednolica etykiety i nazwy kolumn. |
| `preprocess.py` | Czyszczenie (Inf/NaN, duplikaty), lista identyfikatorów usuwanych z wejścia modelu (`IDENTIFIER_COLUMNS`), etykieta binarna `y`, cache `data/processed/*.parquet`, podział train/val/test. Używany w Etapie B. |
| `distrinet.py` | Poprawiony CIC-IDS2017 (Distrinet, `data/raw/distrinet_cicids2017/`) i loadery nagrań labu run1–run5b. Słownik `LAB_LOADERS` (`run3`, `run4`, `run5`, `run5b`) jest używany w całym projekcie. |
| `context_features.py` | Cechy kontekstu: statystyki wcześniejszych przepływów z tego samego adresu źródłowego w oknach 1, 5 i 30 s (liczba połączeń, odstępy, rozmiary żądań i odpowiedzi, czas trwania). |

## Dlaczego są dwie wersje CIC-IDS2017

Oryginalny CIC-IDS2017 powstał starym CICFlowMeterem, który kończy przepływ TCP na pierwszym
pakiecie FIN. Część przepływów jest przez to pocięta, a ataki i ruch legalny różnią się sposobem
zakończenia połączenia, a nie zachowaniem. Wersja Distrinet (Engelen i in.) to te same pliki pcap przetworzone poprawionym
CICFlowMeterem. Nagrania labu są konwertowane tym samym narzędziem
(`src/capture/docker/cicflowmeter-engelen.Dockerfile`), więc cechy z labu i z Distrinet mają
identyczną definicję. Od Etapu D wszystkie eksperymenty używają Distrinet, oryginał został tylko
w Etapie B.

## Po co cechy kontekstu

CICFlowMeter nie widzi treści HTTP, więc pojedynczy przepływ z żądaniem SQL Injection wygląda
prawie tak samo jak zwykłe żądanie strony. Atak widać dopiero w zachowaniu źródła w czasie,
np. dużo podobnych żądań w krótkim oknie. Kolumny dla każdego wariantu zestawu cech (`flow`, `ctx`,
`ctx_log` i warianty do ablacji) wybiera `src/rl/make_dataset.py` (funkcja `feature_columns`).
