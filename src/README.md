# src/ – kod projektu

Cały kod jest pakietem Pythona `src`. Skrypty uruchamia się z katalogu głównego projektu
jako moduły, np.:

```bash
python -m src.rl.run5_rl --lab run5b --preset balanced
```

Każdy plik zaczyna się opisem w potrójnym cudzysłowie: co robi, jak go uruchomić i co zapisuje. `python -m <moduł> --help` wypisuje opcje. Wspólne ścieżki (`data/`, `results/`,
`experiments/`) są w `config.py`.

## Jak przepływają dane

```
CIC-IDS2017 (data/raw/)          własny lab w Dockerze (capture/)
        │                                  │  pcap -> CICFlowMeter -> CSV z etykietami
        ▼                                  ▼
   data/: wczytanie, czyszczenie, cechy kontekstu (zachowanie źródła w czasie)
        │
        ├──► ml_baseline/, eval/run5_supervised.py   klasyczny ML (RF, XGBoost, LightGBM)
        ├──► firewall/ratelimit_rules.py              statyczna zapora (gotowe wzorce nftables)
        └──► rl/                                      środowisko RL i agenci PPO / A2C
                   │
                   ├──► firewall/ (export_decisions, nftables_backend)   decyzje w prawdziwym nftables
                   └──► live/                                           pokaz na żywo i pętla administratora
        eval/: porównanie metod i tabele (results/)
```

## Foldery

| Folder | Co zawiera | Etap |
|---|---|---|
| [`data/`](data/README.md) | wczytywanie CIC-IDS2017 i nagrań labu, czyszczenie, cechy kontekstu | A |
| [`capture/`](capture/README.md) | własny lab w Dockerze: skrypty ataków i ruchu legalnego, nagrywanie, etykietowanie | Etap 1 tematu (pozyskiwanie danych) |
| [`ml_baseline/`](ml_baseline/README.md) | Random Forest i XGBoost na CIC-IDS2017, kontrole przeuczenia i wycieku | B |
| [`rl/`](rl/README.md) | środowisko Gymnasium `FirewallEnv`, nagroda, trening PPO/A2C, douczanie po zgłoszeniach administratora | C, D |
| [`firewall/`](firewall/README.md) | statyczna zapora (limit nftables), wykonanie decyzji agenta w prawdziwym nftables | porównanie, E |
| [`live/`](live/README.md) | pokaz na żywo: agent steruje nftables w kontenerze ofiary | E |
| [`eval/`](eval/README.md) | ocena na labie trudnym run5/run5b, tabela porównawcza wszystkich metod | F |
| [`archiwum/`](archiwum/README.md) | skrypty wcześniejszych etapów, zachowane, bo z nich pochodzą wyniki opisane w pracy | B, Etap 1, run3/run4 |

`config.py` to jedyny plik poza folderami: ścieżki katalogów i parametry podziału danych.
Oznaczenia etapów (A–F, Etap 1) opisuje `README.md` w katalogu głównym.

## Konwencje w kodzie

- Nazwy zmiennych i funkcji są po angielsku, opisy plików po polsku. W kodzie nie ma komentarzy,
  wszystko, co trzeba wiedzieć o pliku, jest w jego opisie na początku.
- Komunikaty wypisywane na konsolę (`print`, opcje `argparse`) są bez polskich znaków, bo konsola
  Windows (cp1251) psuła je przy przekierowaniu do logów. Z tego samego powodu bez polskich znaków
  są opisy `capture/label_flows.py` i `capture/sll2_to_ether.py`, które skrypty wypisują jako pomoc.
- `X, y, groups`: macierz cech, etykiety (1 = atak) i źródło przepływu (adres IP albo nazwa hosta),
  tak jak w `rl/make_dataset.py`.
- `bal`, `bal_acc`: zrównoważona trafność `(recall + 1 - FPR) / 2`, główna metryka porównania.
- `dn` w nazwach oznacza poprawiony CIC-IDS2017 w wersji Distrinet (KU Leuven), zob. `data/distrinet.py`.
