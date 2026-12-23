# src/archiwum/ – skrypty wcześniejszych etapów

Te skrypty nie liczą głównego wyniku (benchmark run5/run5b), ale z nich pochodzą wyniki, które
prowadzą do obecnej metody: publiczny zbiór nie wystarcza, potrzebne są cechy kontekstu
i lab trudny. Zostały, żeby każdy plik
w `results/` dało się odtworzyć. Uruchamia się je tak samo jak resztę:
`python -m src.archiwum.<folder>.<skrypt>`.

| Folder | Etap | Co tam jest |
|---|---|---|
| [`etap_b_cic/`](etap_b_cic/README.md) | B | pierwsza statyczna zapora (własne reguły progowe) i wykrywalność poszczególnych klas na CIC-IDS2017 |
| [`etap1_transfer/`](etap1_transfer/README.md) | Etap 1 tematu (lab run1–run2) | przenoszenie modeli z CIC-IDS2017 na własny lab, analiza cech, pierwsze cechy kontekstu |
| [`run3_run4/`](run3_run4/README.md) | D (lab run3/run4) | pierwsze eksperymenty RL: presety nagrody, krzywe uczenia, dotrenowanie, audyt labu |

Wyniki tych skryptów są w `results/` (część z błędem sesji DVWA w `results/old_bug302/`).

