# src/firewall/ – zapora nftables

Folder ma dwie role. Pierwsza to statyczna zapora, czyli grupa porównawcza dla RL. Druga to
warstwa wykonawcza, która zamienia decyzje agenta RL na prawdziwe operacje nftables (Etap E).

| Plik | Co robi | Gdzie uruchamiać |
|---|---|---|
| `ratelimit_rules.py` | Statyczna zapora z gotowych wzorców z wiki nftables: limit nowych połączeń na adres (`meter ... limit rate over R/s burst B`) i wariant z banem (`add @ban { ip saddr timeout T }`). Symulacja na nagraniach, siatka konfiguracji, wybór parametrów na Distrinet. | Windows / Linux |
| `rulesets/` | gotowe pliki reguł `.nft` (zob. [`rulesets/README.md`](rulesets/README.md)) | Linux |
| `export_decisions.py` | Etap E, krok 1: przebieg wybranego agenta na hostach testowych i zapis jego decyzji jako listy operacji na zaporze (`results/nft_decisions_<model>.csv`). Słownik `MODELS` to agenci używani dalej, także w pokazie na żywo. | Windows |
| `nftables_backend.py` | Etap E, krok 2: `FirewallBackend` wykonuje operacje na prawdziwym nftables. Tryb `replay` odtwarza zapisane decyzje, mierzy opóźnienie, porównuje zawartość zbiorów z symulacją i sprawdza blokadę połączeń TCP; tryb `demo` to krótka demonstracja. | WSL2 / Linux (np. `unshare -rn`, bez roota) |

Wyniki Etapu E: `results/nft_decisions_*.csv`, `results/nft_replay_*.json`,
`results/nft_enforcement_*.csv`.

Statyczna zapora nie jest uczona na danych. Korzysta z gotowych wzorców z dokumentacji nftables,
a na danych dobierane są tylko ich parametry (tempo, burst, czas bana).
Pierwsza wersja statycznej zapory (własne reguły progowe) jest w
`src/archiwum/etap_b_cic/static_rules.py`.
