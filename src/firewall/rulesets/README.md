# firewall/rulesets/ – gotowe pliki reguł nftables

Pliki do podglądu i ręcznego załadowania na Linuksie (`sudo nft -f <plik>` albo w prywatnej
przestrzeni sieciowej `unshare -rn nft -f <plik>`). Oba pliki ratelimit załadowano w WSL2 poleceniem `unshare -rn nft -f`.

| Plik | Skąd | Co zawiera |
|---|---|---|
| `ratelimit.nft` | generuje `src/firewall/ratelimit_rules.py` | statyczna zapora V1: baza z wiki nftables („Simple ruleset for a server”) i limit nowych połączeń na adres źródłowy, z parametrami wybranymi na Distrinet |
| `ratelimit_ban.nft` | jw. | wariant V2: po przekroczeniu limitu adres trafia do zbioru `@ban` z czasem wygaśnięcia |
| `rl_agent.nft` | napisany ręcznie, ta sama treść co stała `RULESET` w `src/firewall/nftables_backend.py` | tabela `inet fw_rl`, którą steruje agent RL: zbiór `@rl_ban` (akcje `ADD_RULE` / `REMOVE_RULE`) i `@rl_once` (krótka blokada po akcji `BLOCK`) |

Po ponownym uruchomieniu `ratelimit_rules.py` dwa pierwsze pliki są nadpisywane.
