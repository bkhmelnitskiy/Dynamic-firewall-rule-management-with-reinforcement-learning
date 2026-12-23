"""Pierwsza wersja statycznej zapory (grupa porównawcza nr 1), Etap B - archiwum.

Stały, "ekspercki" zestaw reguł heurystycznych na cechach przepływu, bez uczenia.
Odpowiednik zapory z ręcznie ustawionymi progami - punkt odniesienia "co wykryłaby
zwykła zapora bez ML/RL". Później zastąpiony gotowymi wzorcami nftables
(src/firewall/ratelimit_rules.py), zgodnie z sugestią promotora.

Dobór reguł oparty na analizie sygnatur klas w CIC-IDS2017.
Priorytetem jest niski odsetek fałszywych alarmów (FPR), tak jak ustawiłby to
administrator - blokowanie legalnego ruchu jest kosztowne. W efekcie reguły łapią duże
ataki typu flood, ale z założenia nie wykrywają PortScanu, ataków wolnych (slowloris)
ani webowych (SQLi/XSS/brute force), bo te na poziomie przepływu wyglądają jak ruch
legalny. To pokazuje ograniczenia statycznych reguł i uzasadnia uczenie (ML/RL).

Reguły (blokuj = 1, gdy zadziała którakolwiek):
  R1 (flood dużych odpowiedzi): Bwd Packet Length Mean > 1000
      -> DoS Hulk, DDoS, GoldenEye, Heartbleed; ok. 3% FPR na ruchu legalnym
  R2 (anomalia RST):            RST Flag Count > 0
      -> rzadkie w ruchu legalnym (ok. 0,03% FPR)

Uruchomienie: python -m src.archiwum.etap_b_cic.static_rules
"""
from __future__ import annotations

import numpy as np
import pandas as pd


class StaticFirewall:
    def predict(self, X: pd.DataFrame) -> np.ndarray:
        cols = X.columns

        def col(name):
            return X[name] if name in cols else pd.Series(0.0, index=X.index)

        r1 = col("Bwd Packet Length Mean") > 1000
        r2 = col("RST Flag Count") > 0

        blocked = r1 | r2
        return blocked.astype(int).to_numpy()


if __name__ == "__main__":
    from src.data.preprocess import load_processed, split
    from src.eval.metrics import evaluate

    df = load_processed()
    _, _, (X_test, y_test) = split(df)

    firewall = StaticFirewall()
    evaluate(y_test, firewall.predict(X_test), name="StaticFirewall")
