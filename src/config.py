"""Wspólna konfiguracja projektu: ścieżki katalogów i parametry podziału danych.

Wszystkie ścieżki są liczone od katalogu głównego projektu:
  data/raw        - surowe CSV CIC-IDS2017 i poprawiona wersja Distrinet,
  data/processed  - cache parquet po czyszczeniu,
  experiments     - zapisane modele RL,
  results         - tabele CSV, logi i wykresy z eksperymentów.
Podział train/val/test (70/10/20) dotyczy Etapu B na CIC-IDS2017. Katalogi wyjściowe
są tworzone przy imporcie, żeby skrypty nie musiały tego sprawdzać.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
RAW_DIR = DATA_DIR / "raw"
PROCESSED_DIR = DATA_DIR / "processed"
EXPERIMENTS_DIR = ROOT / "experiments"
RESULTS_DIR = ROOT / "results"

LABEL_COLUMN = "Label"
BENIGN_LABEL = "BENIGN"

RANDOM_SEED = 42
TEST_SIZE = 0.2
VAL_SIZE = 0.1

for _d in (PROCESSED_DIR, EXPERIMENTS_DIR, RESULTS_DIR):
    _d.mkdir(parents=True, exist_ok=True)
