"""Archiwum (run3/run4): dotrenowanie agentów RL na labie - Distrinet -> lab A (dotrenowanie) -> test na labie B.

Motywacja: po naprawie labu (zob. src/capture/attacker/init_dvwa.sh) agenci trenowani
wyłącznie na CIC-IDS2017 (Distrinet) osiągają na labie bal ~0,65-0,72 - nauczyli się
skrótu z Distrinet („stały rozmiar odpowiedzi serwera = atak”), który wykrywa XSS, ale
nie SQLi. Sprawdzamy, czy kalibracja na ruchu z miejsca wdrożenia to naprawia.

Protokół (bez wycieku testu):
  - dotrenowanie na całym jednym nagraniu (--train-lab, domyślnie run3),
  - test na innym nagraniu (--test-lab, domyślnie run4): inna sesja, inne adresy IP,
    w run4 dodatkowo 8 hostów wyłącznie z wolnymi atakami, których run3 nie zawiera,
  - budżet kroków ustalony z góry (--steps, 100 tys.); krzywa na teście (--every) służy
    tylko do opisu przebiegu, a nie do wyboru punktu.
  Uwaga do interpretacji: oba nagrania pochodzą z tego samego labu (te same skrypty
  ruchu legalnego i ataków), więc to test „nowa sesja / nowe hosty”, a nie nowa sieć.

Warianty inicjalizacji (--inits):
  dn      - model z experiments/presets/{algo}_{preset}_s{seed} (trening na Distrinet),
            dotrenowany na labie A,
  scratch - nowy model trenowany od zera tylko na labie A (czy pretrening coś daje).

Uruchomienie: python -m src.archiwum.run3_run4.finetune_lab [--train-lab run3 --test-lab run4]
  --dn-test: bez treningu - dopisuje do wyników bal_acc zapisanych modeli na teście
             Distrinet (rozłącznym z treningiem; czy model zapomniał domenę źródłową)
Wynik: results/rl_finetune_{A}_{B}.csv (+ _curve.csv), modele w experiments/finetune/
"""
from __future__ import annotations

import argparse
import sys
import time

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

import pandas as pd
from stable_baselines3.common.callbacks import BaseCallback

from src import config
from src.rl.make_dataset import distrinet_splits, lab_test_arrays
from src.archiwum.run3_run4.preset_experiment import MODEL_DIR as DN_MODEL_DIR
from src.rl.reward import REWARD_PRESETS
from src.rl.train import ALGOS, evaluate, make_train_env

FT_DIR = config.EXPERIMENTS_DIR / "finetune"


class TestCurve(BaseCallback):
    def __init__(self, test, weights, every, tag, sink, path):
        super().__init__()
        self.test, self.weights, self.every = test, weights, every
        self.tag, self.sink, self.path = tag, sink, path
        self._next = 0

    def _point(self):
        X, y, g, _, meta = self.test
        metrics = evaluate(self.model, X, y, g, self.weights, meta=meta)
        self.sink.append({**self.tag, "steps": self.num_timesteps, **metrics})
        pd.DataFrame(self.sink).to_csv(self.path, index=False)

    def _on_training_start(self):
        self._point()
        self._next = self.every

    def _on_step(self) -> bool:
        if self.num_timesteps >= self._next:
            self._point()
            self._next += self.every
        return True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--train-lab", default="run3", choices=["run3", "run4", "run5"])
    parser.add_argument("--test-lab", default="run4", choices=["run3", "run4", "run5"])
    parser.add_argument("--algos", nargs="+", default=["ppo", "a2c"], choices=list(ALGOS))
    parser.add_argument("--inits", nargs="+", default=["dn", "scratch"], choices=["dn", "scratch"])
    parser.add_argument("--preset", default="security_first", choices=list(REWARD_PRESETS))
    parser.add_argument("--seeds", nargs="+", type=int, default=[42, 43, 44])
    parser.add_argument("--steps", type=int, default=100_000)
    parser.add_argument("--every", type=int, default=10_000)
    parser.add_argument("--dn-test", action="store_true")
    args = parser.parse_args()
    assert args.train_lab != args.test_lab, "lab treningowy i testowy musza byc rozne"
    if args.dn_test:
        return dn_test(args)

    weights = REWARD_PRESETS[args.preset]
    X_train, y_train, g_train, _ = lab_test_arrays(lab=args.train_lab)
    test = lab_test_arrays(lab=args.test_lab, with_meta=True)
    train_meta = lab_test_arrays(lab=args.train_lab, with_meta=True)
    tag_run = f"{args.train_lab}_{args.test_lab}"
    out_csv = config.RESULTS_DIR / f"rl_finetune_{tag_run}.csv"
    curve_csv = config.RESULTS_DIR / f"rl_finetune_{tag_run}_curve.csv"
    FT_DIR.mkdir(parents=True, exist_ok=True)
    print(f"[ft] dotrenowanie na {args.train_lab} X={X_train.shape} (ataki {y_train.mean():.1%}), "
          f"test {args.test_lab} X={test[0].shape}; {args.steps:,} krokow", flush=True)

    rows, curve = [], []
    for init in args.inits:
        for algo in args.algos:
            for seed in args.seeds:
                t0 = time.time()
                env = make_train_env(X_train, y_train, g_train, weights)
                if init == "dn":
                    model = ALGOS[algo].load(DN_MODEL_DIR / f"{algo}_{args.preset}_s{seed}",
                                             env=env, device="cpu")
                else:
                    model = ALGOS[algo]("MlpPolicy", env, verbose=0, seed=seed, device="cpu")
                tag = {"init": init, "algo": algo, "seed": seed, "preset": args.preset,
                       "train_lab": args.train_lab, "test_lab": args.test_lab}
                model.learn(total_timesteps=args.steps, reset_num_timesteps=True,
                            callback=TestCurve(test, weights, args.every, tag, curve, curve_csv),
                            progress_bar=False)
                model.save(FT_DIR / f"{init}_{algo}_{args.preset}_s{seed}_{args.train_lab}")
                m_test = evaluate(model, *test[:3], weights, meta=test[4])
                m_train = evaluate(model, *train_meta[:3], weights, meta=train_meta[4])
                rows.append({**tag, "steps": args.steps, **m_test,
                             "train_bal_acc": m_train["bal_acc"], "train_recall": m_train["recall"],
                             "train_FPR": m_train["FPR"]})
                pd.DataFrame(rows).to_csv(out_csv, index=False)
                print(f"  [{init} {algo} s{seed}] TEST {args.test_lab}: rec={m_test['recall']:.3f} "
                      f"FPR={m_test['FPR']:.4f} bal={m_test['bal_acc']:.3f} "
                      + " ".join(f"{key[4:]}={value:.2f}" for key, value in m_test.items()
                                 if key in ("rec_XSS", "rec_SqlInjection", "rec_BruteForce", "rec_slow_hosts"))
                      + f" | trening {args.train_lab} bal={m_train['bal_acc']:.3f} "
                      f"({(time.time() - t0) / 60:.1f} min)", flush=True)

    res = pd.DataFrame(rows)
    cols = [c for c in ["recall", "FPR", "bal_acc", "rec_slow_hosts", "rec_XSS", "rec_SqlInjection",
                        "rec_BruteForce", "train_bal_acc"] if c in res]
    pd.set_option("display.width", 220)
    print(f"\n=== Dotrenowanie {args.train_lab} -> test {args.test_lab}: srednia (min-max) z ziaren ===")
    print(res.groupby(["init", "algo"])[cols].agg(["mean", "min", "max"]).round(3).to_string())
    print(f"Zapisano: {out_csv}, {curve_csv}")


def dn_test(args):
    out_csv = config.RESULTS_DIR / f"rl_finetune_{args.train_lab}_{args.test_lab}.csv"
    res = pd.read_csv(out_csv)
    _, _, test_split = distrinet_splits("ctx")
    weights = REWARD_PRESETS[args.preset]
    values = []
    for run in res.itertuples():
        model = ALGOS[run.algo].load(FT_DIR / f"{run.init}_{run.algo}_{run.preset}_s{run.seed}_{run.train_lab}",
                                     device="cpu")
        values.append(evaluate(model, *test_split[:3], weights)["bal_acc"])
        print(f"  [{run.init} {run.algo} s{run.seed}] DN test bal={values[-1]:.3f}", flush=True)
    res["dn_test_bal"] = values
    res.to_csv(out_csv, index=False)
    print(f"Zapisano: {out_csv}")


if __name__ == "__main__":
    main()
