"""Archiwum (run3/run4): eksperyment FP <-> FN - presety nagrody security_first / balanced / availability_first.

Dla każdego presetu, algorytmu (PPO, A2C) i ziarna: trening na Distrinet
(CIC-IDS2017) przez stały, ustalony z góry budżet kroków (150 tys.), potem ocena
deterministycznej polityki na labach run3 i run4 (lab wyłącznie do testu).
Każdy model jest zapisywany, więc można go później użyć w ensemble.py bez ponownego treningu.

Porównujemy recall/FPR/bal_acc i recall dla każdego tempa, a nie nagrodę - nagroda
zależy od wag presetu, więc między presetami nie jest porównywalna.

Uruchomienie: python -m src.archiwum.run3_run4.preset_experiment
  seria FN:FP: python -m src.archiwum.run3_run4.preset_experiment --presets fnfp_0.2 fnfp_0.5 fnfp_2 fnfp_5 --out rl_presets_ratio.csv
  tylko ocena zapisanych modeli (np. po ponownym nagraniu labu): dodaj --eval-only
Wynik: results/rl_presets.csv, modele experiments/presets/{algo}_{preset}_s{seed}.zip
"""
from __future__ import annotations

import argparse
import time

import pandas as pd

from src import config
from src.rl.make_dataset import lab_test_arrays, train_arrays
from src.rl.reward import ALL_PRESETS, REWARD_PRESETS
from src.rl.train import ALGOS, evaluate, make_train_env

OUT_CSV = config.RESULTS_DIR / "rl_presets.csv"
MODEL_DIR = config.EXPERIMENTS_DIR / "presets"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--algos", nargs="+", default=["ppo", "a2c"], choices=list(ALGOS))
    parser.add_argument("--presets", nargs="+", default=list(REWARD_PRESETS),
                        choices=list(ALL_PRESETS))
    parser.add_argument("--seeds", nargs="+", type=int, default=[42, 43, 44])
    parser.add_argument("--steps", type=int, default=150_000)
    parser.add_argument("--sample", type=int, default=200_000)
    parser.add_argument("--labs", nargs="+", default=["run3", "run4"])
    parser.add_argument("--out", default=OUT_CSV.name, help="nazwa pliku w results/")
    parser.add_argument("--feature", default="ctx", choices=["ctx", "ctx_tempo"],
                        help="stan agenta; inny niz ctx -> sufiks _{feature} w nazwie modelu")
    parser.add_argument("--eval-only", action="store_true",
                        help="bez treningu: wczytaj modele z experiments/presets i ocen na labach")
    args = parser.parse_args()
    out_csv = config.RESULTS_DIR / args.out

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    if not args.eval_only:
        X_train, y_train, g_train, _ = train_arrays(feature=args.feature, sample=args.sample)
    labs = {lab: lab_test_arrays(feature=args.feature, lab=lab, with_meta=True) for lab in args.labs}
    suffix = "" if args.feature == "ctx" else f"_{args.feature}"
    print(f"[presets] {'tylko ocena' if args.eval_only else f'trening X={X_train.shape}'}; {args.steps:,} krokow; "
          f"{len(args.presets)} presety x {len(args.algos)} algorytmy x {len(args.seeds)} ziarna", flush=True)

    rows = []
    for preset in args.presets:
        weights = ALL_PRESETS[preset]
        for algo in args.algos:
            for seed in args.seeds:
                t0 = time.time()
                path = MODEL_DIR / f"{algo}_{preset}_s{seed}{suffix}"
                if args.eval_only:
                    model = ALGOS[algo].load(path, device="cpu")
                else:
                    model = ALGOS[algo]("MlpPolicy", make_train_env(X_train, y_train, g_train, weights),
                                        verbose=0, seed=seed)
                    model.learn(total_timesteps=args.steps, progress_bar=False)
                    model.save(path)
                for lab, (X, y, g, _, meta) in labs.items():
                    metrics = evaluate(model, X, y, g, weights, meta=meta)
                    rows.append({"preset": preset, "algo": algo, "seed": seed,
                                 "lab": lab, "steps": args.steps, "feature": args.feature, **metrics})
                    print(f"  [{preset} {algo} s{seed} {lab}] recall={metrics['recall']:.3f} "
                          f"FPR={metrics['FPR']:.4f} bal={metrics['bal_acc']:.3f}"
                          + (f" wolni={metrics['rec_slow_hosts']:.3f}" if "rec_slow_hosts" in metrics else ""),
                          flush=True)
                pd.DataFrame(rows).to_csv(out_csv, index=False)
                print(f"[presets] {preset} {algo} s{seed} gotowe w {(time.time() - t0) / 60:.1f} min",
                      flush=True)

    res = pd.DataFrame(rows)
    cols = ["recall", "FPR", "bal_acc"] + [c for c in res if c.startswith("rec_")]
    pd.set_option("display.width", 200)
    print("\n=== Presety nagrody: srednia z ziaren ===")
    print(res.groupby(["lab", "algo", "preset"])[cols].mean().round(3).to_string())
    print(f"\nZapisano: {out_csv}, modele w {MODEL_DIR}")


if __name__ == "__main__":
    main()
