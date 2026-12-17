"""Allow ``python -m src.stage_12_eval`` execution without runpy double-import warnings."""

from src.stage_12_eval.ablation_runner import main

if __name__ == "__main__":
    raise SystemExit(main())
