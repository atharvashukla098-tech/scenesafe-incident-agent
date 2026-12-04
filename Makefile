.PHONY: setup seed manifest stack test scan

setup:
	python scripts/bootstrap.py
	python scripts/update_manifest.py
	python scripts/secret_scan.py --install-hook

seed:
	python scripts/seed.py

manifest:
	python scripts/update_manifest.py

stack:
	python scripts/run_all.py S1

test:
	python -m pytest

scan:
	python scripts/secret_scan.py --all
