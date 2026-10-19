# SENTINEL Automation Makefile
PYTHON ?= python

.PHONY: up demo test bench paper clean help

help:
	@echo "SENTINEL Build & Orchestration Targets:"
	@echo "  make up     - Launch background services via Docker Compose or start local dashboard"
	@echo "  make demo   - Run the 6-stage canonical attack-defense demonstration scenario"
	@echo "  make test   - Run the complete unit, negative security, and integration test suite"
	@echo "  make bench  - Run the empirical experiment suite (N=35) and generate publication figures"
	@echo "  make paper  - Validate references and compile the 5 IEEE conference research papers"

up:
	docker compose up -d || $(PYTHON) dashboard/app.py

demo:
	$(PYTHON) scripts/run_staged_demo.py

test:
	$(PYTHON) -m pytest -v

bench:
	$(PYTHON) bench/run_experiments.py
	$(PYTHON) bench/generate_figures.py

paper:
	$(PYTHON) paper/compile_papers.py

clean:
	rm -rf .pytest_cache ids/storage/*.joblib bench/results/*.csv bench/figures/*.png
