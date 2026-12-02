.PHONY: install dev test check-ai

install:
	@if [ ! -x .venv/bin/python ]; then python3 -m venv .venv; fi
	.venv/bin/python -m ensurepip --upgrade
	.venv/bin/python -m pip install -e ".[dev]"
	@if [ ! -f .env ]; then cp .env.example .env; fi

dev: install
	.venv/bin/judol-hunter serve

test: install
	.venv/bin/python -m pytest -v

check-ai: install
	.venv/bin/judol-hunter check-ai
