.PHONY: install dev test check-ai scrape verify merge merge-dry merge-root

ifeq ($(OS),Windows_NT)
VENV_BIN := .venv/Scripts
PYTHON := $(VENV_BIN)/python.exe
HUNTER := $(VENV_BIN)/judol-hunter.exe
SYS_PY := python
else
VENV_BIN := .venv/bin
PYTHON := $(VENV_BIN)/python
HUNTER := $(VENV_BIN)/judol-hunter
SYS_PY := python3
endif

install:
	@if [ ! -f "$(PYTHON)" ]; then $(SYS_PY) -m venv .venv; fi
	"$(PYTHON)" -m ensurepip --upgrade
	"$(PYTHON)" -m pip install -e ".[dev]"
	@if [ ! -f .env ]; then cp .env.example .env; fi

dev: install
	"$(HUNTER)" serve

scrape: install
	"$(HUNTER)" scrape

verify: install
	"$(HUNTER)" verify

test: install
	"$(PYTHON)" -m pytest -v

check-ai: install
	"$(HUNTER)" check-ai

merge:
	@if [ -z "$(INPUT)" ]; then echo "Pemakaian: make merge INPUT=file.xlsx (atau folder)"; exit 1; fi
	@if [ ! -f "$(HUNTER)" ]; then $(MAKE) install; fi
	"$(HUNTER)" merge $(INPUT)

merge-dry:
	@if [ -z "$(INPUT)" ]; then echo "Pemakaian: make merge-dry INPUT=file.xlsx (atau folder)"; exit 1; fi
	@if [ ! -f "$(HUNTER)" ]; then $(MAKE) install; fi
	"$(HUNTER)" merge $(INPUT) --dry-run

merge-root:
	@if [ -z "$(INPUT)" ]; then echo "Pemakaian: make merge-root INPUT=file.xlsx (atau folder)"; exit 1; fi
	@if [ ! -f "$(HUNTER)" ]; then $(MAKE) install; fi
	"$(HUNTER)" merge $(INPUT) --dedup-root
