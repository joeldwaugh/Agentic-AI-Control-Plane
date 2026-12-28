OPA ?= opa
PYTHON ?= python3
export OPA PYTHON

.PHONY: install opa test check fixtures

install:
	$(PYTHON) -m pip install -e ".[test]"

opa:
	for k in runtime admission; do \
	  $(OPA) check --strict policies/$$k/$$k.rego policies/$$k/$7679_test.rego && \
	  $(OPA) test policies/$$k/$$k.rego policies/$$k/$7679_test.rego || exit 1; \
	done

test:
	$(PYTHON) -m pytest -v

check:
	./scripts/test.sh

fixtures:
	$(PYTHON) scripts/build_fixtures.py
