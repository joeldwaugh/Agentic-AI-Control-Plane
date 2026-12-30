OPA ?= opa
PYTHON ?= python3
export OPA PYTHON

.PHONY: install opa test check fixtures

install:
	$(PYTHON) -m pip install -e "../thread-ward[test]" -e ".[test]"
	@echo "Distribution name is thread-proof. Existing virtualenvs must uninstall proofing-testbed before installing thread-proof."

opa:
	for k in runtime admission; do \
	  $(OPA) check --strict ../thread-ward/policies/$$k/$$k.rego ../thread-ward/policies/$$k/$${k}_test.rego && \
	  $(OPA) test ../thread-ward/policies/$$k/$$k.rego ../thread-ward/policies/$$k/$${k}_test.rego || exit 1; \
	done

test:
	$(PYTHON) -m pytest -v

check:
	./scripts/test.sh

fixtures:
	$(PYTHON) scripts/build_fixtures.py
