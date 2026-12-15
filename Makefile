PY ?= python3
.PHONY: test mutants regen heldout check
test:
	$(PY) -m unittest discover -s tests
mutants:
	$(PY) tests/mutants.py
regen:
	$(PY) src/export_controls.py
heldout:
	$(PY) heldout.py
check:
	bash check.sh

.PHONY: selftest
selftest: mutants  ## planted-bug run: every planted bug must be caught
