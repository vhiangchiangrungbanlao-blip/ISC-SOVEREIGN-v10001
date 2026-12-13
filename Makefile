.PHONY: verify safe-builder test coverage console

verify: safe-builder test
	@echo "VERIFY_COMPLETE"

safe-builder:
	ruff check .
	ruff format . --check

test:
	pytest tests/ -q

coverage:
	pytest --cov=. --cov-report=term-missing --cov-fail-under=80 -q

console:
	python layer6_console/master_console.py
