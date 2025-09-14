# Makefile for crypto-backup-analyzer development tasks

.PHONY: test coverage coverage-html install-dev clean help

# Default target
help:
	@echo "Available targets:"
	@echo "  test          - Run all tests quickly"
	@echo "  coverage      - Run tests with coverage report"
	@echo "  coverage-html - Run tests with HTML coverage report"
	@echo "  install-dev   - Install development dependencies"
	@echo "  clean         - Clean up temporary files"
	@echo "  property-test - Run property-based tests only"
	@echo "  fuzz-test     - Run fuzz/corruption tests only"

# Test targets
test:
	pytest -q

coverage:
	pytest --cov=./ --cov-report=term-missing

coverage-html:
	pytest --cov=./ --cov-report=html:coverage_html
	@echo "HTML coverage report generated in coverage_html/"

property-test:
	pytest tests/test_property_roundtrip.py -q

fuzz-test:
	pytest tests/test_fuzz_corruption.py -q

# Development setup
install-dev:
	pip install -r requirements.txt
	pip install -r requirements-dev.txt

# Cleanup
clean:
	rm -rf coverage_html/
	rm -rf .coverage
	rm -rf .pytest_cache/
	rm -rf backups/
	rm -rf __pycache__/
	find . -name "*.pyc" -delete
	find . -name "__pycache__" -type d -exec rm -rf {} +