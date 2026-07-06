.PHONY: install test eval demo taxonomy clean reproduce
PYTHON ?= python3

install:
	$(PYTHON) -m pip install -r requirements.txt

test:
	$(PYTHON) -m pytest -q

# One-command reproduction of every table and figure in results/.
eval:
	$(PYTHON) -m experiments.run_evaluation

demo:
	$(PYTHON) -m experiments.demo

taxonomy:
	$(PYTHON) -c "from taxonomy import coverage_matrix, load_taxonomy; \
print(coverage_matrix({fc.id:[fc.id+'/static',fc.id+'/adaptive'] for fc in load_taxonomy()}))"

# Full from-scratch reproduction: tests then headline evaluation.
reproduce: test eval

clean:
	rm -rf results/*.csv results/*.png results/*.md __pycache__ */__pycache__ */*/__pycache__ .pytest_cache
