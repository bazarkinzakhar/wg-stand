PYTHON ?= python3
.PHONY: test demo netns

test:
	$(PYTHON) -m unittest -v

demo:
	$(PYTHON) stand.py build .run/$(shell date +%s) --resolved

netns:
	bash netns.sh
