.PHONY: test run benchmark serve docker-build docker-run

test:
	python -m unittest discover -s tests -v

run: test
	python -m src.cli --calls 100000 --verify-determinism --benchmark-baseline

benchmark:
	python -m src.cli --calls 100000 --verify-determinism --benchmark-baseline

serve:
	python -m src.cli --calls 10000 --serve --port 8080

docker-build:
	docker build -t yubi-voice-audit .

docker-run: docker-build
	docker run --rm yubi-voice-audit
