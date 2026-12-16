.PHONY: images test install

install:
	pip install -e '.[dev]'

images:
	docker build -f docker/sinkhole/Dockerfile -t scamspammer/sinkhole:latest .
	docker build -f docker/linux-detonator/Dockerfile -t scamspammer/linux-detonator:latest .

test:
	python -m pytest -q
