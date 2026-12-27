.PHONY: test demo serve analyze

test:
	python3 -m unittest discover -s tests -v

demo:
	python3 -m defenderforge demo --memory

serve:
	python3 -m defenderforge demo --memory --serve --port 8080

analyze:
	python3 -m defenderforge analyze examples/signins_synthetic.json --report json
