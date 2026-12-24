.PHONY: build test vet run-sample serve-sample doctor clean

build:
	mkdir -p bin
	go build -o bin/masvs-guard ./cmd/masvs-guard

test:
	go test -v ./...

vet:
	go vet ./...

run-sample: build
	./bin/masvs-guard scan ./examples/sample-android-app

serve-sample: build
	./bin/masvs-guard serve --project ./examples/sample-android-app --port 8080

doctor:
	bash ./scripts/doctor.sh

clean:
	rm -rf bin/ reports/
