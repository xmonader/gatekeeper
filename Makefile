.PHONY: build test lint site clean

build:
	go build ./...
	go vet ./...

test:
	go test -race -count=1 ./...

lint:
	go vet ./...
	staticcheck ./...

site:
	cd site && go test ./... && go run . -root .. -out ../_site

clean:
	go clean -testcache
