.PHONY: check go-test fe-test build run
check: go-test fe-test
go-test:
	cd backend && test -z "$$(gofmt -l .)" && go vet ./... && go test -race -count=1 ./...
fe-test:
	cd frontend && npm test --silent
build:
	cd frontend && npm run build
run: build
	cd backend && go run ./cmd/server
