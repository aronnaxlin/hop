VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
GOBUILD := CGO_ENABLED=0 go build -trimpath -ldflags='$(LDFLAGS)'
PLATFORMS := linux/amd64 linux/arm64 darwin/arm64 darwin/amd64 windows/amd64 windows/arm64

.PHONY: test build dist image clean

test:
	go vet ./...
	go test -race ./...

build:
	$(GOBUILD) -o bin/hopd ./cmd/hopd
	$(GOBUILD) -o bin/hop ./cmd/hop

# hop for every platform; hopd for Linux.
dist:
	mkdir -p dist
	@for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; ext=; [ $$os = windows ] && ext=.exe; \
		echo "hop $$os/$$arch"; \
		GOOS=$$os GOARCH=$$arch $(GOBUILD) -o dist/hop-$$os-$$arch$$ext ./cmd/hop || exit 1; \
		if [ $$os = linux ]; then GOOS=$$os GOARCH=$$arch $(GOBUILD) -o dist/hopd-$$os-$$arch ./cmd/hopd || exit 1; fi; \
	done

image:
	docker build --build-arg VERSION=$(VERSION) -t hopd:$(VERSION) -t hopd .

clean:
	rm -rf dist bin
