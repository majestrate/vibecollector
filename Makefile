.PHONY: clean compile generate test package install

PREFIX  ?= /usr/local
BINDIR  ?= $(PREFIX)/bin
DESTDIR ?=
SUDO    ?= sudo

_OUT ?= out
_BINS := $(_OUT)/vibecollector out/vibecollector-manage out/vibecollector-genconf out/vibecollector-ext-resource-fetch

_UI_ASSET := ui/embed_dist.go

build: compile

generate:
	go generate ./internal/dnshist/bpf/

compile-ui: $(_UI_ASSET)

$(_UI_ASSET):
	pnpm --dir ui install --frozen-lockfile
	pnpm --dir ui build
	cp -av ui/embed_dist.snippet $(_UI_ASSET)
	@echo compiled ui

$(_OUT):
	mkdir -vp $(_OUT)

$(_OUT)/vibecollector: $(_OUT) $(_UI_ASSET) generate
	CGO_ENABLED=0 go build -o $(_OUT)/vibecollector ./cmd/vibecollector

$(_OUT)/vibecollector-manage: $(_OUT)
	CGO_ENABLED=0 go build -o $(_OUT)/vibecollector-manage ./cmd/manage

$(_OUT)/vibecollector-genconf: $(_OUT)
	CGO_ENABLED=0 go build -o $(_OUT)/vibecollector-genconf ./cmd/genconf

$(_OUT)/vibecollector-ext-resource-fetch: $(_OUT)
	CGO_ENABLED=0 go build -o $(_OUT)/vibecollector-ext-resource-fetch ./cmd/ext-resource-fetch

compile-bins: $(_BINS)
	@echo compiled bins

compile: compile-ui compile-bins
	@echo compiled


test: generate
	CGO_ENABLED=0 go test ./...

clean-ui:
	pnpm --dir ui clean
	rm -fv ui/embed_dist.go

clean-bins:
	rm -rfv $(_OUT) internal/dnshist/bpf/*.o internal/dnshist/bpf/*_gen.go

clean: clean-ui clean-bins clean-package
	@echo cleaned

install: build
	install -d $(DESTDIR)$(BINDIR)
	install -m 755 $(_OUT)/vibecollector $(DESTDIR)$(BINDIR)/vibecollector
	$(SUDO) setcap cap_net_raw,cap_net_admin,cap_bpf+ep $(DESTDIR)$(BINDIR)/vibecollector
	install -m 755 $(_OUT)/vibecollector-manage $(DESTDIR)$(BINDIR)/vibecollector-manage
	install -m 755 $(_OUT)/vibecollector-genconf $(DESTDIR)$(BINDIR)/vibecollector-genconf
	install -m 755 $(_OUT)/vibecollector-ext-resource-fetch $(DESTDIR)$(BINDIR)/vibecollector-ext-resource-fetch

clean-package:
	rm -rfv dist

package: compile
	go run ./cmd/build
