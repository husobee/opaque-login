.PHONY: install dev build run clean

WEB := server/web

## install: install client dependencies
install:
	cd client && npm install

## dev: run the Go API and the Vite dev server together (client on :5173, API on :8080)
dev:
	@echo "Starting Go API on :8080 and Vite dev server on :5173 ..."
	@(cd server && go run .) & \
	 (cd client && npm run dev); \
	 kill %1 2>/dev/null || true

## build: bundle the web client into the server's embed dir and build the single binary
build:
	rm -rf $(WEB)/assets $(WEB)/index.html
	cd client && npm run build
	cd server && go build -o ../opaque-login .
	@echo "Built ./opaque-login — run it with: ./opaque-login"

## run: build then run the single binary (serves UI + API on :8080)
run: build
	./opaque-login

## clean: remove build artifacts
clean:
	rm -rf $(WEB)/assets $(WEB)/index.html opaque-login client/node_modules
