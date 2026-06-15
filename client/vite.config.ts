import { defineConfig } from 'vite'

// The build output goes straight into the Go server's embedded web directory,
// so `go build` bundles the latest client into the single binary.
export default defineConfig({
  build: {
    // Output straight into the Go server's embedded web directory so `go build`
    // bundles the latest client. emptyOutDir is false to preserve the committed
    // .gitkeep; the Makefile clears stale assets before each build.
    outDir: '../server/web',
    emptyOutDir: false,
  },
  server: {
    // In `npm run dev`, proxy API calls to the Go server so the browser sees a
    // single origin (no CORS needed).
    proxy: {
      '/api': 'http://localhost:8080',
    },
  },
})
