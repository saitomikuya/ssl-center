import { fileURLToPath, URL } from 'node:url'
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { gzipSync } from 'node:zlib'
import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

export default defineConfig({
  plugins: [
    vue(),
    {
      name: 'precompress-static-text',
      apply: 'build',
      // Compress final bytes after Vite resolves preload maps and CSS.
      writeBundle({ dir }, bundle) {
        if (!dir) return
        for (const name of Object.keys(bundle)) {
          if (!/\.(js|css|svg)$/.test(name)) continue
          const file = join(dir, name)
          const data = readFileSync(file)
          if (data.length < 1024) continue
          const compressed = gzipSync(data, { level: 9 })
          if (compressed.length < data.length) writeFileSync(file + '.gz', compressed)
        }
      },
    },
  ],
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
  },
  server: {
    port: 5173,
    proxy: {
      '/api': {
        target: 'http://localhost:8080',
        changeOrigin: true,
      },
    },
  },
  build: {
    outDir: '../internal/web/dist',
    emptyOutDir: true,
  },
})
