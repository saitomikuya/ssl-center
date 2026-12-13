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
        // Deep links should not have to wait for Vue + auth before the
        // browser discovers the host workbench's static dependencies.
        const hosts = Object.values(bundle).find(b => b.type === 'chunk' && b.name === 'HostsView')
        if (hosts) {
          const preload = new Set<string>()
          const collect = (name: string) => {
            const chunk = bundle[name]
            if (!chunk || chunk.type !== 'chunk' || chunk.isEntry || preload.has(name)) return
            preload.add(name)
            chunk.imports.forEach(collect)
          }
          collect(hosts.fileName)
          const index = readFileSync(join(dir, 'index.html'), 'utf8')
          const tags = [...preload]
            .filter(file => !index.includes(`href="/${file}"`))
            .map(file => `    <link rel="modulepreload" crossorigin href="/${file}">`)
          writeFileSync(join(dir, 'index-hosts.html'), index.replace('  </head>', [...tags, '  </head>'].join('\n')))
        }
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
    rollupOptions: {
      output: {
        manualChunks(id) {
          // Sharing a single icon chunk avoids five tiny module requests on /hosts.
          if (id.includes('/lucide-vue-next/dist/esm/icons/')) return 'icons'
        },
      },
    },
  },
})
