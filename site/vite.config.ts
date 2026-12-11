// Builds the Liquid Glass islands of the GitHub Pages site into docs/assets/glass/.
// The pages stay plain HTML (readable without JavaScript and by search engines); glass.js
// turns the elements marked with data-glass into Liquid Glass components.
import { fileURLToPath, URL } from 'node:url'
import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: { alias: { '@': fileURLToPath(new URL('./src', import.meta.url)) } },
  build: {
    outDir: '../docs/assets/glass',
    emptyOutDir: true,
    cssCodeSplit: false,
    rollupOptions: {
      input: fileURLToPath(new URL('./src/islands.tsx', import.meta.url)),
      output: { entryFileNames: 'glass.js', assetFileNames: 'glass[extname]', format: 'es' },
    },
  },
})
