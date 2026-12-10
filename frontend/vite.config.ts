import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// The built app is served by FastAPI from app/web/static/app.
export default defineConfig({
  plugins: [react()],
  base: '/app/',
  build: {
    outDir: '../app/web/static/app',
    emptyOutDir: true,
    target: 'es2020',
  },
})
