import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  build: {
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (!id.includes('node_modules')) return undefined
          if (
            id.includes('/node_modules/react/') ||
            id.includes('\\node_modules\\react\\') ||
            id.includes('/node_modules/react-dom/') ||
            id.includes('\\node_modules\\react-dom\\') ||
            id.includes('/node_modules/react-router') ||
            id.includes('\\node_modules\\react-router') ||
            id.includes('/node_modules/@remix-run/') ||
            id.includes('\\node_modules\\@remix-run\\') ||
            id.includes('/node_modules/scheduler/') ||
            id.includes('\\node_modules\\scheduler\\')
          ) {
            return 'react-vendor'
          }
          if (
            id.includes('/node_modules/recharts/') ||
            id.includes('\\node_modules\\recharts\\') ||
            id.includes('/node_modules/d3-') ||
            id.includes('\\node_modules\\d3-') ||
            id.includes('/node_modules/victory-vendor/') ||
            id.includes('\\node_modules\\victory-vendor\\')
          ) {
            return 'charts-vendor'
          }
          if (
            id.includes('/node_modules/lucide-react/') ||
            id.includes('\\node_modules\\lucide-react\\')
          ) {
            return 'icons-vendor'
          }
          if (
            id.includes('/node_modules/axios/') ||
            id.includes('\\node_modules\\axios\\')
          ) {
            return 'network-vendor'
          }
          return undefined
        },
      },
    },
  },
  server: {
    port: 5173,
    host: '0.0.0.0',
    proxy: {
      '/api': {
        target: 'http://localhost:8000',
        changeOrigin: true,
      },
    },
  },
})
