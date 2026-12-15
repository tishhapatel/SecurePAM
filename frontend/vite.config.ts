import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import path from 'path';

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      '@': path.resolve(__dirname, './src'),
    },
  },
  // noVNC (isolated browser viewer) uses top-level await, which needs an ES2022 target. Every browser
  // SecurePAM supports (current Chrome/Edge/Firefox/Safari) implements it.
  build: {
    target: 'es2022',
    rollupOptions: {
      output: {
        manualChunks: {
          'vendor-react': ['react', 'react-dom', 'react-router-dom', '@tanstack/react-query', 'axios'],
          'vendor-charts': ['recharts'],
          'vendor-xterm': ['@xterm/xterm', '@xterm/addon-fit'],
          'vendor-keycloak': ['keycloak-js'],
          'vendor-remote': ['@novnc/novnc', 'guacamole-common-js'],
        },
      },
    },
  },
  optimizeDeps: { esbuildOptions: { target: 'es2022' } },
  server: {
    port: 3000,
    host: '0.0.0.0',
    proxy: {
      '/api': {
        target: process.env.VITE_DEV_PROXY_TARGET || process.env.VITE_API_URL || 'http://localhost:8000',
        changeOrigin: true,
        ws: true, // SSH terminal WebSocket (/api/v1/sessions/ssh/{id}/ws)
      },
      '/health': {
        target: process.env.VITE_DEV_PROXY_TARGET || process.env.VITE_API_URL || 'http://localhost:8000',
        changeOrigin: true,
      },
    },
  },
});
