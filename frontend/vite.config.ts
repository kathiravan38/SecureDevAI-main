import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig(({ command }) => ({
  // The published sample site lives in a subfolder; npm run dev uses the root.
  base: command === 'build' ? '/Securedev-frontend/' : '/',
  plugins: [react()],
  server: {
    proxy: {
      '/api': 'http://127.0.0.1:4000'
    }
  }
}));